// Groups packets into flows, reassembles TCP and reports what was said and what looks wrong.

use crate::capture::Frame;
use crate::packet::{self, Transport, ACK, FIN, RST, SYN};
use crate::protocols::{self, text};
use crate::stream::Stream;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;

const MAX_FLOWS: usize = 100_000;

pub type Endpoint = (IpAddr, u16);

pub struct Flow {
    pub client: Endpoint,
    pub server: Endpoint,
    pub tcp: bool,
    pub packets: u64,
    pub bytes: u64,
    pub first: u64,
    pub last: u64,
    pub from_client: Stream,
    pub from_server: Stream,
    pub reset: bool,
    pub closed: bool,
}

#[derive(Default)]
pub struct Report {
    pub frames: usize,
    pub ignored: usize,
    pub flows: Vec<Flow>,
    pub dns: Vec<String>,
    pub http: Vec<String>,
    pub tls: Vec<String>,
    pub warnings: BTreeSet<String>,
}

pub fn analyze<'a>(frames: impl IntoIterator<Item = Frame<'a>>) -> Report {
    let mut report = Report::default();
    let mut index: HashMap<(Endpoint, Endpoint, bool), usize> = HashMap::new();
    // half open connections per source, to spot port scans
    let mut syns: BTreeMap<IpAddr, BTreeSet<(IpAddr, u16)>> = BTreeMap::new();
    for frame in frames {
        report.frames += 1;
        let Some(p) = packet::parse(frame.data) else {
            report.ignored += 1;
            continue;
        };
        let (tcp, sport, dport, payload) = match p.transport {
            Transport::Tcp { sport, dport, payload, .. } => (true, sport, dport, payload),
            Transport::Udp { sport, dport, payload } => (false, sport, dport, payload),
        };
        let (from, to) = ((p.source, sport), (p.destination, dport));
        let found = index.get(&(from, to, tcp)).or_else(|| index.get(&(to, from, tcp))).copied();
        let id = match found {
            Some(id) => id,
            None if report.flows.len() < MAX_FLOWS => {
                // the side that sends SYN is the client; otherwise guess by the lower port
                let reverse = match p.transport {
                    Transport::Tcp { flags, .. } if flags & SYN != 0 => flags & ACK != 0,
                    _ => sport < dport,
                };
                let (client, server) = if reverse { (to, from) } else { (from, to) };
                index.insert((client, server, tcp), report.flows.len());
                report.flows.push(Flow {
                    client, server, tcp, packets: 0, bytes: 0, first: frame.time, last: frame.time,
                    from_client: Stream::default(), from_server: Stream::default(), reset: false, closed: false,
                });
                report.flows.len() - 1
            }
            None => {
                report.warnings.insert("flow table full: later conversations were not tracked".into());
                continue;
            }
        };
        let flow = &mut report.flows[id];
        flow.packets += 1;
        flow.bytes += payload.len() as u64;
        flow.last = flow.last.max(frame.time);
        let upstream = from == flow.client;
        match p.transport {
            Transport::Tcp { seq, flags, payload, .. } => {
                let stream = if upstream { &mut flow.from_client } else { &mut flow.from_server };
                if flags & SYN != 0 {
                    stream.syn(seq);
                    if flags & ACK == 0 {
                        syns.entry(from.0).or_default().insert(to);
                    }
                }
                stream.push(seq.wrapping_add(u32::from(flags & SYN != 0)), payload);
                flow.reset |= flags & RST != 0;
                flow.closed |= flags & (FIN | RST) != 0;
            }
            Transport::Udp { payload, .. } if sport == 53 || dport == 53 => {
                if let Some(d) = protocols::dns(payload) {
                    let kind = if d.response { "answer" } else { "query" };
                    report.dns.push(format!("{kind} {} type {} from {} ({} records)", d.name, d.kind, from.0, d.answers));
                    if d.name.len() > 100 || d.name.split('.').any(|label| label.len() > 50) {
                        report.warnings.insert(format!("unusually long DNS name, a common tunnelling sign: {}", text(d.name.as_bytes())));
                    }
                }
            }
            Transport::Udp { .. } => {}
        }
    }

    for f in report.flows.iter().filter(|f| f.tcp) {
        let target = format!("{}:{}", f.server.0, f.server.1);
        if let Some(h) = protocols::http(&f.from_client.data) {
            report.http.push(format!("{} -> {target}  {}  host={}", f.client.0, h.line, h.host.as_deref().unwrap_or("-")));
            if h.exposes_credentials {
                report.warnings.insert(format!("credentials sent without encryption to {target}"));
            }
        } else if let Some(hello) = protocols::tls_hello(&f.from_client.data) {
            report.tls.push(format!(
                "{} -> {target}  sni={}  version=0x{:04x}",
                f.client.0, hello.server_name.as_deref().unwrap_or("-"), hello.version
            ));
            if hello.version < 0x0303 {
                report.warnings.insert(format!("obsolete TLS version offered to {target}"));
            }
        }
    }
    for (source, targets) in syns {
        if targets.len() >= 25 {
            report.warnings.insert(format!("{source} tried to open {} distinct ports or hosts: looks like a scan", targets.len()));
        }
    }
    report
}
