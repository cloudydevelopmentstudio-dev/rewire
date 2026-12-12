// Builds captures byte by byte, so every expectation is exact.

use rewire::analyze::analyze;
use rewire::capture::{self, Frame};
use rewire::protocols::{self, Dns};
use rewire::stream::Stream;

const SYN: u8 = 0x02;
const ACK: u8 = 0x10;

fn ip_frame(protocol: u8, src: u8, dst: u8, transport: &[u8]) -> Vec<u8> {
    let total = (20 + transport.len()) as u16;
    let mut f = vec![0; 12];
    f.extend([0x08, 0x00, 0x45, 0]);
    f.extend(total.to_be_bytes());
    f.extend([0, 0, 0, 0, 64, protocol, 0, 0]);
    f.extend([10, 0, 0, src, 10, 0, 0, dst]);
    f.extend(transport);
    f
}

fn tcp(src: u8, dst: u8, sport: u16, dport: u16, seq: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut t = Vec::new();
    t.extend(sport.to_be_bytes());
    t.extend(dport.to_be_bytes());
    t.extend(seq.to_be_bytes());
    t.extend([0, 0, 0, 0, 0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
    t.extend(payload);
    ip_frame(6, src, dst, &t)
}

fn udp(src: u8, dst: u8, sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let mut u = Vec::new();
    u.extend(sport.to_be_bytes());
    u.extend(dport.to_be_bytes());
    u.extend((8 + payload.len() as u16).to_be_bytes());
    u.extend([0, 0]);
    u.extend(payload);
    ip_frame(17, src, dst, &u)
}

fn pcap(frames: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for word in [0xa1b2_c3d4u32, 0x0004_0002, 0, 0, 65535, 1] {
        out.extend(word.to_le_bytes());
    }
    for (i, f) in frames.iter().enumerate() {
        for word in [i as u32, 0, f.len() as u32, f.len() as u32] {
            out.extend(word.to_le_bytes());
        }
        out.extend(f);
    }
    out
}

fn dns_query(name: &str) -> Vec<u8> {
    let mut q = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        q.push(label.len() as u8);
        q.extend(label.as_bytes());
    }
    q.extend([0, 0, 1, 0, 1]);
    q
}

fn client_hello(server: &str) -> Vec<u8> {
    let mut sni = Vec::new();
    sni.extend((server.len() as u16 + 3).to_be_bytes());
    sni.push(0);
    sni.extend((server.len() as u16).to_be_bytes());
    sni.extend(server.as_bytes());
    let mut ext = vec![0, 0];
    ext.extend((sni.len() as u16).to_be_bytes());
    ext.extend(sni);
    ext.extend([0, 43, 0, 3, 2, 0x03, 0x04]);
    let mut body = vec![0x03, 0x03];
    body.extend([7; 32]);
    body.extend([0, 0, 2, 0x13, 0x01, 1, 0]);
    body.extend((ext.len() as u16).to_be_bytes());
    body.extend(ext);
    let mut out = vec![22, 3, 1];
    out.extend((body.len() as u16 + 4).to_be_bytes());
    out.extend([1, 0]);
    out.extend((body.len() as u16).to_be_bytes());
    out.extend(body);
    out
}

fn run(frames: &[Vec<u8>]) -> rewire::analyze::Report {
    let file = pcap(frames);
    analyze(capture::read(&file).unwrap())
}

#[test]
fn reassembles_http_sent_out_of_order_with_retransmissions() {
    let request = b"GET /admin HTTP/1.1\r\nHost: intranet\r\nAuthorization: Basic eDp5\r\n\r\n";
    let (a, b) = request.split_at(10);
    let r = run(&[
        tcp(1, 2, 40000, 80, 999, SYN, b""),
        tcp(2, 1, 80, 40000, 5000, SYN | ACK, b""),
        tcp(1, 2, 40000, 80, 1010, ACK, b),
        tcp(1, 2, 40000, 80, 1000, ACK, a),
        tcp(1, 2, 40000, 80, 1000, ACK, a),
    ]);
    assert_eq!(r.flows.len(), 1);
    assert_eq!(r.flows[0].from_client.data, request);
    assert!(r.http[0].contains("GET /admin") && r.http[0].contains("host=intranet"));
    assert!(r.warnings.iter().any(|w| w.contains("without encryption")));
}

#[test]
fn reads_the_server_name_of_an_encrypted_connection() {
    let r = run(&[tcp(1, 2, 41000, 443, 1, ACK, &client_hello("api.example.com"))]);
    assert!(r.tls[0].contains("sni=api.example.com") && r.tls[0].contains("0x0304"), "{:?}", r.tls);
}

#[test]
fn decodes_dns_and_flags_tunnelling() {
    assert_eq!(protocols::dns(&dns_query("example.com")), Some(Dns { response: false, name: "example.com".into(), kind: 1, answers: 0 }));
    let long = format!("{}.evil.test", "a".repeat(60));
    let r = run(&[udp(1, 2, 5000, 53, &dns_query(&long))]);
    assert!(r.warnings.iter().any(|w| w.contains("tunnelling")));
}

#[test]
fn spots_a_port_scan() {
    let frames: Vec<_> = (1..=40u16).map(|port| tcp(9, 2, 50000 + port, port, 1, SYN, b"")).collect();
    assert!(run(&frames).warnings.iter().any(|w| w.contains("scan")));
}

#[test]
fn sequence_numbers_may_wrap_around() {
    let mut s = Stream::default();
    s.syn(u32::MAX - 3);
    s.push(2, b"world");
    s.push(u32::MAX - 2, b"hello");
    assert_eq!(s.data, b"helloworld");
    assert!(!s.gaps());
}

fn rng(seed: u64) -> impl FnMut(usize) -> usize {
    let mut x = seed;
    move |n| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x % n as u64) as usize
    }
}

fn rounds() -> u32 {
    std::env::var("FUZZ_ROUNDS").ok().and_then(|v| v.parse().ok()).unwrap_or(3_000)
}

// Any order, duplicates and overlapping slices must give back the original bytes.
#[test]
fn random_segmentation_always_rebuilds_the_stream() {
    let mut r = rng(0x1234_5678);
    for round in 0..rounds() {
        let original: Vec<u8> = (0..1 + r(600)).map(|_| r(256) as u8).collect();
        let base = (r(1 << 30) as u32).wrapping_mul(7);
        let mut segments = Vec::new();
        let mut at = 0;
        while at < original.len() {
            let len = (1 + r(80)).min(original.len() - at);
            segments.push((at, len));
            at += len;
        }
        for _ in 0..r(8) {
            let start = r(original.len());
            segments.push((start, 1 + r(original.len() - start)));
        }
        for i in (1..segments.len()).rev() {
            segments.swap(i, r(i + 1));
        }
        let mut s = Stream::default();
        s.syn(base);
        for (start, len) in segments {
            s.push(base.wrapping_add(1 + start as u32), &original[start..start + len]);
        }
        assert_eq!(s.data, original, "round {round}");
    }
}

#[test]
fn damaged_captures_never_crash() {
    let seed = pcap(&[
        tcp(1, 2, 40000, 80, 1, ACK, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"),
        tcp(1, 2, 41000, 443, 1, ACK, &client_hello("a.example")),
        udp(1, 2, 5000, 53, &dns_query("a.example")),
    ]);
    let mut r = rng(99);
    for _ in 0..rounds() * 20 {
        let mut file = seed.clone();
        for _ in 0..1 + r(10) {
            let at = r(file.len());
            file[at] = if r(3) == 0 { 0xff } else { r(256) as u8 };
        }
        file.truncate(if r(5) == 0 { r(file.len()) } else { file.len() });
        if let Ok(frames) = capture::read(&file) {
            analyze(frames);
        }
        let junk: Vec<u8> = (0..r(120)).map(|_| r(256) as u8).collect();
        protocols::tls_hello(&junk);
        protocols::dns(&junk);
        analyze([Frame { time: 0, data: &junk }]);
    }
}
