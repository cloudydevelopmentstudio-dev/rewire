// Link, network and transport headers.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const SYN: u8 = 0x02;
pub const FIN: u8 = 0x01;
pub const RST: u8 = 0x04;
pub const ACK: u8 = 0x10;

pub enum Transport<'a> {
    Tcp { sport: u16, dport: u16, seq: u32, flags: u8, payload: &'a [u8] },
    Udp { sport: u16, dport: u16, payload: &'a [u8] },
}

pub struct Packet<'a> {
    pub source: IpAddr,
    pub destination: IpAddr,
    pub transport: Transport<'a>,
}

fn be16(d: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(d.get(at..at + 2)?.try_into().ok()?))
}

// None for anything we do not decode: other protocols, fragments, truncated headers.
pub fn parse(frame: &[u8]) -> Option<Packet<'_>> {
    let mut kind = be16(frame, 12)?;
    let mut at = 14;
    // up to two VLAN tags
    for _ in 0..2 {
        if kind == 0x8100 || kind == 0x88a8 {
            kind = be16(frame, at + 2)?;
            at += 4;
        }
    }
    let ip = frame.get(at..)?;
    match kind {
        0x0800 => ipv4(ip),
        0x86dd => ipv6(ip),
        _ => None,
    }
}

fn ipv4(ip: &[u8]) -> Option<Packet<'_>> {
    let header = (*ip.first()? & 0x0f) as usize * 4;
    let total = be16(ip, 2)? as usize;
    // fragmented datagrams are skipped rather than reassembled
    if ip[0] >> 4 != 4 || header < 20 || total < header || be16(ip, 6)? & 0x3fff != 0 {
        return None;
    }
    // trust the IP length, not the frame: Ethernet pads short frames
    let body = ip.get(header..total.min(ip.len()))?;
    let addr = |at: usize| -> Option<IpAddr> {
        let b: [u8; 4] = ip.get(at..at + 4)?.try_into().ok()?;
        Some(Ipv4Addr::from(b).into())
    };
    Some(Packet { source: addr(12)?, destination: addr(16)?, transport: transport(*ip.get(9)?, body)? })
}

fn ipv6(ip: &[u8]) -> Option<Packet<'_>> {
    if *ip.first()? >> 4 != 6 {
        return None;
    }
    let length = be16(ip, 4)? as usize;
    let mut next = *ip.get(6)?;
    let mut body = ip.get(40..(40 + length).min(ip.len()))?;
    // hop-by-hop, routing and destination options
    for _ in 0..8 {
        if !matches!(next, 0 | 43 | 60) {
            break;
        }
        let size = (*body.get(1)? as usize + 1) * 8;
        next = body[0];
        body = body.get(size..)?;
    }
    let addr = |at: usize| -> Option<IpAddr> {
        let b: [u8; 16] = ip.get(at..at + 16)?.try_into().ok()?;
        Some(Ipv6Addr::from(b).into())
    };
    Some(Packet { source: addr(8)?, destination: addr(24)?, transport: transport(next, body)? })
}

fn transport(protocol: u8, body: &[u8]) -> Option<Transport<'_>> {
    match protocol {
        6 => {
            let offset = (*body.get(12)? >> 4) as usize * 4;
            if offset < 20 {
                return None;
            }
            Some(Transport::Tcp {
                sport: be16(body, 0)?,
                dport: be16(body, 2)?,
                seq: u32::from_be_bytes(body.get(4..8)?.try_into().ok()?),
                flags: *body.get(13)?,
                payload: body.get(offset..)?,
            })
        }
        17 => {
            let length = be16(body, 4)? as usize;
            Some(Transport::Udp { sport: be16(body, 0)?, dport: be16(body, 2)?, payload: body.get(8..length.clamp(8, body.len().max(8)))? })
        }
        _ => None,
    }
}
