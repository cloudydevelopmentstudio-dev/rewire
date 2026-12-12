// Application protocol parsers. Each returns None when the bytes are not what it expects.

fn be16(d: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_be_bytes(d.get(at..at + 2)?.try_into().ok()?) as usize)
}

// Printable version of bytes from the wire: nothing that could drive a terminal.
pub fn text(bytes: &[u8]) -> String {
    bytes.iter().take(300).map(|&b| if (0x20..0x7f).contains(&b) { b as char } else { '?' }).collect()
}

#[derive(Debug, PartialEq)]
pub struct Dns {
    pub response: bool,
    pub name: String,
    pub kind: u16,
    pub answers: usize,
}

// Header and first question. Compression pointers are not legal there, so none are followed.
pub fn dns(d: &[u8]) -> Option<Dns> {
    if d.len() < 12 || be16(d, 4)? != 1 {
        return None;
    }
    let mut at = 12;
    let mut name = String::new();
    loop {
        let len = *d.get(at)? as usize;
        at += 1;
        if len == 0 {
            break;
        }
        if len > 63 || name.len() + len > 253 {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(&text(d.get(at..at + len)?));
        at += len;
    }
    Some(Dns { response: d[2] & 0x80 != 0, name, kind: be16(d, at)? as u16, answers: be16(d, 6)? })
}

#[derive(Debug, PartialEq)]
pub struct Http {
    pub line: String,
    pub host: Option<String>,
    // a credential travelled in clear text
    pub exposes_credentials: bool,
}

pub fn http(d: &[u8]) -> Option<Http> {
    const METHODS: [&[u8]; 7] = [b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"PATCH ", b"OPTIONS "];
    if !METHODS.iter().any(|m| d.starts_with(m)) {
        return None;
    }
    let head = d.windows(4).position(|w| w == b"\r\n\r\n").map_or(d, |end| &d[..end]);
    let mut lines = head.split(|&b| b == b'\n').map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    let mut result = Http { line: text(lines.next()?), host: None, exposes_credentials: false };
    for line in lines.take(100) {
        let Some(colon) = line.iter().position(|&b| b == b':') else { continue };
        let name = line[..colon].to_ascii_lowercase();
        let value = line[colon + 1..].trim_ascii();
        match name.as_slice() {
            b"host" => result.host = Some(text(value)),
            b"authorization" | b"cookie" => result.exposes_credentials = true,
            _ => {}
        }
    }
    Some(result)
}

#[derive(Debug, PartialEq)]
pub struct Hello {
    pub server_name: Option<String>,
    pub version: u16,
}

// TLS ClientHello: the one part of an encrypted connection that says where it is going.
pub fn tls_hello(d: &[u8]) -> Option<Hello> {
    // record type 22 (handshake), handshake type 1 (client hello)
    if *d.first()? != 22 || *d.get(5)? != 1 {
        return None;
    }
    let mut version = be16(d, 9)? as u16;
    let mut at = 43; // record(5) + handshake(4) + version(2) + random(32)
    at += 1 + *d.get(at)? as usize; // session id
    at += 2 + be16(d, at)?; // cipher suites
    at += 1 + *d.get(at)? as usize; // compression
    let end = (at + 2 + be16(d, at)?).min(d.len());
    at += 2;
    let mut server_name = None;
    while at + 4 <= end {
        let (kind, len) = (be16(d, at)?, be16(d, at + 2)?);
        let body = d.get(at + 4..at + 4 + len)?;
        if kind == 0 {
            let n = be16(body, 3)?;
            server_name = Some(text(body.get(5..5 + n)?));
        } else if kind == 43 {
            // supported_versions: skip the GREASE placeholders
            let list = body.get(1..1 + *body.first()? as usize)?;
            version = list.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).filter(|v| v & 0x0f0f != 0x0a0a).max().unwrap_or(version);
        }
        at += 4 + len;
    }
    Some(Hello { server_name, version })
}
