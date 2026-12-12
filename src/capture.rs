// The two capture file formats. Frames borrow from the file, nothing is copied.

#[derive(Debug, PartialEq)]
pub struct CaptureError(pub &'static str);

pub struct Frame<'a> {
    // microseconds since the epoch
    pub time: u64,
    pub data: &'a [u8],
}

fn word(data: &[u8], at: usize, big: bool) -> Option<u32> {
    let bytes: [u8; 4] = data.get(at..at.checked_add(4)?)?.try_into().ok()?;
    Some(if big { u32::from_be_bytes(bytes) } else { u32::from_le_bytes(bytes) })
}

// Only Ethernet captures are decoded (link type 1).
pub fn read(data: &[u8]) -> Result<Vec<Frame<'_>>, CaptureError> {
    match word(data, 0, false) {
        Some(0xa1b2_c3d4) => pcap(data, false, false),
        Some(0xd4c3_b2a1) => pcap(data, true, false),
        Some(0xa1b2_3c4d) => pcap(data, false, true),
        Some(0x4d3c_b2a1) => pcap(data, true, true),
        Some(0x0a0d_0d0a) => pcapng(data),
        _ => Err(CaptureError("not a pcap or pcapng file")),
    }
}

fn pcap(data: &[u8], big: bool, nanos: bool) -> Result<Vec<Frame<'_>>, CaptureError> {
    if word(data, 20, big) != Some(1) {
        return Err(CaptureError("not an Ethernet capture"));
    }
    let mut frames = Vec::new();
    let mut at = 24;
    while let (Some(sec), Some(frac), Some(len)) = (word(data, at, big), word(data, at + 4, big), word(data, at + 8, big)) {
        let start = at + 16;
        let Some(body) = start.checked_add(len as usize).and_then(|end| data.get(start..end)) else { break };
        let micros = if nanos { frac / 1000 } else { frac };
        frames.push(Frame { time: sec as u64 * 1_000_000 + micros as u64, data: body });
        at = start + body.len();
    }
    Ok(frames)
}

// Blocks: [type][total length][body][total length]. Timestamps are assumed in microseconds.
fn pcapng(data: &[u8]) -> Result<Vec<Frame<'_>>, CaptureError> {
    let big = word(data, 8, false) == Some(0x4d3c_2b1a);
    let mut frames = Vec::new();
    let mut ethernet = Vec::new();
    let mut at = 0;
    while let (Some(kind), Some(total)) = (word(data, at, big), word(data, at + 4, big)) {
        let total = total as usize;
        if total < 12 || total % 4 != 0 || at.checked_add(total).is_none_or(|end| end > data.len()) {
            break;
        }
        let body = &data[at + 8..at + total - 4];
        match kind {
            0x0a0d_0d0a => ethernet.clear(),
            1 => ethernet.push(body.get(..2).is_some_and(|b| b == if big { [0, 1] } else { [1, 0] })),
            6 => {
                if let (Some(interface), Some(high), Some(low), Some(len)) =
                    (word(body, 0, big), word(body, 4, big), word(body, 8, big), word(body, 12, big))
                {
                    if ethernet.get(interface as usize) == Some(&true) {
                        if let Some(packet) = 20usize.checked_add(len as usize).and_then(|end| body.get(20..end)) {
                            frames.push(Frame { time: (high as u64) << 32 | low as u64, data: packet });
                        }
                    }
                }
            }
            _ => {}
        }
        at += total;
    }
    Ok(frames)
}
