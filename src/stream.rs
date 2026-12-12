// One direction of a TCP connection: segments arrive out of order, duplicated or overlapping,
// and must come out as the byte stream the application sent.

use std::collections::BTreeMap;

pub const MAX_STREAM: usize = 4 * 1024 * 1024;
const MAX_PENDING: usize = 512;

#[derive(Default)]
pub struct Stream {
    pub data: Vec<u8>,
    // sequence number of the first byte of the stream
    start: Option<u32>,
    // out of order segments keyed by stream offset
    pending: BTreeMap<u64, Vec<u8>>,
    pub truncated: bool,
}

impl Stream {
    pub fn syn(&mut self, seq: u32) {
        self.start.get_or_insert(seq.wrapping_add(1));
    }

    pub fn push(&mut self, seq: u32, payload: &[u8]) {
        if payload.is_empty() {
            return;
        }
        let start = *self.start.get_or_insert(seq);
        // sequence numbers wrap: the signed distance from what we expect decides old or new
        let expected = start.wrapping_add(self.data.len() as u32);
        let distance = seq.wrapping_sub(expected) as i32 as i64;
        let offset = self.data.len() as i64 + distance;
        if offset + (payload.len() as i64) <= self.data.len() as i64 || offset < 0 && offset + (payload.len() as i64) <= 0 {
            return; // retransmission of bytes we already have
        }
        if offset >= MAX_STREAM as i64 || self.data.len() >= MAX_STREAM {
            self.truncated = true;
            return;
        }
        if offset > self.data.len() as i64 {
            if self.pending.len() < MAX_PENDING {
                let slot = self.pending.entry(offset as u64).or_default();
                if payload.len() > slot.len() {
                    *slot = payload.to_vec();
                }
            } else {
                self.truncated = true;
            }
            return;
        }
        self.append((self.data.len() as i64 - offset) as usize, payload);
        self.drain();
    }

    // the first copy of a byte wins; `skip` is how much of the segment is already there
    fn append(&mut self, skip: usize, payload: &[u8]) {
        if let Some(fresh) = payload.get(skip..) {
            let room = MAX_STREAM.saturating_sub(self.data.len());
            self.truncated |= fresh.len() > room;
            self.data.extend_from_slice(&fresh[..fresh.len().min(room)]);
        }
    }

    fn drain(&mut self) {
        while let Some(entry) = self.pending.first_entry() {
            let offset = *entry.key() as usize;
            if offset > self.data.len() {
                break;
            }
            let payload = entry.remove();
            self.append(self.data.len() - offset, &payload);
        }
    }

    // bytes are known to be missing
    pub fn gaps(&self) -> bool {
        !self.pending.is_empty()
    }
}
