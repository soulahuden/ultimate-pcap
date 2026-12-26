//! Reads pcap and pcapng files (optionally gzip-compressed) into a packet index.
//!
//! Damaged files are read as far as possible: a problem becomes a warning, not an error.

use std::io::Read;

pub const MAX_INPUT: u64 = 2 << 30;

#[derive(Clone, Copy, Debug)]
pub struct Packet {
    /// Nanoseconds since the Unix epoch.
    pub ts: i64,
    pub off: usize,
    pub cap: u32,
    pub orig: u32,
    pub link: u16,
}

#[derive(Default)]
pub struct Capture {
    pub data: Vec<u8>,
    pub packets: Vec<Packet>,
    pub format: &'static str,
    /// Byte offset at which reading had to stop.
    pub truncated_at: Option<usize>,
    /// Comments stored in pcapng blocks: (packet number starting at 1, or 0 for the file, text).
    pub comments: Vec<(u32, String)>,
    /// TLS key log or other decryption secrets embedded in a pcapng file.
    pub secrets: Vec<u8>,
}

impl Capture {
    pub fn bytes(&self, p: &Packet) -> &[u8] {
        &self.data[p.off..p.off + p.cap as usize]
    }

    /// Packet (starting at 1) that contains this file offset.
    pub fn packet_at(&self, off: usize) -> Option<u32> {
        let i = self.packets.partition_point(|p| p.off <= off);
        let p = self.packets.get(i.checked_sub(1)?)?;
        (off < p.off + p.cap as usize).then_some(i as u32)
    }

    pub fn parse(mut data: Vec<u8>) -> Result<Capture, String> {
        if data.starts_with(&[0x1f, 0x8b]) {
            let mut out = Vec::new();
            // A cut-off gzip file still yields everything before the damage.
            let _ = flate2::read::MultiGzDecoder::new(&data[..]).take(MAX_INPUT).read_to_end(&mut out);
            data = out;
        }
        if data.len() < 24 {
            return Err("not_capture".into());
        }
        let mut cap = Capture { data, ..Default::default() };
        let magic: [u8; 4] = cap.data[..4].try_into().unwrap();
        match magic {
            [0x0a, 0x0d, 0x0d, 0x0a] => cap.read_pcapng(),
            [0xd4, 0xc3, 0xb2, 0xa1] => cap.read_pcap(false, 1000, 16),
            [0xa1, 0xb2, 0xc3, 0xd4] => cap.read_pcap(true, 1000, 16),
            [0x4d, 0x3c, 0xb2, 0xa1] => cap.read_pcap(false, 1, 16),
            [0xa1, 0xb2, 0x3c, 0x4d] => cap.read_pcap(true, 1, 16),
            [0x34, 0xcd, 0xb2, 0xa1] => cap.read_pcap(false, 1000, 24),
            [0xa1, 0xb2, 0xcd, 0x34] => cap.read_pcap(true, 1000, 24),
            _ => return Err("not_capture".into()),
        }
        Ok(cap)
    }

    fn u16(&self, at: usize, be: bool) -> u16 {
        let b = [self.data[at], self.data[at + 1]];
        if be { u16::from_be_bytes(b) } else { u16::from_le_bytes(b) }
    }

    fn u32(&self, at: usize, be: bool) -> u32 {
        let b = self.data[at..at + 4].try_into().unwrap();
        if be { u32::from_be_bytes(b) } else { u32::from_le_bytes(b) }
    }

    fn read_pcap(&mut self, be: bool, frac_ns: i64, rec_header: usize) {
        self.format = "pcap";
        let link = self.u32(20, be) as u16;
        let mut at = 24;
        while at < self.data.len() {
            if at + rec_header > self.data.len() {
                self.truncated_at = Some(at);
                return;
            }
            let ts = self.u32(at, be) as i64 * 1_000_000_000 + self.u32(at + 4, be) as i64 * frac_ns;
            let (cap, orig) = (self.u32(at + 8, be), self.u32(at + 12, be));
            let off = at + rec_header;
            let left = self.data.len() - off;
            if cap as usize > left {
                self.truncated_at = Some(at);
                // Keep the tail only if it looks like a real, cut-off packet.
                if cap <= 262_144 && left > 0 {
                    self.packets.push(Packet { ts, off, cap: left as u32, orig, link });
                }
                return;
            }
            self.packets.push(Packet { ts, off, cap, orig, link });
            at = off + cap as usize;
        }
    }

    fn read_pcapng(&mut self) {
        self.format = "pcapng";
        // (link type, timestamp units per second, offset in seconds)
        let mut ifaces: Vec<(u16, u64, i64)> = vec![];
        let mut be = false;
        let mut at = 0;
        while at + 12 <= self.data.len() {
            if self.data[at..at + 4] == [0x0a, 0x0d, 0x0d, 0x0a] {
                be = self.data[at + 8..at + 12] == [0x1a, 0x2b, 0x3c, 0x4d];
                ifaces.clear();
            }
            let kind = self.u32(at, be);
            let len = self.u32(at + 4, be) as usize;
            if len < 12 || !len.is_multiple_of(4) || at + len > self.data.len() {
                self.truncated_at = Some(at);
                return;
            }
            let (body, end) = (at + 8, at + len - 4);
            match kind {
                0x0a0d0d0a if end >= body + 16 => self.read_options(body + 16, end, be, 0),
                1 if end >= body + 8 => {
                    let (mut units, mut shift) = (1_000_000u64, 0i64);
                    for (code, a, l) in self.options(body + 8, end, be) {
                        if code == 9 && l >= 1 {
                            let v = self.data[a];
                            let exp = (v & 0x7f) as u32;
                            units = if v & 0x80 != 0 { 1u64.checked_shl(exp) } else { 10u64.checked_pow(exp) }.unwrap_or(units).max(1);
                        } else if code == 14 && l == 8 {
                            let b: [u8; 8] = self.data[a..a + 8].try_into().unwrap();
                            shift = if be { i64::from_be_bytes(b) } else { i64::from_le_bytes(b) };
                        }
                    }
                    ifaces.push((self.u16(body, be), units, shift));
                }
                6 | 2 if end >= body + 20 => {
                    let iface = if kind == 6 { self.u32(body, be) as usize } else { self.u16(body, be) as usize };
                    let (link, units, shift) = ifaces.get(iface).copied().unwrap_or((1, 1_000_000, 0));
                    let raw = (self.u32(body + 4, be) as u64) << 32 | self.u32(body + 8, be) as u64;
                    let ns = raw as u128 * 1_000_000_000 / units as u128;
                    let ts = (ns.min(i64::MAX as u128) as i64).saturating_add(shift.saturating_mul(1_000_000_000));
                    let off = body + 20;
                    let cap = (self.u32(body + 12, be) as usize).min(end - off);
                    self.packets.push(Packet { ts, off, cap: cap as u32, orig: self.u32(body + 16, be), link });
                    let n = self.packets.len() as u32;
                    self.read_options(off + cap.div_ceil(4) * 4, end, be, n);
                }
                3 if end >= body + 4 => {
                    let (link, ..) = ifaces.first().copied().unwrap_or((1, 1_000_000, 0));
                    let orig = self.u32(body, be);
                    let cap = orig.min((end - body - 4) as u32);
                    let ts = self.packets.last().map_or(0, |p| p.ts);
                    self.packets.push(Packet { ts, off: body + 4, cap, orig, link });
                }
                0xa if end >= body + 8 => {
                    let n = (self.u32(body + 4, be) as usize).min(end - body - 8);
                    let part = self.data[body + 8..body + 8 + n].to_vec();
                    self.secrets.extend(part);
                }
                _ => {}
            }
            at += len;
        }
        if at < self.data.len() {
            self.truncated_at = Some(at);
        }
    }

    fn options(&self, mut at: usize, end: usize, be: bool) -> Vec<(u16, usize, usize)> {
        let mut out = vec![];
        while at + 4 <= end {
            let (code, len) = (self.u16(at, be), self.u16(at + 2, be) as usize);
            if code == 0 || at + 4 + len > end {
                break;
            }
            out.push((code, at + 4, len));
            at += 4 + len.div_ceil(4) * 4;
        }
        out
    }

    fn read_options(&mut self, at: usize, end: usize, be: bool, packet: u32) {
        for (code, a, l) in self.options(at, end, be) {
            if code == 1 {
                let text = String::from_utf8_lossy(&self.data[a..a + l]).trim().to_string();
                if !text.is_empty() {
                    self.comments.push((packet, text));
                }
            }
        }
    }
}
