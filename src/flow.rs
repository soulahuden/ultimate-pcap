//! TCP and UDP conversations with reassembled data.

use crate::net::{port_name, ACK, SYN};
use std::collections::HashMap;
use std::net::IpAddr;

#[derive(Clone, Copy, Debug)]
pub struct Seg {
    rel: i64,
    pub at: usize,
    pub len: usize,
    pub pkt: u32,
}

/// One direction of a conversation. After `finish`, `data` is in stream order.
#[derive(Default, Debug)]
pub struct Dir {
    pub data: Vec<u8>,
    pub segs: Vec<Seg>,
    base: Option<u32>,
    last: i64,
}

impl Dir {
    fn push(&mut self, seq: Option<u32>, payload: &[u8], pkt: u32) {
        let rel = match seq {
            // Unwraps the 32-bit counter relative to the previous segment.
            Some(s) => {
                let base = *self.base.get_or_insert(s);
                let near = s.wrapping_sub(base.wrapping_add(self.last as u32)) as i32 as i64;
                self.last += near;
                self.last
            }
            None => self.data.len() as i64,
        };
        self.segs.push(Seg { rel, at: self.data.len(), len: payload.len(), pkt });
        self.data.extend_from_slice(payload);
    }

    /// Puts TCP segments in order and drops retransmissions.
    fn finish(&mut self) {
        if self.segs.windows(2).all(|w| w[1].rel == w[0].rel + w[0].len as i64) {
            return;
        }
        let mut order: Vec<Seg> = self.segs.clone();
        order.sort_by_key(|s| s.rel);
        let bytes = |s: &Seg| &self.data[s.at..s.at + s.len];
        // Hand-made captures often leave every sequence number at the same value. Sorting would then
        // discard real data, so different content at the same position means: keep capture order.
        let forged = order.windows(2).any(|w| {
            let n = w[0].len.min(w[1].len);
            w[0].rel == w[1].rel && bytes(&w[0])[..n] != bytes(&w[1])[..n]
        });
        if forged {
            return;
        }
        let mut data = Vec::with_capacity(self.data.len());
        let mut segs = Vec::with_capacity(order.len());
        let mut next = i64::MIN;
        for s in &order {
            let skip = if next > s.rel { (next - s.rel) as usize } else { 0 };
            if skip >= s.len {
                continue;
            }
            segs.push(Seg { rel: s.rel + skip as i64, at: data.len(), len: s.len - skip, pkt: s.pkt });
            data.extend_from_slice(&bytes(s)[skip..]);
            next = s.rel + s.len as i64;
        }
        self.data = data;
        self.segs = segs;
    }

    pub fn packet_at(&self, off: usize) -> u32 {
        let i = self.segs.partition_point(|s| s.at <= off);
        self.segs.get(i.saturating_sub(1)).map_or(0, |s| s.pkt)
    }

    /// Packets that carry the bytes `from..to`.
    pub fn packets_in(&self, from: usize, to: usize) -> Vec<u32> {
        let i = self.segs.partition_point(|s| s.at + s.len <= from);
        self.segs[i..].iter().take_while(|s| s.at < to).map(|s| s.pkt).collect()
    }
}

#[derive(Debug)]
pub struct Flow {
    pub tcp: bool,
    pub client: (IpAddr, u16),
    pub server: (IpAddr, u16),
    /// Client to server, then server to client.
    pub dirs: [Dir; 2],
    pub packets: u32,
    pub bytes: u64,
    pub first: u32,
    pub proto: &'static str,
}

impl Flow {
    pub fn filter(&self) -> String {
        let p = if self.tcp { "tcp" } else { "udp" };
        format!("{} && {} && {p}.port == {} && {p}.port == {}", ip_eq("ip.addr", &self.client.0), ip_eq("ip.addr", &self.server.0), self.client.1, self.server.1)
    }

    pub fn label(&self) -> String {
        format!("{} → {}", endpoint(&self.client), endpoint(&self.server))
    }
}

pub fn endpoint(e: &(IpAddr, u16)) -> String {
    match e.0 {
        IpAddr::V4(a) => format!("{a}:{}", e.1),
        IpAddr::V6(a) => format!("[{a}]:{}", e.1),
    }
}

/// Wireshark filter term; IPv6 addresses need the `ipv6.` field names.
pub fn ip_eq(field: &str, ip: &IpAddr) -> String {
    match ip {
        IpAddr::V4(_) => format!("{field} == {ip}"),
        IpAddr::V6(_) => format!("{} == {ip}", field.replacen("ip.", "ipv6.", 1)),
    }
}

type Key = (bool, (IpAddr, u16), (IpAddr, u16));

#[derive(Default)]
pub struct Flows {
    pub list: Vec<Flow>,
    index: HashMap<Key, usize>,
}

pub struct TcpInfo {
    pub seq: u32,
    pub flags: u8,
}

impl Flows {
    pub fn add(&mut self, src: (IpAddr, u16), dst: (IpAddr, u16), tcp: Option<TcpInfo>, payload: &[u8], pkt: u32) -> usize {
        let is_tcp = tcp.is_some();
        let key = if src <= dst { (is_tcp, src, dst) } else { (is_tcp, dst, src) };
        let syn = tcp.as_ref().is_some_and(|t| t.flags & (SYN | ACK) == SYN);
        let mut id = self.index.get(&key).copied();
        // The same ports used again: a new connection, not more of the old one.
        if syn && id.is_some_and(|i| self.list[i].dirs.iter().any(|d| !d.data.is_empty())) {
            id = None;
        }
        let id = id.unwrap_or_else(|| {
            // Without a SYN, assume the lower port is the server.
            let syn_ack = tcp.as_ref().is_some_and(|t| t.flags & (SYN | ACK) == SYN | ACK);
            let from_client = syn || (!syn_ack && src.1 >= dst.1);
            let (client, server) = if from_client { (src, dst) } else { (dst, src) };
            self.list.push(Flow { tcp: is_tcp, client, server, dirs: Default::default(), packets: 0, bytes: 0, first: pkt, proto: if is_tcp { "TCP" } else { "UDP" } });
            self.index.insert(key, self.list.len() - 1);
            self.list.len() - 1
        });
        let f = &mut self.list[id];
        f.packets += 1;
        f.bytes += payload.len() as u64;
        let d = &mut f.dirs[usize::from(src != f.client)];
        if let Some(t) = &tcp {
            // SYN takes one sequence number before the first data byte.
            if t.flags & SYN != 0 && d.base.is_none() {
                d.base = Some(t.seq.wrapping_add(1));
            }
        }
        if !payload.is_empty() {
            d.push(tcp.map(|t| t.seq.wrapping_add(u32::from(t.flags & SYN != 0))), payload, pkt);
        }
        id
    }

    pub fn finish(&mut self) {
        for f in &mut self.list {
            if f.tcp {
                f.dirs.iter_mut().for_each(Dir::finish);
            }
            let (c, s) = (&f.dirs[0].data, &f.dirs[1].data);
            f.proto = by_content(c, s, f.tcp).or_else(|| port_name(f.tcp, f.client.1, f.server.1)).unwrap_or(f.proto);
        }
        self.index.clear();
    }
}

fn by_content(c: &[u8], s: &[u8], tcp: bool) -> Option<&'static str> {
    if !tcp {
        return None;
    }
    let tls = |d: &[u8]| d.len() > 5 && d[0] == 0x16 && d[1] == 3 && d[2] <= 4;
    if crate::http::starts_request(c) || s.starts_with(b"HTTP/1.") {
        Some("HTTP")
    } else if tls(c) || tls(s) {
        Some("TLS")
    } else if c.starts_with(b"SSH-") || s.starts_with(b"SSH-") {
        Some("SSH")
    } else if s.starts_with(b"220") && memchr::memmem::find(c, b"USER ").is_some() {
        Some("FTP")
    } else if s.starts_with(b"220") && (c.starts_with(b"EHLO") || c.starts_with(b"HELO")) {
        Some("SMTP")
    } else {
        None
    }
}
