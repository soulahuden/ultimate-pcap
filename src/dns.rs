//! DNS messages.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone)]
pub struct Message {
    pub pkt: u32,
    pub src: IpAddr,
    pub dst: IpAddr,
    pub id: u16,
    pub response: bool,
    pub name: String,
    pub qtype: u16,
    /// Type and value; raw bytes for TXT, NULL, and unknown types.
    pub answers: Vec<(u16, Vec<u8>)>,
}

pub fn type_name(t: u16) -> String {
    match t {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        10 => "NULL",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        65 => "HTTPS",
        255 => "ANY",
        _ => return format!("TYPE{t}"),
    }
    .into()
}

pub fn parse(b: &[u8], pkt: u32, src: IpAddr, dst: IpAddr) -> Option<Message> {
    let u16_at = |at: usize| Some(u16::from_be_bytes(b.get(at..at + 2)?.try_into().ok()?));
    let flags = u16_at(2)?;
    let (questions, answers) = (u16_at(4)?, u16_at(6)?);
    if questions == 0 || questions > 16 {
        return None;
    }
    let (name, mut at) = read_name(b, 12)?;
    let qtype = u16_at(at)?;
    at += 4;
    for _ in 1..questions {
        at = read_name(b, at)?.1 + 4;
    }
    let mut m = Message { pkt, src, dst, id: u16_at(0)?, response: flags & 0x8000 != 0, name, qtype, answers: vec![] };
    for _ in 0..answers.min(256) {
        // Damaged answers do not invalidate the question.
        let Some((_, a)) = read_name(b, at) else { break };
        let (Some(kind), Some(len)) = (u16_at(a), u16_at(a + 8)) else { break };
        let Some(rd) = b.get(a + 10..a + 10 + len as usize) else { break };
        let value = match kind {
            1 if rd.len() == 4 => Ipv4Addr::new(rd[0], rd[1], rd[2], rd[3]).to_string().into_bytes(),
            28 if rd.len() == 16 => Ipv6Addr::from(<[u8; 16]>::try_from(rd).unwrap()).to_string().into_bytes(),
            2 | 5 | 12 => read_name(b, a + 10).map_or(vec![], |n| n.0.into_bytes()),
            15 => read_name(b, a + 12).map_or(vec![], |n| n.0.into_bytes()),
            16 => {
                let (mut out, mut i) = (vec![], 0);
                while let Some(&n) = rd.get(i) {
                    out.extend_from_slice(&rd[i + 1..(i + 1 + n as usize).min(rd.len())]);
                    i += 1 + n as usize;
                }
                out
            }
            _ => rd.to_vec(),
        };
        m.answers.push((kind, value));
        at = a + 10 + len as usize;
    }
    Some(m)
}

/// Name and the offset just after it. Follows compression pointers a limited number of times.
fn read_name(b: &[u8], mut at: usize) -> Option<(String, usize)> {
    let mut name = String::new();
    let mut end = None;
    for _ in 0..128 {
        let n = *b.get(at)? as usize;
        match n {
            0 => return Some((name, end.unwrap_or(at + 1))),
            1..=63 => {
                if !name.is_empty() {
                    name.push('.');
                }
                for &c in b.get(at + 1..at + 1 + n)? {
                    // Dots and unprintable bytes inside a label must not look like structure.
                    if c.is_ascii_graphic() && c != b'.' && c != b'\\' {
                        name.push(c as char);
                    } else {
                        name.push_str(&format!("\\{c:03}"));
                    }
                }
                at += 1 + n;
            }
            0xc0.. => {
                end.get_or_insert(at + 2);
                at = (n & 0x3f) << 8 | *b.get(at + 1)? as usize;
            }
            _ => return None,
        }
    }
    None
}

/// Splits a name into its subdomain labels and the registered domain.
pub fn split(name: &str) -> (Vec<&str>, String) {
    let labels: Vec<&str> = name.split('.').filter(|l| !l.is_empty()).collect();
    let n = labels.len();
    let second_level = ["co", "com", "net", "org", "ac", "go", "gov", "edu", "web", "sch", "or", "my"];
    let keep = if n >= 3 && labels[n - 1].len() == 2 && second_level.contains(&labels[n - 2]) { 3 } else { 2 }.min(n);
    (labels[..n - keep].to_vec(), labels[n - keep..].join(".").to_ascii_lowercase())
}
