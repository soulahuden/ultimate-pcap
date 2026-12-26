//! Packet dissection: link layer, IP, transport, and USB capture headers.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trans {
    Tcp { sport: u16, dport: u16, seq: u32, ack: u32, flags: u8, window: u16 },
    Udp { sport: u16, dport: u16 },
    /// `v6` distinguishes ICMPv6, whose type numbers differ.
    Icmp { kind: u8, code: u8, id: u16, seq: u16, v6: bool },
    Other(u8),
}

pub const FIN: u8 = 1;
pub const SYN: u8 = 2;
pub const ACK: u8 = 16;

#[derive(Clone, Copy, Debug)]
pub struct Frag {
    pub id: u32,
    pub offset: usize,
    pub more: bool,
    pub proto: u8,
}

#[derive(Clone, Copy, Debug)]
pub struct Ip<'a> {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub ttl: u8,
    pub id: u16,
    pub frag: Option<Frag>,
    pub trans: Trans,
    pub payload: &'a [u8],
}

#[derive(Clone, Copy, Debug)]
pub struct Usb<'a> {
    pub bus: u16,
    pub device: u16,
    /// Endpoint number without the direction bit.
    pub endpoint: u8,
    pub to_host: bool,
    /// 0 isochronous, 1 interrupt, 2 control, 3 bulk.
    pub transfer: u8,
    pub data: &'a [u8],
}

/// ARP for IPv4 over Ethernet.
#[derive(Clone, Copy, Debug)]
pub struct Arp {
    pub op: u16,
    pub sender_mac: [u8; 6],
    pub sender: Ipv4Addr,
    pub target_mac: [u8; 6],
    pub target: Ipv4Addr,
}

impl Arp {
    /// What the packet says, in the words that Wireshark uses.
    pub fn describe(&self) -> String {
        let Arp { op, sender, target, .. } = self;
        match op {
            1 if sender == target && self.target_mac == [0; 6] => format!("ARP Announcement for {sender}"),
            1 | 2 if sender == target => format!("Gratuitous ARP for {sender} ({})", if *op == 1 { "Request" } else { "Reply" }),
            1 if sender.is_unspecified() => format!("Who has {target}? (ARP Probe)"),
            1 => format!("Who has {target}? Tell {sender}"),
            2 => format!("{sender} is at {}", self.sender_mac.map(|b| format!("{b:02x}")).join(":")),
            _ => format!("opcode={op}"),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum Layer<'a> {
    Ip(Ip<'a>),
    Arp(Arp),
    Usb(Usb<'a>),
    Other(&'static str),
}

fn be16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(at)?, *b.get(at + 1)?]))
}
fn be32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?))
}
fn le16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*b.get(at)?, *b.get(at + 1)?]))
}
fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

pub fn dissect(link: u16, b: &[u8]) -> Layer<'_> {
    let bad = Layer::Other("Malformed");
    match link {
        1 => ether(be16(b, 12), b.get(14..)),
        0 | 108 => raw_ip(b.get(4..)),
        12 | 14 | 101 | 228 | 229 => raw_ip(Some(b)),
        113 => ether(be16(b, 14), b.get(16..)),
        276 => ether(be16(b, 0), b.get(20..)),
        189 => usbmon(b, 48).map_or(bad, Layer::Usb),
        220 => usbmon(b, 64).map_or(bad, Layer::Usb),
        249 => usbpcap(b).map_or(bad, Layer::Usb),
        105 | 119 | 127 | 163 => Layer::Other("802.11"),
        187 | 201 | 251 | 254 | 272 => Layer::Other("Bluetooth"),
        _ => Layer::Other("Other link"),
    }
}

fn ether(kind: Option<u16>, rest: Option<&[u8]>) -> Layer<'_> {
    let (Some(mut kind), Some(mut rest)) = (kind, rest) else { return Layer::Other("Malformed") };
    // 802.1Q and QinQ tags, however many there are.
    while matches!(kind, 0x8100 | 0x88a8 | 0x9100) {
        let (Some(k), Some(r)) = (be16(rest, 2), rest.get(4..)) else { return Layer::Other("Malformed") };
        (kind, rest) = (k, r);
    }
    match kind {
        0x0800 | 0x86dd => raw_ip(Some(rest)),
        0x8864 => raw_ip(rest.get(8..)),
        // Other address types are possible but practically never seen.
        0x0806 => arp(rest).map_or(Layer::Other("ARP"), Layer::Arp),
        0x888e => Layer::Other("EAPOL"),
        0x88cc => Layer::Other("LLDP"),
        k if k < 0x600 => Layer::Other("LLC"),
        _ => Layer::Other("Other Ethernet"),
    }
}

fn arp(b: &[u8]) -> Option<Arp> {
    if b.get(2..6)? != [8, 0, 6, 4] {
        return None;
    }
    let mac = |at: usize| <[u8; 6]>::try_from(b.get(at..at + 6)?).ok();
    Some(Arp { op: be16(b, 6)?, sender_mac: mac(8)?, sender: be32(b, 14)?.into(), target_mac: mac(18)?, target: be32(b, 24)?.into() })
}

fn raw_ip(b: Option<&[u8]>) -> Layer<'_> {
    let ip = b.and_then(|b| match b.first()? >> 4 {
        4 => ipv4(b),
        6 => ipv6(b),
        _ => None,
    });
    ip.map_or(Layer::Other("Malformed"), Layer::Ip)
}

fn ipv4(b: &[u8]) -> Option<Ip<'_>> {
    let head = (b[0] & 15) as usize * 4;
    let total = be16(b, 2)? as usize;
    // Zero means the network card filled it in later (segmentation offload).
    let end = if total < head { b.len() } else { total.min(b.len()) };
    let body = b.get(head.max(20)..end)?;
    let flags = be16(b, 6)?;
    let (proto, id) = (b[9], be16(b, 4)?);
    let addr = |at: usize| Some(IpAddr::V4(Ipv4Addr::from(be32(b, at)?)));
    let frag = (flags & 0x3fff != 0)
        .then_some(Frag { id: id as u32, offset: (flags & 0x1fff) as usize * 8, more: flags & 0x2000 != 0, proto });
    let (trans, payload) = if frag.is_some() { (Trans::Other(proto), body) } else { transport(proto, body) };
    Some(Ip { src: addr(12)?, dst: addr(16)?, ttl: b[8], id, frag, trans, payload })
}

fn ipv6(b: &[u8]) -> Option<Ip<'_>> {
    let addr = |at: usize| Some(IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(b.get(at..at + 16)?).ok()?)));
    let (src, dst) = (addr(8)?, addr(24)?);
    let plen = be16(b, 4)? as usize;
    let end = if plen == 0 { b.len() } else { (40 + plen).min(b.len()) };
    let mut body = b.get(40..end)?;
    let mut next = b[6];
    let mut frag = None;
    while matches!(next, 0 | 43 | 44 | 60) {
        let after = *body.first()?;
        let len = if next == 44 {
            let f = be16(body, 2)?;
            if f & 0xfff9 != 0 {
                frag = Some(Frag { id: be32(body, 4)?, offset: (f & 0xfff8) as usize, more: f & 1 != 0, proto: after });
            }
            8
        } else {
            (*body.get(1)? as usize + 1) * 8
        };
        body = body.get(len..)?;
        next = after;
    }
    let (trans, payload) = if frag.is_some() { (Trans::Other(next), body) } else { transport(next, body) };
    Some(Ip { src, dst, ttl: b[7], id: 0, frag, trans, payload })
}

/// Splits a complete IP payload into its transport header and data.
pub fn transport(proto: u8, b: &[u8]) -> (Trans, &[u8]) {
    let parsed = match proto {
        6 => (|| {
            let head = (*b.get(12)? >> 4) as usize * 4;
            let t = Trans::Tcp { sport: be16(b, 0)?, dport: be16(b, 2)?, seq: be32(b, 4)?, ack: be32(b, 8)?, flags: *b.get(13)?, window: be16(b, 14)? };
            Some((t, b.get(head.max(20)..)?))
        })(),
        17 => (|| {
            let len = be16(b, 4)? as usize;
            let end = if len < 8 { b.len() } else { len.min(b.len()) };
            Some((Trans::Udp { sport: be16(b, 0)?, dport: be16(b, 2)? }, b.get(8..end)?))
        })(),
        1 | 58 => (|| {
            let t = Trans::Icmp { kind: *b.first()?, code: *b.get(1)?, id: be16(b, 4)?, seq: be16(b, 6)?, v6: proto == 58 };
            Some((t, b.get(8..)?))
        })(),
        _ => None,
    };
    parsed.unwrap_or((Trans::Other(proto), b))
}

fn usbmon(b: &[u8], head: usize) -> Option<Usb<'_>> {
    let data = b.get(head..)?;
    let ep = b[10];
    // Only completions carry device data, and only submissions carry host data.
    let to_host = ep & 0x80 != 0;
    let useful = (b[8] == b'C') == to_host;
    let len = (le32(b, 36)? as usize).min(data.len());
    Some(Usb {
        bus: le16(b, 12)?,
        device: b[11] as u16,
        endpoint: ep & 0x7f,
        to_host,
        transfer: b[9],
        data: if useful { &data[..len] } else { &[] },
    })
}

fn usbpcap(b: &[u8]) -> Option<Usb<'_>> {
    let head = le16(b, 0)? as usize;
    let len = le32(b, 23)? as usize;
    let data = b.get(head.max(27)..)?;
    let ep = b[21];
    Some(Usb {
        bus: le16(b, 17)?,
        device: le16(b, 19)?,
        endpoint: ep & 0x7f,
        // Bit 0 of `info` is set when the packet travels from the device to the host.
        to_host: b[16] & 1 != 0,
        transfer: b[22],
        data: &data[..len.min(data.len())],
    })
}

pub fn port_name(tcp: bool, a: u16, b: u16) -> Option<&'static str> {
    let of = |p: u16| {
        Some(match (tcp, p) {
            (_, 53) => "DNS",
            (true, 80 | 8080 | 8000) => "HTTP",
            (true, 443 | 8443) => "TLS",
            (true, 20 | 21) => "FTP",
            (true, 22) => "SSH",
            (true, 23) => "Telnet",
            (true, 25 | 587 | 2525) => "SMTP",
            (true, 110) => "POP3",
            (true, 143) => "IMAP",
            (true, 139 | 445) => "SMB",
            (true, 1883) => "MQTT",
            (true, 502) => "Modbus",
            (true, 3306) => "MySQL",
            (true, 3389) => "RDP",
            (true, 6667) => "IRC",
            (false, 67 | 68) => "DHCP",
            (false, 69) => "TFTP",
            (false, 123) => "NTP",
            (false, 137 | 138) => "NetBIOS",
            (false, 161 | 162) => "SNMP",
            (false, 443) => "QUIC",
            (false, 514) => "Syslog",
            (false, 1900) => "SSDP",
            (false, 5353) => "mDNS",
            (false, 5355) => "LLMNR",
            _ => return None,
        })
    };
    of(b).or_else(|| of(a))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(op: u8, sender: [u8; 4], target_mac: [u8; 6], target: [u8; 4]) -> Vec<u8> {
        let mut b = vec![0xff; 12];
        b.extend([8, 6, 0, 1, 8, 0, 6, 4, 0, op, 2, 0, 0, 0, 0, 0xab]);
        b.extend(sender);
        b.extend(target_mac);
        b.extend(target);
        b
    }

    #[test]
    fn arp_is_described() {
        let (a, b, none) = ([10, 0, 2, 15], [10, 0, 2, 3], [0; 6]);
        let text = |p: &[u8]| match dissect(1, p) {
            Layer::Arp(x) => x.describe(),
            l => format!("{l:?}"),
        };
        assert_eq!(text(&packet(1, a, none, b)), "Who has 10.0.2.3? Tell 10.0.2.15");
        assert_eq!(text(&packet(2, a, [1; 6], b)), "10.0.2.15 is at 02:00:00:00:00:ab");
        assert_eq!(text(&packet(1, a, none, a)), "ARP Announcement for 10.0.2.15");
        assert_eq!(text(&packet(2, a, [1; 6], a)), "Gratuitous ARP for 10.0.2.15 (Reply)");
        assert_eq!(text(&packet(1, [0; 4], none, b)), "Who has 10.0.2.3? (ARP Probe)");
        // Cut off in the middle: still recognized as ARP, without details.
        assert!(matches!(dissect(1, &packet(1, a, none, b)[..30]), Layer::Other("ARP")));
    }
}
