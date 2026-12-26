//! Automatic analysis of packet captures for CTF forensics.

pub mod capture;
pub mod decode;
pub mod detect;
pub mod dns;
pub mod files;
pub mod flags;
pub mod flow;
pub mod http;
pub mod i18n;
pub mod net;
pub mod report;
pub mod server;
pub mod settings;
pub mod usb;

use capture::Capture;
use files::{File, Files};
use flow::{Flow, Flows, TcpInfo};
use net::{Ip, Layer, Trans};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::fmt::Display;
use std::net::IpAddr;
use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Flag,
    High,
    Medium,
    Low,
    Info,
}

/// One result. Texts are stored as translation keys, so the language can change at any time.
#[derive(Debug, Clone)]
pub struct Finding {
    pub key: &'static str,
    pub severity: Severity,
    pub params: BTreeMap<&'static str, String>,
    pub packets: Vec<u32>,
    /// Wireshark display filter that shows the evidence.
    pub filter: String,
    /// Decoding steps that produced `output`.
    pub steps: Vec<&'static str>,
    pub output: Vec<u8>,
    pub file: Option<usize>,
    pub device: Option<usize>,
}

impl Finding {
    pub fn new(key: &'static str, severity: Severity, packets: Vec<u32>, filter: String) -> Self {
        Finding { key, severity, params: BTreeMap::new(), packets, filter, steps: vec![], output: vec![], file: None, device: None }
    }

    pub fn with(mut self, name: &'static str, value: impl Display) -> Self {
        self.params.insert(name, value.to_string());
        self
    }
}

#[derive(Debug, Clone)]
pub struct Icmp {
    pub pkt: u32,
    pub src: IpAddr,
    pub dst: IpAddr,
    pub kind: u8,
    pub v6: bool,
    pub id: u16,
    pub seq: u16,
    pub payload: Vec<u8>,
}

/// Header fields that challenges like to hide data in.
#[derive(Debug, Clone)]
pub struct Head {
    pub pkt: u32,
    pub ts: i64,
    pub src: IpAddr,
    pub dst: IpAddr,
    pub proto: u8,
    pub ttl: u8,
    pub ip_id: u16,
    pub len: u32,
    /// Ports, or zero.
    pub a: u32,
    pub b: u32,
    pub seq: u32,
    pub window: u16,
    pub code: u8,
    pub syn: bool,
}

#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Flag formats as understood by ustrings, such as `picoCTF{...}`. Empty: common formats.
    pub formats: Vec<String>,
    pub xor: bool,
}

/// Everything known about one capture.
pub struct Analysis {
    pub name: String,
    /// For a capture found inside another one: index of the outer capture and the file in it.
    pub parent: Option<(usize, usize)>,
    pub capture: Capture,
    pub flows: Vec<Flow>,
    pub http: Vec<http::Message>,
    pub dns: Vec<dns::Message>,
    pub usb: Vec<usb::Device>,
    pub files: Vec<File>,
    pub findings: Vec<Finding>,
    pub protocols: BTreeMap<&'static str, u64>,
    pub hosts: Vec<(IpAddr, u64, u64)>,
    pub ordered: bool,
}

pub struct Report {
    /// The opened capture first, followed by captures found inside it.
    pub captures: Vec<Analysis>,
    pub elapsed: f64,
}

const MAX_CAPTURES: usize = 16;
const MAX_HEADS: usize = 2_000_000;

pub fn analyze(name: &str, data: Vec<u8>, opt: &Options) -> Result<Report, String> {
    let t0 = Instant::now();
    flags::check(opt)?;
    let mut captures = vec![analyze_one(name, data, None, opt)?];
    let mut i = 0;
    while i < captures.len() {
        for f in 0..captures[i].files.len() {
            let file = &captures[i].files[f];
            if !matches!(file.ext, "pcap" | "pcapng") || captures.len() >= MAX_CAPTURES {
                continue;
            }
            if let Ok(inner) = analyze_one(&file.name, file.data.clone(), Some((i, f)), opt) {
                let found = Finding::new("nested", Severity::High, vec![file.pkt], file.filter.clone())
                    .with("name", &file.name)
                    .with("packets", inner.capture.packets.len());
                // This says everything the plain file finding would.
                captures[i].findings.retain(|x| x.key != "file.found" || x.file != Some(f));
                captures[i].findings.push(Finding { file: Some(f), ..found });
                captures.push(inner);
            }
        }
        captures[i].findings.sort_by_key(|f| f.severity);
        i += 1;
    }
    Ok(Report { captures, elapsed: t0.elapsed().as_secs_f64() })
}

/// First pass over the packets.
#[derive(Default)]
struct Pass {
    flows: Flows,
    dns: Vec<dns::Message>,
    icmp: Vec<Icmp>,
    heads: Vec<Head>,
    usb: usb::Collector,
    protocols: BTreeMap<&'static str, u64>,
    hosts: HashMap<IpAddr, (u64, u64)>,
    /// Fragments of one IP packet: (offset, data, is last).
    fragments: HashMap<(IpAddr, IpAddr, u32, u8), Vec<(usize, Vec<u8>, bool)>>,
}

impl Pass {
    fn ip(&mut self, ip: &Ip, pkt: u32, ts: i64) {
        for a in [ip.src, ip.dst] {
            let h = self.hosts.entry(a).or_default();
            h.0 += 1;
            h.1 += ip.payload.len() as u64;
        }
        if let Some(f) = ip.frag {
            let key = (ip.src, ip.dst, f.id, f.proto);
            if self.fragments.len() < 10_000 {
                self.fragments.entry(key).or_default().push((f.offset, ip.payload.to_vec(), !f.more));
            }
            if let Some(whole) = self.reassemble(&key) {
                let (trans, payload) = net::transport(f.proto, &whole);
                let whole_ip = Ip { frag: None, trans, payload, ..*ip };
                self.transport(&whole_ip, pkt, ts);
            }
            return;
        }
        self.transport(ip, pkt, ts);
    }

    fn reassemble(&mut self, key: &(IpAddr, IpAddr, u32, u8)) -> Option<Vec<u8>> {
        let parts = self.fragments.get_mut(key)?;
        parts.sort_by_key(|p| p.0);
        let mut whole = vec![];
        for (off, data, _) in parts.iter() {
            if *off > whole.len() {
                return None;
            }
            whole.truncate(*off);
            whole.extend_from_slice(data);
        }
        if !parts.iter().any(|p| p.2) || whole.len() > 65_535 {
            return None;
        }
        self.fragments.remove(key);
        Some(whole)
    }

    fn transport(&mut self, ip: &Ip, pkt: u32, ts: i64) {
        let mut head = Head { pkt, ts, src: ip.src, dst: ip.dst, proto: 0, ttl: ip.ttl, ip_id: ip.id, len: ip.payload.len() as u32, a: 0, b: 0, seq: 0, window: 0, code: 0, syn: false };
        match ip.trans {
            Trans::Tcp { sport, dport, seq, flags, window, .. } => {
                let syn = flags & (net::SYN | net::ACK) == net::SYN;
                head = Head { proto: 6, a: sport as u32, b: dport as u32, seq, window, syn, ..head };
                self.flows.add((ip.src, sport), (ip.dst, dport), Some(TcpInfo { seq, flags }), ip.payload, pkt);
            }
            Trans::Udp { sport, dport } => {
                head = Head { proto: 17, a: sport as u32, b: dport as u32, ..head };
                self.flows.add((ip.src, sport), (ip.dst, dport), None, ip.payload, pkt);
                if [sport, dport].iter().any(|p| matches!(p, 53 | 5353 | 5355)) {
                    self.dns.extend(dns::parse(ip.payload, pkt, ip.src, ip.dst));
                }
            }
            Trans::Icmp { kind, code, id, seq, v6 } => {
                head = Head { proto: if v6 { 58 } else { 1 }, code, ..head };
                self.icmp.push(Icmp { pkt, src: ip.src, dst: ip.dst, kind, v6, id, seq, payload: ip.payload.to_vec() });
                *self.protocols.entry("ICMP").or_default() += 1;
                // Neighbour discovery is constant background noise.
                if v6 && kind >= 130 {
                    return;
                }
            }
            Trans::Other(_) => *self.protocols.entry("Other IP").or_default() += 1,
        }
        if self.heads.len() < MAX_HEADS {
            self.heads.push(head);
        }
    }
}

fn analyze_one(name: &str, data: Vec<u8>, parent: Option<(usize, usize)>, opt: &Options) -> Result<Analysis, String> {
    let capture = Capture::parse(data)?;
    let mut pass = Pass::default();
    for (i, p) in capture.packets.iter().enumerate() {
        let n = i as u32 + 1;
        match net::dissect(p.link, capture.bytes(p)) {
            Layer::Ip(ip) => pass.ip(&ip, n, p.ts),
            Layer::Usb(u) => {
                *pass.protocols.entry("USB").or_default() += 1;
                pass.usb.add(&u, n);
            }
            Layer::Arp(_) => *pass.protocols.entry("ARP").or_default() += 1,
            Layer::Other(kind) => *pass.protocols.entry(kind).or_default() += 1,
        }
    }
    let Pass { mut flows, dns, icmp, heads, usb, mut protocols, hosts, .. } = pass;
    flows.finish();
    let flows = flows.list;
    for f in &flows {
        *protocols.entry(f.proto).or_default() += f.packets as u64;
    }
    let ordered = capture.packets.windows(2).all(|w| w[0].ts <= w[1].ts);

    let mut http_msgs = vec![];
    for (i, f) in flows.iter().enumerate().filter(|(_, f)| f.proto == "HTTP") {
        http::parse_flow(i, f, &mut http_msgs);
    }
    let mut files = Files::default();
    files::from_http(&mut files, &http_msgs, &flows);
    let mut used = files::from_ftp(&mut files, &flows);
    used.extend(files::from_tftp(&mut files, &flows));
    for (i, f) in flows.iter().enumerate() {
        match f.proto {
            "SMTP" | "POP3" | "IMAP" => files::from_mail(&mut files, f),
            "HTTP" | "TLS" | "SSH" | "QUIC" => {}
            _ if !used.contains(&i) => {
                files::from_raw(&mut files, f);
            }
            _ => {}
        }
    }

    for f in flows.iter().filter(|f| !matches!(f.proto, "TLS" | "SSH" | "QUIC" | "SMB")) {
        files::from_middle(&mut files, f);
    }
    let in_pings = files::from_icmp(&mut files, &icmp);

    let mut findings = capture_findings(&capture, ordered);
    let usb = usb.finish();
    for (i, d) in usb.iter().enumerate() {
        let packets = vec![d.first];
        let base = |key| Finding::new(key, Severity::High, packets.clone(), d.filter.clone()).with("device", &d.address);
        let mut f = match d.kind {
            usb::Kind::Keyboard => {
                let f = base("usb.keyboard").with("count", d.presses);
                Finding { output: d.text.clone().into_bytes(), ..f }
            }
            _ => base(if d.kind == usb::Kind::Mouse { "usb.mouse" } else { "usb.tablet" }).with("count", d.strokes().len()).with("points", d.points.len()),
        };
        f.device = Some(i);
        findings.push(f);
    }
    detect::dns(&dns, &mut findings);
    let pings: Vec<Icmp> = icmp.iter().filter(|m| !in_pings.contains(&m.pkt)).cloned().collect();
    detect::icmp(&pings, &mut findings);
    let clients: Vec<IpAddr> = flows.iter().map(|f| f.client.0).collect();
    detect::http(&http_msgs, &clients, &mut findings);
    detect::headers(&heads, ordered, &mut findings);

    // Decoded data that is itself a file goes through the same steps as transferred files.
    for f in &mut findings {
        if let Some((ext, _)) = decode::magic(&f.output) {
            f.file = files.add(&format!("decoded-{}.{ext}", f.packets.first().unwrap_or(&0)), "decoded", f.packets.first().copied().unwrap_or(0), f.filter.clone(), f.output.clone(), false);
        }
    }
    files.unpack();
    let files = files.list;
    // Many files of the same kind and origin become one finding.
    let mut kinds: BTreeMap<(&str, &str), Vec<usize>> = BTreeMap::new();
    for (i, f) in files.iter().enumerate().filter(|(_, f)| f.notable && f.locked.is_empty()) {
        kinds.entry((f.source, f.ext)).or_default().push(i);
    }
    kinds.retain(|_, v| v.len() > 6);
    for ((source, ext), list) in &kinds {
        let packets = list.iter().map(|&i| files[i].pkt).collect();
        let mut f = Finding::new("file.many", Severity::High, packets, String::new()).with("count", list.len()).with("type", ext).with("source", format!("@source.{source}"));
        f.output = list.iter().map(|&i| files[i].name.as_str()).collect::<Vec<_>>().join("\n").into_bytes();
        findings.push(f);
    }
    for (i, file) in files.iter().enumerate().filter(|(_, f)| f.notable && (!f.locked.is_empty() || !kinds.contains_key(&(f.source, f.ext)))) {
        let locked = !file.locked.is_empty();
        let severity = match file.ext {
            _ if locked => Severity::High,
            "txt" | "pem" if file.source == "http" => Severity::Low,
            _ if matches!(file.source, "raw_tcp" | "raw_udp" | "icmp" | "archive" | "ftp" | "tftp" | "upload" | "mail" | "http_parts") => Severity::High,
            _ => Severity::Medium,
        };
        let mut f = Finding::new(if locked { "file.locked" } else { "file.found" }, severity, vec![file.pkt], file.filter.clone())
            .with("name", &file.name)
            .with("size", ultimate_strings::output::human_size(file.data.len() as u64))
            .with("type", file.ext)
            .with("source", format!("@source.{}", file.source))
            .with("entries", file.locked.join(", "));
        f.file = Some(i);
        if file.data.len() <= 4096 && decode::is_text(&file.data) {
            f.output = file.data.clone();
        }
        findings.push(f);
    }

    let mut hosts: Vec<(IpAddr, u64, u64)> = hosts.into_iter().map(|(a, (p, b))| (a, p, b)).collect();
    hosts.sort_by_key(|h| (std::cmp::Reverse(h.1), h.0));
    let mut a = Analysis { name: name.into(), parent, capture, flows, http: http_msgs, dns, usb, files, findings, protocols, hosts, ordered };
    let found = flags::hunt(&a, &icmp, opt)?;
    a.findings.extend(found);
    a.findings.sort_by_key(|f| f.severity);
    Ok(a)
}

fn capture_findings(c: &Capture, ordered: bool) -> Vec<Finding> {
    let mut out = vec![];
    for (pkt, text) in &c.comments {
        let severity = if detect::find_flag(text.as_bytes()).is_some() { Severity::High } else { Severity::Medium };
        let mut f = Finding::new("capture.comment", severity, if *pkt > 0 { vec![*pkt] } else { vec![] }, "frame.comment".into());
        f.output = text.clone().into_bytes();
        out.push(f);
    }
    if !c.secrets.is_empty() {
        let mut f = Finding::new("capture.secrets", Severity::High, vec![], "tls".into());
        f.output = c.secrets.clone();
        out.push(f);
    }
    if let Some(at) = c.truncated_at {
        out.push(Finding::new("capture.truncated", Severity::Medium, vec![], String::new()).with("offset", format!("{at:#x}")).with("packets", c.packets.len()));
    }
    // Real captures contain a few swapped packets; shuffled ones are a different matter.
    let n = c.packets.windows(2).filter(|w| w[0].ts > w[1].ts).count();
    if !ordered && n * 20 >= c.packets.len() {
        out.push(Finding::new("capture.order", Severity::Low, vec![], String::new()).with("count", n));
    }
    out
}
