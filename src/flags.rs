//! Flag search with the ustrings engine, over reassembled data rather than single packets.

use crate::{detect, Analysis, Finding, Icmp, Options, Severity};
use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;
use ultimate_strings::output::{build, SortBy};
use ultimate_strings::scan::ScanCfg;
use ultimate_strings::{scan_bytes, Plan, Query};

const MAX_SIMILAR: usize = 15;

struct Hit {
    /// Complete value, including the part of the prefix that the search did not ask for.
    value: String,
    /// Length in the searched data.
    len: usize,
    offset: usize,
    via: Option<String>,
    section: &'static str,
}

fn plan(opt: &Options) -> Result<Plan, String> {
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get());
    let section: &[&str] = if opt.formats.is_empty() { &["flag", "flag-fragment", "flag-like"] } else { &[] };
    let query = Query {
        format_flag: opt.formats.clone(),
        xor: opt.xor,
        keyword: vec![],
        regex: vec![],
        section: section.iter().map(|s| s.to_string()).collect(),
        carve: false,
        no_decode: false,
        cfg: ScanCfg { min_len: 4, ascii: true, utf16le: true, utf16be: false },
    };
    Plan::build(&query, threads)
}

/// Reports a wrong flag format before any time is spent on the capture.
pub fn check(opt: &Options) -> Result<(), String> {
    plan(opt).map(|_| ()).map_err(|_| "bad_format".into())
}

fn search(data: &[u8], plan: &Plan) -> Vec<Hit> {
    let (found, _) = scan_bytes(data, plan, false);
    let mut out = vec![];
    for s in build(found, &plan.engine, SortBy::Offset, false) {
        if !matches!(s.def.id, "flag" | "flag-fragment" | "flag-like") {
            continue;
        }
        for f in s.findings {
            let (value, offset) = widen(data, &f.value, f.offset as usize, f.via.as_deref());
            out.push(Hit { value, len: f.value.len(), offset, via: f.via, section: s.def.id });
        }
    }
    out
}

fn rot13(b: u8) -> u8 {
    match b {
        b'a'..=b'z' => (b - b'a' + 13) % 26 + b'a',
        b'A'..=b'Z' => (b - b'A' + 13) % 26 + b'A',
        _ => b,
    }
}

/// A search for `CTF{` also finds `picoCTF{`; this restores the beginning of the word.
fn widen(data: &[u8], value: &[u8], offset: usize, via: Option<&str>) -> (String, usize) {
    let same = |b: u8| b;
    let text = String::from_utf8_lossy(value).into_owned();
    let (undo, offset): (&dyn Fn(u8) -> u8, usize) = if data.get(offset..offset + value.len()) == Some(value) {
        (&same, offset)
    } else if via == Some("rot13") {
        // For ROT13 the engine reports where the text begins, not the flag inside it.
        let hidden: Vec<u8> = value.iter().map(|&b| rot13(b)).collect();
        match memchr::memmem::find(&data[offset..], &hidden) {
            Some(i) => (&rot13, offset + i),
            None => return (text, offset),
        }
    } else {
        return (text, offset);
    };
    let more = data[..offset].iter().rev().take(20).take_while(|b| b.is_ascii_alphanumeric() || **b == b'_').count();
    let start: String = data[offset - more..offset].iter().map(|&b| undo(b) as char).collect();
    // Twenty characters without a word boundary are encoded data, not the name of a competition.
    if more == 20 { (text, offset) } else { (start + &text, offset - more) }
}

/// Where a piece of searched data came from.
enum Origin {
    Finding(usize),
    File(usize),
    Stream(usize, usize),
    Http(usize),
    Icmp(Vec<(usize, u32)>, String),
}

pub fn hunt(a: &Analysis, icmp: &[Icmp], opt: &Options) -> Result<Vec<Finding>, String> {
    let mut data: Vec<u8> = vec![];
    let mut origins: Vec<(usize, Origin)> = vec![];
    let mut add = |bytes: &[u8], origin: Origin| {
        if !bytes.is_empty() {
            origins.push((data.len(), origin));
            data.extend_from_slice(bytes);
            // Keeps text of different origins from being read as one string.
            data.extend_from_slice(&[0; 16]);
        }
    };
    // The first origin of a value is reported, so the most telling ones come first.
    for (i, f) in a.findings.iter().enumerate().filter(|(_, f)| f.file.is_none()) {
        add(&f.output, Origin::Finding(i));
    }
    for (i, f) in a.files.iter().enumerate().filter(|(_, f)| f.source != "http" && !matches!(f.ext, "pcap" | "pcapng")) {
        add(&f.data, Origin::File(i));
    }
    for (i, f) in a.flows.iter().enumerate() {
        for (side, d) in f.dirs.iter().enumerate() {
            add(&d.data, Origin::Stream(i, side));
        }
    }
    // Bodies that had to be unpacked first; the others are already part of the stream.
    for (i, m) in a.http.iter().enumerate().filter(|(_, m)| m.header("content-encoding").is_some() || m.header("transfer-encoding").is_some()) {
        add(&m.body, Origin::Http(i));
    }
    let mut pings: BTreeMap<(IpAddr, IpAddr), (Vec<u8>, Vec<(usize, u32)>)> = BTreeMap::new();
    for m in icmp {
        let e = pings.entry((m.src, m.dst)).or_default();
        e.1.push((e.0.len(), m.pkt));
        e.0.extend_from_slice(&m.payload);
    }
    for ((src, dst), (bytes, at)) in pings {
        add(&bytes, Origin::Icmp(at, format!("{src} → {dst}")));
    }

    let plan = plan(opt)?;
    let mut out = vec![];
    let mut seen: HashSet<String> = HashSet::new();
    // Text that a detector already decoded needs no known prefix to be recognized.
    if opt.formats.is_empty() {
        for (i, f) in a.findings.iter().enumerate().filter(|(_, f)| !matches!(f.key, "file.found" | "icmp.repeat")) {
            if let Some(flag) = detect::find_flag(&f.output) {
                if seen.insert(flag.clone()) {
                    out.push(from_finding(a, i, flag, "flag", None));
                }
            }
        }
    }
    let mut similar = 0;
    for hit in search(&data, &plan) {
        if hit.section == "flag-like" {
            similar += 1;
            if similar > MAX_SIMILAR {
                continue;
            }
        }
        if !seen.insert(hit.value.clone()) {
            continue;
        }
        // Low-confidence shapes often repeat a flag that is already listed.
        if hit.section == "flag-like" {
            let turned: String = hit.value.bytes().map(|b| rot13(b) as char).collect();
            if seen.contains(&turned) || seen.iter().any(|s| s.len() > hit.value.len() && s.contains(&hit.value)) {
                continue;
            }
        }
        let i = origins.partition_point(|o| o.0 <= hit.offset).saturating_sub(1);
        let Some((start, origin)) = origins.get(i) else { continue };
        let at = hit.offset - start;
        out.push(describe(a, origin, at, hit));
    }
    // Whatever is outside of IP conversations: link-layer data, damaged packets, block comments.
    for hit in search(&a.capture.data, &plan) {
        if hit.section == "flag" && seen.insert(hit.value.clone()) {
            let pkt = a.capture.packet_at(hit.offset);
            let filter = pkt.map_or(String::new(), |p| format!("frame.number == {p}"));
            out.push(make(&hit.value, hit.section, hit.via, pkt.into_iter().collect(), filter, format!("@where.raw|{:#x}", hit.offset)));
        }
    }
    Ok(out)
}

fn make(value: &str, section: &str, via: Option<String>, packets: Vec<u32>, filter: String, place: String) -> Finding {
    let (key, severity) = match section {
        "flag" => ("flag.found", Severity::Flag),
        "flag-fragment" => ("flag.fragment", Severity::Medium),
        // Without spaces or code symbols it is very likely a flag of a competition we do not know.
        _ if strong(value) => ("flag.similar", Severity::High),
        _ => ("flag.similar", Severity::Low),
    };
    let how = via.unwrap_or_else(|| "@via.plain".to_string());
    let mut f = Finding::new(key, severity, packets, filter).with("flag", value).with("where", place).with("how", how);
    f.output = value.as_bytes().to_vec();
    f
}

fn strong(value: &str) -> bool {
    let Some((name, inner)) = value.split_once('{').and_then(|(n, i)| Some((n, i.strip_suffix('}')?))) else { return false };
    let known = inner.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-!?@.$".contains(&b));
    name.len() >= 3 && name.bytes().all(|b| b.is_ascii_alphanumeric()) && inner.len() >= 8 && known && inner.contains('_') && inner.bytes().any(|b| b.is_ascii_digit())
}

fn from_finding(a: &Analysis, i: usize, value: String, section: &str, via: Option<String>) -> Finding {
    let src = &a.findings[i];
    let how = via.or_else(|| (!src.steps.is_empty()).then(|| src.steps.join(" → ")));
    let mut f = make(&value, section, how, src.packets.clone(), src.filter.clone(), format!("@{}.short", src.key));
    f.device = src.device;
    f
}

fn describe(a: &Analysis, origin: &Origin, at: usize, hit: Hit) -> Finding {
    match origin {
        Origin::Finding(i) => from_finding(a, *i, hit.value, hit.section, hit.via),
        Origin::File(i) => {
            let f = &a.files[*i];
            let mut out = make(&hit.value, hit.section, hit.via, vec![f.pkt], f.filter.clone(), format!("@where.file|{}", f.name));
            out.file = Some(*i);
            out
        }
        Origin::Stream(i, side) => {
            let f = &a.flows[*i];
            let packets = f.dirs[*side].packets_in(at, at + hit.len);
            make(&hit.value, hit.section, hit.via, packets, f.filter(), format!("@where.stream|{}|{}", i, f.label())).with("flow", i)
        }
        Origin::Http(i) => {
            let m = &a.http[*i];
            make(&hit.value, hit.section, hit.via, vec![m.pkt], a.flows[m.flow].filter(), format!("@where.http|{}", m.flow)).with("flow", m.flow)
        }
        Origin::Icmp(index, label) => {
            let p = index[index.partition_point(|x| x.0 <= at).saturating_sub(1)].1;
            make(&hit.value, hit.section, hit.via, vec![p], format!("frame.number == {p}"), format!("@where.icmp|{label}"))
        }
    }
}
