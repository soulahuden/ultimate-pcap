//! Results as terminal text, JSON, and extracted files.

use crate::i18n::{self, fmt, t, Lang};
use crate::net::{dissect, Layer, Trans};
use crate::{decode, dns, flow, usb, Analysis, Finding, Report, Severity};
use serde_json::{json, Value};
use std::io::{self, Write};
use std::net::IpAddr;
use std::path::Path;
use ultimate_strings::output::human_size;

const MAX_ROWS: usize = 5000;
const MAX_TEXT: usize = 64 << 10;

/// `2026-05-08 01:25:24.166629` in UTC.
pub fn time(ns: i64) -> String {
    let secs = ns.div_euclid(1_000_000_000);
    let (days, s) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Civil date from a day count, with years starting in March.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{:02} {:02}:{:02}:{:02}.{:06}", doy - (153 * mp + 2) / 5 + 1, s / 3600, s / 60 % 60, s % 60, ns.rem_euclid(1_000_000_000) / 1000)
}

fn span(a: &Analysis) -> (i64, i64) {
    let ts = || a.capture.packets.iter().map(|p| p.ts);
    (ts().min().unwrap_or(0), ts().max().unwrap_or(0))
}

/// Removes everything a terminal could act on.
fn clean(s: &str) -> String {
    s.chars().map(|c| if c == '\t' { ' ' } else if c.is_control() || matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') { '·' } else { c }).collect()
}

pub struct Style {
    pub color: bool,
    pub all: bool,
}

impl Style {
    fn paint(&self, code: &str, s: &str) -> String {
        if self.color { format!("\x1b[{code}m{s}\x1b[0m") } else { s.to_string() }
    }
}

fn look(s: Severity) -> (&'static str, &'static str) {
    match s {
        Severity::Flag => ("1;92", "sev.flag"),
        Severity::High => ("1;91", "sev.high"),
        Severity::Medium => ("1;93", "sev.medium"),
        Severity::Low => ("1;94", "sev.low"),
        Severity::Info => ("90", "sev.info"),
    }
}

pub fn render(out: &mut impl Write, rep: &Report, lang: Lang, st: &Style) -> io::Result<()> {
    writeln!(out, "\n {}  {}", st.paint("1;96", "ULTIMATE PCAP"), st.paint("90", concat!("v", env!("CARGO_PKG_VERSION"))))?;
    writeln!(out, " {}", st.paint("90", &"─".repeat(76)))?;
    for (i, a) in rep.captures.iter().enumerate() {
        if i > 0 {
            writeln!(out, "\n {}", st.paint("1", &fmt(lang, "cli.inside", &[&clean(&a.name)])))?;
        }
        let (from, to) = span(a);
        let mut protocols: Vec<_> = a.protocols.iter().collect();
        protocols.sort_by_key(|p| std::cmp::Reverse(p.1));
        let protocols: Vec<String> = protocols.iter().take(8).map(|(k, v)| format!("{k} {v}")).collect();
        let size = human_size(a.capture.data.len() as u64);
        for (key, v) in [
            ("cli.packets", format!("{} ({}, {size}, {:.2} s)", a.capture.packets.len(), a.capture.format, rep.elapsed)),
            ("cli.time", format!("{} UTC, {:.1} s", &time(from)[..19], (to - from) as f64 / 1e9)),
            ("cli.protocols", protocols.join(", ")),
            ("cli.findings", a.findings.len().to_string()),
        ] {
            // Sizes and times of an inner capture would only repeat the outer one.
            writeln!(out, " {} {v}", st.paint("90", &format!("{:<11}", t(lang, key))))?;
        }
        if a.findings.is_empty() && rep.captures.len() == 1 {
            writeln!(out, "\n {}", t(lang, "cli.none"))?;
        }
        let limit = if st.all { usize::MAX } else { 30 };
        for f in a.findings.iter().take(limit) {
            render_finding(out, f, lang, st)?;
        }
        if a.findings.len() > limit {
            writeln!(out, "\n {}", st.paint("90", &fmt(lang, "cli.more", &[&(a.findings.len() - limit).to_string()])))?;
        }
    }
    writeln!(out)
}

fn render_finding(out: &mut impl Write, f: &Finding, lang: Lang, st: &Style) -> io::Result<()> {
    let (color, label) = look(f.severity);
    let (title, about) = i18n::finding(lang, f);
    writeln!(out, "\n {} {}", st.paint(color, &format!("[{}]", t(lang, label).to_uppercase())), st.paint("1", &clean(&title)))?;
    writeln!(out, "   {}", clean(&about))?;
    if !f.steps.is_empty() && f.severity != Severity::Flag {
        writeln!(out, "   {} {}", st.paint("90", t(lang, "cli.steps")), f.steps.join(" → "))?;
    }
    // A flag is already the title.
    if !f.output.is_empty() && !f.key.starts_with("flag.") {
        let shown = if st.all { f.output.len() } else { 600.min(f.output.len()) };
        if decode::is_text(&f.output) {
            let text = String::from_utf8_lossy(&f.output[..shown]).into_owned();
            for l in text.lines().take(if st.all { usize::MAX } else { 12 }) {
                writeln!(out, "   {} {}", st.paint(color, "│"), clean(l))?;
            }
            if shown < f.output.len() {
                writeln!(out, "   {}", st.paint("90", &fmt(lang, "cli.cut", &[&(f.output.len() - shown).to_string()])))?;
            }
        } else {
            writeln!(out, "   {} {}", st.paint(color, "│"), fmt(lang, "cli.binary", &[&f.output.len().to_string()]))?;
        }
    }
    if matches!(f.key, "usb.mouse" | "usb.tablet") {
        writeln!(out, "   {}", t(lang, "cli.drawing"))?;
    }
    if !f.packets.is_empty() {
        let mut list: Vec<String> = f.packets.iter().take(8).map(|p| p.to_string()).collect();
        if f.packets.len() > 8 {
            list.push(format!("… ({})", f.packets.len()));
        }
        writeln!(out, "   {} {}", st.paint("90", t(lang, "cli.packet")), list.join(", "))?;
    }
    if !f.filter.is_empty() {
        writeln!(out, "   {} {}", st.paint("90", t(lang, "cli.filter")), clean(&f.filter))?;
    }
    Ok(())
}

pub fn text_or_hex(d: &[u8], max: usize) -> Value {
    let cut = d.len() > max;
    let part = &d[..d.len().min(max)];
    // A cut may fall inside a multi-byte character.
    let valid = std::str::from_utf8(part).map_or_else(|e| if part.len() - e.valid_up_to() < 4 { e.valid_up_to() } else { 0 }, str::len);
    if valid > 0 && decode::is_text(&part[..valid]) {
        json!({ "text": String::from_utf8_lossy(&part[..valid]), "cut": cut, "size": d.len() })
    } else {
        json!({ "hex": hexdump(&d[..d.len().min(max / 4)]), "cut": d.len() > max / 4, "size": d.len() })
    }
}

pub fn hexdump(d: &[u8]) -> String {
    let mut s = String::with_capacity(d.len() * 5);
    for (i, row) in d.chunks(16).enumerate() {
        let hex: Vec<String> = row.iter().map(|b| format!("{b:02x}")).collect();
        let text: String = row.iter().map(|&b| if (0x20..0x7f).contains(&b) { b as char } else { '.' }).collect();
        s.push_str(&format!("{:08x}  {:<47}  {text}\n", i * 16, hex.join(" ")));
    }
    s
}

pub fn finding_json(id: usize, f: &Finding, lang: Lang) -> Value {
    let (title, about) = i18n::finding(lang, f);
    json!({
        "id": id,
        "key": f.key,
        "severity": f.severity,
        "title": title,
        "about": about,
        "packets": f.packets.iter().take(500).collect::<Vec<_>>(),
        "packet_count": f.packets.len(),
        "filter": f.filter,
        "steps": f.steps,
        "output": if f.output.is_empty() { Value::Null } else { text_or_hex(&f.output, MAX_TEXT) },
        "file": f.file,
        "device": f.device,
        "stream": f.params.get("flow").and_then(|s| s.parse::<usize>().ok()),
    })
}

pub fn analysis_json(a: &Analysis, lang: Lang) -> Value {
    let (from, to) = span(a);
    let mut protocols: Vec<_> = a.protocols.iter().collect();
    protocols.sort_by_key(|p| std::cmp::Reverse(p.1));
    json!({
        "name": a.name,
        "parent": a.parent.map(|p| p.0),
        "format": a.capture.format,
        "size": a.capture.data.len(),
        "packets": a.capture.packets.len(),
        "start": time(from),
        "duration": (to - from) as f64 / 1e9,
        "protocols": protocols,
        "hosts": a.hosts.iter().take(50).map(|h| json!({ "address": h.0, "packets": h.1, "bytes": h.2 })).collect::<Vec<_>>(),
        "findings": a.findings.iter().enumerate().map(|(i, f)| finding_json(i, f, lang)).collect::<Vec<_>>(),
        "stream_count": a.flows.len(),
        "streams": a.flows.iter().enumerate().take(MAX_ROWS).map(|(i, f)| json!({
            "id": i, "proto": f.proto, "tcp": f.tcp, "client": flow::endpoint(&f.client), "server": flow::endpoint(&f.server),
            "packets": f.packets, "sent": f.dirs[0].data.len(), "received": f.dirs[1].data.len(), "first": f.first,
        })).collect::<Vec<_>>(),
        "files": a.files.iter().enumerate().map(|(i, f)| json!({
            "id": i, "name": f.name, "type": f.ext, "mime": f.mime, "size": f.data.len(), "sha256": f.sha256,
            "source": t(lang, &format!("source.{}", f.source)), "packet": f.pkt, "parent": f.parent, "locked": f.locked,
        })).collect::<Vec<_>>(),
        "usb": a.usb.iter().enumerate().map(|(i, d)| json!({
            "id": i, "address": d.address, "kind": d.kind, "reports": d.reports, "text": d.text, "keys": d.keys, "strokes": d.strokes().len(),
        })).collect::<Vec<_>>(),
        "dns_count": a.dns.len(),
        "dns": a.dns.iter().take(MAX_ROWS).map(|m| json!({
            "packet": m.pkt, "client": if m.response { m.dst } else { m.src }, "response": m.response, "name": m.name, "type": dns::type_name(m.qtype),
            "answers": m.answers.iter().map(|x| format!("{} {}", dns::type_name(x.0), clean(&String::from_utf8_lossy(&x.1)))).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
    })
}

pub fn to_json(rep: &Report, lang: Lang) -> Value {
    json!({ "elapsed": rep.elapsed, "captures": rep.captures.iter().map(|a| analysis_json(a, lang)).collect::<Vec<_>>() })
}

struct Row {
    src: String,
    dst: String,
    proto: &'static str,
    info: String,
}

fn row(a: &Analysis, n: u32) -> Option<Row> {
    let p = a.capture.packets.get((n as usize).checked_sub(1)?)?;
    let b = a.capture.bytes(p);
    let (src, dst, proto, info) = match dissect(p.link, b) {
        Layer::Ip(ip) => {
            let (proto, info) = match ip.trans {
                Trans::Tcp { sport, dport, seq, flags, window, .. } => {
                    let names = ["FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"];
                    let set: Vec<&str> = names.iter().enumerate().filter(|(i, _)| flags >> i & 1 == 1).map(|x| *x.1).collect();
                    let first = String::from_utf8_lossy(&ip.payload[..ip.payload.len().min(80)]).lines().next().unwrap_or("").to_string();
                    let line = if decode::is_text(first.as_bytes()) && !first.contains('\u{fffd}') { clean(&first) } else { String::new() };
                    ("TCP", format!("{sport} → {dport} [{}] seq={seq} win={window} len={} ttl={} {line}", set.join(","), ip.payload.len(), ip.ttl))
                }
                Trans::Udp { sport, dport } => {
                    let name = [sport, dport].contains(&53).then(|| dns::parse(ip.payload, n, ip.src, ip.dst)).flatten().map_or(String::new(), |m| format!("{} {}", dns::type_name(m.qtype), m.name));
                    ("UDP", format!("{sport} → {dport} len={} ttl={} {name}", ip.payload.len(), ip.ttl))
                }
                Trans::Icmp { kind, code, id, seq, .. } => ("ICMP", format!("type={kind} code={code} id={id} seq={seq} len={} ttl={}", ip.payload.len(), ip.ttl)),
                Trans::Other(x) => ("IP", format!("protocol={x} len={}{}", ip.payload.len(), if ip.frag.is_some() { " (fragment)" } else { "" })),
            };
            (ip.src.to_string(), ip.dst.to_string(), proto, info)
        }
        Layer::Usb(u) => {
            let kind = ["isochronous", "interrupt", "control", "bulk"].get(u.transfer as usize).unwrap_or(&"?");
            let hex: Vec<String> = u.data.iter().take(16).map(|b| format!("{b:02x}")).collect();
            let dev = format!("{}.{}.{}", u.bus, u.device, u.endpoint);
            let (src, dst) = if u.to_host { (dev, "host".to_string()) } else { ("host".to_string(), dev) };
            (src, dst, "USB", format!("{kind} len={} {}", u.data.len(), hex.join(" ")))
        }
        Layer::Arp(x) => (x.sender.to_string(), x.target.to_string(), "ARP", x.describe()),
        Layer::Other(k) => (String::new(), String::new(), k, String::new()),
    };
    Some(Row { src, dst, proto, info })
}

/// One line of the packet list.
pub fn packet_row(a: &Analysis, n: u32) -> Option<Value> {
    let r = row(a, n)?;
    let p = &a.capture.packets[n as usize - 1];
    Some(json!({ "n": n, "time": time(p.ts), "src": r.src, "dst": r.dst, "proto": r.proto, "length": p.orig, "info": r.info }))
}

/// Addresses are compared as numbers, so that 10.0.0.9 comes before 10.0.0.10.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Key {
    Number(i64),
    Address(IpAddr),
    Text(String),
    Blank,
}

/// Numbers of all packets, sorted by a column of the packet list. Rows without a value always come
/// last, and equal rows stay in file order.
pub fn packet_order(a: &Analysis, column: &str, descending: bool) -> Vec<u32> {
    let text = |s: String| if s.is_empty() { Key::Blank } else { s.parse().map_or(Key::Text(s), Key::Address) };
    let mut keys: Vec<(Key, u32)> = a
        .capture
        .packets
        .iter()
        .zip(1u32..)
        .map(|(p, n)| {
            let part = |pick: fn(Row) -> String| row(a, n).map_or(Key::Blank, |r| text(pick(r)));
            let key = match column {
                "time" => Key::Number(p.ts),
                "length" => Key::Number(p.orig as i64),
                "src" => part(|r| r.src),
                "dst" => part(|r| r.dst),
                "protocol" => part(|r| r.proto.to_string()),
                "info" => part(|r| r.info),
                _ => Key::Number(n as i64),
            };
            (key, n)
        })
        .collect();
    keys.sort_by(|(x, _), (y, _)| (*x == Key::Blank).cmp(&(*y == Key::Blank)).then_with(|| if descending { y.cmp(x) } else { x.cmp(y) }));
    keys.into_iter().map(|k| k.1).collect()
}

/// Both directions of a stream in the order in which the packets arrived.
pub fn stream_json(a: &Analysis, id: usize, max: usize) -> Option<Value> {
    let f = a.flows.get(id)?;
    let mut parts: Vec<(u32, usize, &[u8])> = vec![];
    for (side, d) in f.dirs.iter().enumerate() {
        parts.extend(d.segs.iter().map(|s| (s.pkt, side, &d.data[s.at..s.at + s.len])));
    }
    parts.sort_by_key(|p| p.0);
    let mut turns: Vec<(usize, u32, Vec<u8>)> = vec![];
    let mut used = 0;
    for (pkt, side, d) in parts {
        if used >= max {
            break;
        }
        let d = &d[..d.len().min(max - used)];
        used += d.len();
        match turns.last_mut() {
            Some(l) if l.0 == side && f.tcp => l.2.extend_from_slice(d),
            _ => turns.push((side, pkt, d.to_vec())),
        }
    }
    let total = f.dirs[0].data.len() + f.dirs[1].data.len();
    Some(json!({
        "id": id, "label": f.label(), "proto": f.proto, "filter": f.filter(), "cut": used < total,
        "turns": turns.iter().map(|(side, pkt, d)| json!({
            "client": *side == 0, "packet": pkt, "hex": hexdump(d),
            "text": String::from_utf8_lossy(d).chars().map(|c| if c.is_control() && !matches!(c, '\n' | '\t' | '\r') || c == '\u{fffd}' { '.' } else { c }).collect::<String>(),
        })).collect::<Vec<_>>(),
    }))
}

/// Saves transferred files, decoded data, typed text, and drawings. Existing files are never replaced.
pub fn save(rep: &Report, dir: &Path) -> io::Result<usize> {
    std::fs::create_dir_all(dir)?;
    let mut n = 0;
    let mut write = |dir: &Path, name: String, data: &[u8]| -> io::Result<()> {
        for i in 0..1000 {
            let name = if i == 0 { name.clone() } else { format!("{i}-{name}") };
            match std::fs::File::options().write(true).create_new(true).open(dir.join(name)) {
                Ok(mut f) => {
                    n += 1;
                    return f.write_all(data);
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
        }
        Err(io::ErrorKind::AlreadyExists.into())
    };
    for (i, a) in rep.captures.iter().enumerate() {
        let dir = if i == 0 { dir.to_path_buf() } else { dir.join(format!("inner-{i}")) };
        std::fs::create_dir_all(&dir)?;
        for (j, f) in a.files.iter().enumerate() {
            write(&dir, format!("{j:03}-{}", f.name), &f.data)?;
        }
        for (j, f) in a.findings.iter().enumerate().filter(|(_, f)| f.file.is_none() && !f.output.is_empty() && !f.key.starts_with("flag.") && !f.key.starts_with("usb.")) {
            let ext = if decode::is_text(&f.output) { "txt" } else { "bin" };
            write(&dir, format!("finding-{j:03}-{}.{ext}", f.key.replace('.', "-")), &f.output)?;
        }
        for d in &a.usb {
            match d.kind {
                usb::Kind::Keyboard => write(&dir, format!("usb-{}.txt", d.address), format!("{}\n\n--- keys ---\n{}\n", d.text, d.keys).as_bytes())?,
                _ => write(&dir, format!("usb-{}.svg", d.address), d.svg().as_bytes())?,
            }
        }
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_converted_to_dates() {
        assert_eq!(time(0), "1970-01-01 00:00:00.000000");
        assert_eq!(time(1_709_164_800_000_001_000), "2024-02-29 00:00:00.000001");
        assert_eq!(time(1_778_203_524_166_629_000), "2026-05-08 01:25:24.166629");
        assert_eq!(time(-1_000), "1969-12-31 23:59:59.999999");
    }

    #[test]
    fn terminal_codes_are_removed() {
        assert_eq!(clean("a\x1b[2Jb\u{202e}c"), "a·[2Jb·c");
    }
}
