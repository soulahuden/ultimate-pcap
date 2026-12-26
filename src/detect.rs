//! Detectors for data hidden in DNS, ICMP, HTTP parameters, and packet headers.

use crate::decode::{self, is_plausible, is_text, magic, smart};
use crate::dns;
use crate::flow::ip_eq;
use crate::http;
use crate::{Finding, Head, Icmp, Severity};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;

/// Something shaped like `name{content}`.
pub fn find_flag(d: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(d).ok()?;
    let mut from = 0;
    while let Some(open) = text[from..].find('{').map(|i| i + from) {
        let name: String = text[..open].chars().rev().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').take(24).collect();
        if let Some(close) = text[open..].find('}').map(|i| i + open) {
            let inner = &text[open + 1..close];
            if name.len() >= 2 && name.chars().any(|c| c.is_ascii_alphabetic()) && (3..=200).contains(&inner.len()) && inner.bytes().all(|b| (0x20..0x7f).contains(&b) && b != b'{') {
                return Some(text[open - name.len()..=close].to_string());
            }
        }
        from = open + 1;
    }
    None
}

/// Attaches decoded data to a finding, as text where possible.
fn attach(f: &mut Finding, chain: Vec<&'static str>, data: Vec<u8>) {
    f.steps = chain;
    f.output = data;
}

fn severity(data: &[u8], otherwise: Severity) -> Severity {
    if find_flag(data).is_some() || magic(data).is_some() { Severity::High } else { otherwise }
}

/// Joins pieces and decodes them, either as a whole or piece by piece.
fn decode_pieces(pieces: &[&str]) -> Option<decode::Decoded> {
    let joined = pieces.concat();
    if let Some(d) = smart(joined.as_bytes()) {
        return Some(d);
    }
    // Pieces that were encoded separately, each possibly with its own padding.
    if pieces.len() < 2 {
        return None;
    }
    let codecs: [(&'static str, fn(&[u8]) -> Option<Vec<u8>>); 3] = [("hex", decode::hex), ("base32", decode::base32), ("base64", decode::base64)];
    for (name, f) in codecs {
        let Some(parts) = pieces.iter().map(|p| f(p.as_bytes())).collect::<Option<Vec<_>>>() else { continue };
        let data = parts.concat();
        if data.len() >= 6 && (magic(&data).is_some() || is_plausible(&data)) {
            let mut chain = vec![name];
            let more = smart(&data);
            chain.extend(more.iter().flat_map(|m| m.chain.clone()));
            return Some(decode::Decoded { chain, data: more.map_or(data, |m| m.data) });
        }
    }
    None
}

/// One character per message, read in order.
fn spelled(pieces: &[&str]) -> Option<Vec<u8>> {
    let joined = pieces.concat().into_bytes();
    let short = pieces.iter().all(|p| p.chars().count() <= 2);
    (short && pieces.len() >= 5 && is_plausible(&joined)).then_some(joined)
}

fn entropy(d: &[u8]) -> f64 {
    let mut n = [0u32; 256];
    d.iter().for_each(|&b| n[b as usize] += 1);
    n.iter().filter(|&&c| c > 0).map(|&c| c as f64 / d.len() as f64).map(|p| -p * p.log2()).sum()
}

pub fn dns(msgs: &[dns::Message], out: &mut Vec<Finding>) {
    let mut by_domain: BTreeMap<String, Vec<&dns::Message>> = BTreeMap::new();
    let mut seen = HashSet::new();
    for m in msgs {
        // Repeated queries and A/AAAA pairs carry the same data twice. An answer counts only if its
        // query was not captured.
        let client = if m.response { m.dst } else { m.src };
        if seen.insert((client, m.name.to_ascii_lowercase(), m.id)) {
            let (sub, domain) = dns::split(&m.name);
            if !sub.is_empty() && !domain.ends_with(".arpa") && !domain.ends_with(".local") {
                let list = by_domain.entry(domain).or_default();
                if list.last().is_none_or(|l| l.name != m.name || (l.qtype == m.qtype && sub[0].len() <= 2)) {
                    list.push(m);
                }
            }
        }
    }
    for (domain, list) in by_domain {
        if list.len() < 3 {
            continue;
        }
        let subs: Vec<Vec<&str>> = list.iter().map(|m| dns::split(&m.name).0).collect();
        let packets: Vec<u32> = list.iter().map(|m| m.pkt).collect();
        let filter = format!("dns.flags.response == 0 && dns.qry.name contains \"{domain}\"");
        if let Some((chain, data)) = dns_payload(&subs) {
            let mut f = Finding::new("dns.exfil", severity(&data, Severity::Medium), packets, filter).with("domain", &domain).with("count", list.len());
            attach(&mut f, chain, data);
            out.push(f);
            continue;
        }
        let unique: HashSet<&str> = list.iter().map(|m| m.name.as_str()).collect();
        let all: String = subs.iter().flatten().copied().collect();
        let longest = subs.iter().flatten().map(|l| l.len()).sum::<usize>() / subs.iter().map(Vec::len).sum::<usize>().max(1);
        if unique.len() >= 10 && longest >= 16 && entropy(all.as_bytes()) >= 3.5 {
            let mut f = Finding::new("dns.suspicious", Severity::Medium, packets, filter).with("domain", &domain).with("count", unique.len());
            let lines: Vec<String> = subs.iter().map(|s| s.join(".")).collect();
            attach(&mut f, vec![], lines.join("\n").into_bytes());
            out.push(f);
        }
    }

    let mut answers: BTreeMap<(String, u16), (Vec<u32>, Vec<Vec<u8>>)> = BTreeMap::new();
    for m in msgs.iter().filter(|m| m.response) {
        for (kind, v) in m.answers.iter().filter(|a| matches!(a.0, 10 | 16) && !a.1.is_empty()) {
            let e = answers.entry((dns::split(&m.name).1, *kind)).or_default();
            if !e.1.contains(v) || v.len() <= 2 {
                e.0.push(m.pkt);
                e.1.push(v.clone());
            }
        }
    }
    for ((domain, kind), (packets, values)) in answers {
        let texts: Vec<&str> = values.iter().filter_map(|v| std::str::from_utf8(v).ok()).collect();
        let found = if texts.len() == values.len() { decode_pieces(&texts) } else { None };
        let data = found.as_ref().map_or_else(|| values.concat(), |d| d.data.clone());
        if found.is_none() && find_flag(&data).is_none() {
            continue;
        }
        let mut f = Finding::new("dns.answer", severity(&data, Severity::Medium), packets, format!("dns.flags.response == 1 && dns.qry.name contains \"{domain}\""))
            .with("domain", &domain)
            .with("type", dns::type_name(kind));
        attach(&mut f, found.map_or(vec![], |d| d.chain), data);
        out.push(f);
    }
}

/// Tries the usual ways of cutting data into subdomain labels.
fn dns_payload(subs: &[Vec<&str>]) -> Option<(Vec<&'static str>, Vec<u8>)> {
    let first: Vec<&str> = subs.iter().map(|s| s[0]).collect();
    let mut views: Vec<Vec<&str>> = vec![];
    // An index label ("0.data.example.com" or "data.0.example.com") gives the order and is not data.
    let width = subs[0].len();
    if width >= 2 && subs.iter().all(|s| s.len() == width) {
        for i in 0..width {
            let idx: Option<Vec<u64>> = subs.iter().map(|s| s[i].parse().ok()).collect();
            if let Some(idx) = idx.filter(|v| v.iter().collect::<HashSet<_>>().len() * 10 >= v.len() * 9) {
                let mut rows: Vec<(u64, &Vec<&str>)> = idx.into_iter().zip(subs).collect();
                rows.sort_by_key(|r| r.0);
                rows.dedup();
                for j in (0..width).filter(|&j| j != i) {
                    views.push(rows.iter().map(|r| r.1[j]).collect());
                }
            }
        }
    }
    // The same with a separator inside the label: "0-data" or "data_0".
    for sep in ['-', '_'] {
        let cut: Option<Vec<(&str, &str)>> = first.iter().map(|l| l.split_once(sep)).collect();
        for flip in [false, true] {
            let rows = cut.as_ref().and_then(|c| c.iter().map(|&(a, b)| if flip { Some((b.parse::<u64>().ok()?, a)) } else { Some((a.parse::<u64>().ok()?, b)) }).collect::<Option<Vec<_>>>());
            if let Some(mut rows) = rows {
                rows.sort_by_key(|r| r.0);
                rows.dedup();
                views.push(rows.into_iter().map(|r| r.1).collect());
            }
        }
    }
    views.push(first);
    views.push(subs.iter().flatten().copied().collect());
    views.push(subs.iter().map(|s| *s.iter().max_by_key(|l| l.len()).unwrap()).collect());
    for v in &views {
        if let Some(d) = decode_pieces(v) {
            return Some((d.chain, d.data));
        }
    }
    views.iter().find_map(|v| spelled(v)).map(|d| (vec![], d))
}

/// Payloads that ping programs send on their own.
fn is_ordinary_ping(p: &[u8]) -> bool {
    const WINDOWS: &[u8] = b"abcdefghijklmnopqrstuvwabcdefghi";
    let counts = |d: &[u8]| d.len() >= 8 && d.windows(2).all(|w| w[1] == w[0].wrapping_add(1));
    p.is_empty() || (p.len() <= 32 && WINDOWS.starts_with(p)) || [0, 4, 8, 16].iter().any(|&n| p.get(n..).is_some_and(counts)) || p.iter().all(|&b| b == 0)
}

pub fn icmp(msgs: &[Icmp], out: &mut Vec<Finding>) {
    let mut groups: BTreeMap<(IpAddr, IpAddr, u8), Vec<&Icmp>> = BTreeMap::new();
    for m in msgs.iter().filter(|m| !is_ordinary_ping(&m.payload) && if m.v6 { matches!(m.kind, 128 | 129) } else { matches!(m.kind, 0 | 8 | 13..=18) }) {
        groups.entry((m.src, m.dst, m.kind)).or_default().push(m);
    }
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    let mut repeated: BTreeMap<Vec<u8>, Vec<u32>> = BTreeMap::new();
    let mut unread = 0;
    // Requests first, because replies only mirror them.
    let mut list: Vec<_> = groups.into_iter().collect();
    list.sort_by_key(|g| matches!(g.0 .2, 0 | 129));
    for ((src, dst, kind), mut g) in list {
        // The same ping captured twice arrives back to back. Equal pings further apart are data:
        // a sender may use a sequence number again for the same letter.
        g.dedup_by(|b, a| b.seq != 0 && (b.id, b.seq, &b.payload) == (a.id, a.seq, &a.payload));
        let all: Vec<u8> = g.iter().flat_map(|m| m.payload.iter().copied()).collect();
        let packets: Vec<u32> = g.iter().map(|m| m.pkt).collect();
        if g.iter().all(|m| m.payload == g[0].payload) && smart(&g[0].payload).is_none() && find_flag(&g[0].payload).is_none() && magic(&all).is_none() {
            repeated.entry(g[0].payload.clone()).or_default().extend(packets);
            continue;
        }
        if !seen.insert(all.clone()) {
            continue;
        }
        let filter = format!("icmp && {} && {}", ip_eq("ip.src", &src), ip_eq("ip.dst", &dst));
        let filter = if src.is_ipv6() { filter.replacen("icmp", "icmpv6", 1) } else { filter };
        let mut f = Finding::new("icmp.data", Severity::Medium, packets, filter).with("src", src).with("dst", dst).with("count", g.len()).with("bytes", all.len()).with("type", kind);
        // `ping -p` repeats a short pattern; the pattern alone is the message.
        let patterns: Vec<Vec<u8>> = g.iter().filter_map(|m| pattern(&m.payload)).collect();
        let short = patterns.concat();
        let texts: Vec<&str> = g.iter().filter_map(|m| std::str::from_utf8(&m.payload).ok()).collect();
        let pieces = if texts.len() == g.len() { decode_pieces(&strip_common(&texts)).map(|d| (d.chain, d.data)) } else { None };
        let candidates = [(patterns.len() == g.len()).then_some(short), without_filler(&all), Some(all.clone())];
        let best = pieces.or_else(|| candidates.into_iter().flatten().find_map(|c| {
            if magic(&c).is_some() || find_flag(&c).is_some() {
                return Some((vec![], c));
            }
            let text = String::from_utf8_lossy(&c).into_owned();
            smart(text.as_bytes()).map(|d| (d.chain, d.data)).or_else(|| (c.len() >= 5 && is_plausible(&c)).then_some((vec![], c)))
        }));
        // A few readable results matter more than a long list of unknown binary data.
        unread += usize::from(best.is_none());
        if best.is_none() && unread > 3 {
            continue;
        }
        let (chain, data) = best.unwrap_or((vec![], all));
        f.severity = severity(&data, Severity::Medium);
        attach(&mut f, chain, data);
        out.push(f);
    }
    let mut repeated: Vec<_> = repeated.into_iter().filter(|r| r.0.len() >= 5 && is_text(&r.0)).collect();
    repeated.sort_by_key(|r| std::cmp::Reverse(r.1.len()));
    for (payload, mut packets) in repeated.into_iter().take(3) {
        packets.sort_unstable();
        let mut f = Finding::new("icmp.repeat", Severity::Low, packets.clone(), "icmp.type == 8".into()).with("count", packets.len());
        attach(&mut f, vec![], payload);
        out.push(f);
    }
}

/// Removes what all pieces have in common at the start and the end, such as `DATA:`.
fn strip_common<'a>(pieces: &[&'a str]) -> Vec<&'a str> {
    let first = pieces[0];
    if pieces.len() < 3 {
        return pieces.to_vec();
    }
    let shared = |f: &dyn Fn(&str) -> usize| pieces.iter().map(|p| f(p)).min().unwrap_or(0);
    let start = shared(&|p| first.char_indices().zip(p.chars()).take_while(|(a, b)| a.1 == *b).map(|(a, _)| a.0 + a.1.len_utf8()).last().unwrap_or(0));
    // Base64 padding belongs to the data, not to the frame around it.
    let end = shared(&|p| first[start..].chars().rev().zip(p[start..].chars().rev()).take_while(|(a, b)| a == b && *a != '=').map(|(a, _)| a.len_utf8()).sum());
    pieces.iter().map(|p| &p[start..p.len() - end]).collect()
}

/// Takes out a filler text that was repeated between the pieces of a message.
fn without_filler(d: &[u8]) -> Option<Vec<u8>> {
    if d.len() < 40 || d.len() > 1 << 16 || !is_text(d) {
        return None;
    }
    let mut best: (usize, &[u8]) = (0, &[]);
    for len in 4..=32 {
        let mut count: HashMap<&[u8], usize> = HashMap::new();
        d.windows(len).for_each(|w| *count.entry(w).or_default() += 1);
        // Ties are broken by content, so that the result does not depend on the hash order.
        if let Some((w, n)) = count.into_iter().max_by_key(|&(w, n)| (n, w)).filter(|c| c.1 >= 5) {
            best = best.max((n * len, w));
        }
    }
    if best.0 * 2 < d.len() {
        return None;
    }
    let mut out = vec![];
    let mut at = 0;
    for i in memchr::memmem::find_iter(d, best.1) {
        out.extend_from_slice(&d[at..i]);
        at = i + best.1.len();
    }
    out.extend_from_slice(&d[at..]);
    (find_flag(&out).is_some() || smart(&out).is_some()).then_some(out)
}

/// The repeating unit of a payload filled by `ping -p`, which leaves room for a timestamp at the start.
fn pattern(p: &[u8]) -> Option<Vec<u8>> {
    [16, 8, 0].into_iter().find_map(|skip| {
        let t = p.get(skip..).filter(|t| t.len() >= 24)?;
        (1..=16).find(|&n| t.iter().zip(&t[n..]).all(|(a, b)| a == b)).map(|n| t[..n].to_vec())
    })
}

struct Row<'a> {
    pkt: u32,
    params: Vec<(String, String)>,
    msg: &'a http::Message,
}

pub fn http(msgs: &[http::Message], clients: &[IpAddr], out: &mut Vec<Finding>) {
    let host = |m: &http::Message| m.header("host").unwrap_or("").to_string();
    let mut groups: BTreeMap<(IpAddr, String, String, Vec<String>), Vec<Row>> = BTreeMap::new();
    let mut bodies: BTreeMap<(IpAddr, String, String), Vec<&http::Message>> = BTreeMap::new();
    for m in msgs.iter().filter(|m| m.request) {
        let mut params = m.query();
        if m.header("content-type").is_some_and(|c| c.contains("urlencoded")) {
            params.extend(http::Message { uri: format!("?{}", String::from_utf8_lossy(&m.body).trim()), ..Default::default() }.query());
        } else if !m.body.is_empty() {
            bodies.entry((clients[m.flow], host(m), m.path().into())).or_default().push(m);
        }
        if !params.is_empty() {
            let names = params.iter().map(|p| p.0.clone()).collect();
            groups.entry((clients[m.flow], host(m), m.path().into(), names)).or_default().push(Row { pkt: m.pkt, params, msg: m });
        }
    }
    for ((client, host, path, names), mut rows) in groups {
        if rows.len() < 4 {
            continue;
        }
        // A numeric parameter that is different in every request gives the order.
        let index = (0..names.len()).filter(|_| names.len() > 1).find(|&i| {
            let v: HashSet<u64> = rows.iter().filter_map(|r| r.params[i].1.parse().ok()).collect();
            v.len() * 10 >= rows.len() * 9 && rows.iter().all(|r| r.params[i].1.parse::<u64>().is_ok())
        });
        if let Some(i) = index {
            rows.sort_by_key(|r| r.params[i].1.parse::<u64>().unwrap_or(0));
            rows.dedup_by(|a, b| a.params == b.params);
        }
        for (i, name) in names.iter().enumerate().filter(|(i, _)| Some(*i) != index) {
            let values: Vec<&str> = rows.iter().map(|r| r.params[i].1.as_str()).collect();
            if values.iter().collect::<HashSet<_>>().len() < 3 {
                continue;
            }
            let found = decode_pieces(&values).map(|d| (d.chain, d.data)).or_else(|| spelled(&values).map(|d| (vec![], d)));
            let Some((chain, data)) = found else { continue };
            let filter = format!("http.host == \"{host}\" && http.request.uri contains \"{path}\"");
            let mut f = Finding::new("http.param", severity(&data, Severity::Medium), rows.iter().map(|r| r.pkt).collect(), filter)
                .with("client", client)
                .with("url", format!("{host}{path}"))
                .with("param", name)
                .with("method", &rows[0].msg.method)
                .with("count", rows.len());
            attach(&mut f, chain, data);
            out.push(f);
        }
    }
    for ((client, host, path), list) in bodies {
        let texts: Vec<&str> = list.iter().filter_map(|m| std::str::from_utf8(&m.body).ok()).map(str::trim).collect();
        if list.len() < 3 || texts.len() != list.len() {
            continue;
        }
        if let Some((chain, data)) = decode_pieces(&texts).map(|d| (d.chain, d.data)).or_else(|| spelled(&texts).map(|d| (vec![], d))) {
            let mut f = Finding::new("http.body", severity(&data, Severity::Medium), list.iter().map(|m| m.pkt).collect(), format!("http.request.uri contains \"{path}\""))
                .with("client", client)
                .with("url", format!("{host}{path}"))
                .with("count", list.len());
            attach(&mut f, chain, data);
            out.push(f);
        }
    }

    // Numbered addresses such as /part/1, /part/2 whose answers belong together.
    let mut parts: BTreeMap<(IpAddr, String, String), BTreeMap<u64, &http::Message>> = BTreeMap::new();
    for m in msgs.iter().filter(|m| m.status == 200 && !m.body.is_empty()) {
        let Some(req) = m.answers.map(|i| &msgs[i]) else { continue };
        if let Some((shape, n)) = number_in(&req.uri) {
            parts.entry((clients[m.flow], host(req), shape)).or_default().entry(n).or_insert(m);
        }
    }
    for ((client, host, shape), list) in parts {
        if list.len() < 4 || list.values().any(|m| m.body.len() > 65536) {
            continue;
        }
        let texts: Vec<&str> = list.values().filter_map(|m| std::str::from_utf8(&m.body).ok()).map(|s| s.trim_end_matches(['\r', '\n'])).collect();
        let raw: Vec<u8> = list.values().flat_map(|m| m.body.iter().copied()).collect();
        let found = if magic(&raw).is_some() && list.values().skip(1).all(|m| magic(&m.body).is_none()) {
            Some((vec![], raw))
        } else if texts.len() == list.len() {
            decode_pieces(&texts).map(|d| (d.chain, d.data)).or_else(|| spelled(&texts).map(|d| (vec![], d)))
        } else {
            None
        };
        if let Some((chain, data)) = found {
            let mut f = Finding::new("http.parts", severity(&data, Severity::Medium), list.values().map(|m| m.pkt).collect(), format!("http && {}", ip_eq("ip.addr", &client)))
                .with("client", client)
                .with("url", format!("{host}{shape}"))
                .with("count", list.len());
            attach(&mut f, chain, data);
            out.push(f);
        }
    }
}

/// Replaces the last number of an address with `#` and returns it.
fn number_in(uri: &str) -> Option<(String, u64)> {
    let end = uri.rfind(|c: char| c.is_ascii_digit())? + 1;
    let start = uri[..end].rfind(|c: char| !c.is_ascii_digit()).map_or(0, |i| i + uri[i..].chars().next().unwrap().len_utf8());
    Some((format!("{}#{}", &uri[..start], &uri[end..]), uri[start..end].parse().ok()?))
}

type Field = (&'static str, u32, fn(&Head) -> u32);

const FIELDS: &[Field] = &[
    ("ip.ttl", 8, |h| h.ttl as u32),
    ("ip.id", 16, |h| h.ip_id as u32),
    ("length", 16, |h| h.len),
    ("source port", 16, |h| h.a),
    ("destination port", 16, |h| h.b),
    ("tcp.seq", 32, |h| h.seq),
    ("tcp.window", 16, |h| h.window as u32),
    ("icmp.code", 8, |h| h.code as u32),
];

/// Messages written into header fields, one value per packet.
pub fn headers(heads: &[Head], ordered: bool, out: &mut Vec<Finding>) {
    // Per conversation, then per sender, then everything of one protocol.
    type Key = (u8, bool, Option<IpAddr>, Option<IpAddr>);
    let mut groups: HashMap<Key, Vec<&Head>> = HashMap::new();
    for h in heads {
        for key in [(Some(h.src), Some(h.dst)), (Some(h.src), None), (None, Some(h.dst)), (None, None)] {
            groups.entry((h.proto, false, key.0, key.1)).or_default().push(h);
            if h.syn {
                groups.entry((h.proto, true, key.0, key.1)).or_default().push(h);
            }
        }
    }
    let mut keys: Vec<Key> = groups.keys().copied().collect();
    // The most specific group that shows the message is the best explanation.
    keys.sort_by_key(|k| (u8::from(k.2.is_none()) + u8::from(k.3.is_none()), k.0, k.1, k.2, k.3));
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    for key in keys {
        let mut group = groups.remove(&key).unwrap();
        if group.len() < 6 || group.len() > 1_000_000 {
            continue;
        }
        for by_time in [false, true] {
            if by_time {
                if ordered {
                    break;
                }
                group.sort_by_key(|h| h.ts);
            }
            for &(name, width, get) in FIELDS {
                let relevant = match name {
                    "source port" | "destination port" => matches!(key.0, 6 | 17),
                    "tcp.seq" | "tcp.window" => key.0 == 6,
                    "icmp.code" => matches!(key.0, 1 | 58),
                    _ => true,
                };
                let values: Vec<u32> = group.iter().map(|h| get(h)).collect();
                let Some((how, text)) = relevant.then(|| message(&values, width)).flatten() else { continue };
                if !seen.insert(text.clone()) {
                    continue;
                }
                let any = "*".to_string();
                let proto = match key.0 {
                    6 => "TCP",
                    17 => "UDP",
                    1 | 58 => "ICMP",
                    _ => "IP",
                };
                let mut terms = vec![proto.to_ascii_lowercase()];
                terms.extend(key.2.map(|a| ip_eq("ip.src", &a)));
                terms.extend(key.3.map(|a| ip_eq("ip.dst", &a)));
                if key.1 {
                    terms.push("tcp.flags.syn == 1 && tcp.flags.ack == 0".into());
                }
                let mut f = Finding::new("header.covert", severity(&text, Severity::Medium), group.iter().map(|h| h.pkt).collect(), terms.join(" && "))
                    .with("field", name)
                    .with("proto", proto)
                    .with("src", key.2.map_or(any.clone(), |a| a.to_string()))
                    .with("dst", key.3.map_or(any, |a| a.to_string()))
                    .with("how", format!("@how.{how}"))
                    .with("order", if by_time { "@order.time" } else { "@order.file" })
                    .with("count", group.len());
                attach(&mut f, vec![], text);
                out.push(f);
            }
        }
    }
}

/// Reads a sequence of numbers as text in the ways commonly used in challenges.
fn message(v: &[u32], width: u32) -> Option<(&'static str, Vec<u8>)> {
    let mut distinct: Vec<u32> = v.to_vec();
    distinct.sort_unstable();
    distinct.dedup();
    if distinct.len() == 2 && v.len() >= 40 {
        for one in [distinct[1], distinct[0]] {
            let text: Vec<u8> = v.chunks_exact(8).map(|c| c.iter().fold(0, |a, &x| a << 1 | u8::from(x == one))).collect();
            let text = trim(&text);
            if believable(text) && (text.len() >= 8 || find_flag(text).is_some()) {
                return Some(("bits", text.to_vec()));
            }
        }
        return None;
    }
    if distinct.len() < 5 {
        return None;
    }
    // Counters and sequential ports pass through the printable range without meaning anything.
    let mut steps: HashMap<i64, usize> = HashMap::new();
    v.windows(2).for_each(|w| *steps.entry(w[1] as i64 - w[0] as i64).or_default() += 1);
    if steps.values().max().is_some_and(|&n| n * 2 > v.len()) {
        return None;
    }
    let bytes = |f: &dyn Fn(u32) -> Option<u8>| v.iter().map(|&x| f(x)).collect::<Option<Vec<u8>>>();
    let printable = |x: u32| (x == 10 || (0x20..0x7f).contains(&x)).then_some(x as u8);
    let mut tries: Vec<(&'static str, Option<Vec<u8>>)> = vec![("value", bytes(&printable))];
    if width > 8 {
        let thousands = v[0] / 1000;
        tries.push(("thousands", bytes(&|x| (x / 1000 == thousands && thousands > 0).then_some(x % 1000).and_then(printable))));
        tries.push(("high", bytes(&|x| (x & 0xff == 0).then_some(x >> 8).and_then(printable))));
        let n = width as usize / 8;
        tries.push(("ascii", Some(v.iter().flat_map(|x| x.to_be_bytes()[4 - n..].to_vec()).collect())));
    }
    if width == 32 {
        tries.push(("top", bytes(&|x| (x & 0xff_ffff == 0).then_some(x >> 24).and_then(printable))));
    }
    tries.into_iter().filter_map(|(n, t)| Some((n, trim(&t?).to_vec()))).find(|(_, t)| believable(t)).map(|(n, t)| {
        let more = smart(&t);
        (n, more.map_or(t, |m| m.data))
    })
}

fn trim(d: &[u8]) -> &[u8] {
    let end = d.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
    &d[..end]
}

fn believable(t: &[u8]) -> bool {
    if t.len() < 5 || !is_text(t) {
        return false;
    }
    if find_flag(t).is_some() {
        return true;
    }
    let word = t.iter().filter(|b| b.is_ascii_alphanumeric() || b" _=".contains(b)).count();
    let letters = t.iter().filter(|b| b.is_ascii_alphabetic()).count();
    t.len() >= 8 && word * 100 >= t.len() * 95 && letters * 10 >= t.len() * 6 && t.iter().collect::<HashSet<_>>().len() >= 5
}

#[cfg(test)]
mod tests {
    use super::*;

    fn numbers(s: &str, f: impl Fn(u32) -> u32) -> Vec<u32> {
        s.bytes().map(|b| f(b as u32)).collect()
    }

    #[test]
    fn header_values_become_text() {
        let flag = "FLAG{ttl_is_text}";
        assert_eq!(message(&numbers(flag, |x| x), 8).unwrap(), ("value", flag.as_bytes().to_vec()));
        assert_eq!(message(&numbers(flag, |x| 4000 + x), 16).unwrap().0, "thousands");
        assert_eq!(message(&numbers(flag, |x| x << 8), 16).unwrap().0, "high");
        let bits: Vec<u32> = flag.bytes().flat_map(|b| (0..8).rev().map(move |i| if b >> i & 1 == 1 { 128 } else { 64 })).collect();
        assert_eq!(message(&bits, 8).unwrap(), ("bits", flag.as_bytes().to_vec()));
    }

    #[test]
    fn counters_and_constants_are_not_messages() {
        assert!(message(&(40..120).collect::<Vec<_>>(), 16).is_none());
        assert!(message(&[64; 100], 8).is_none());
        assert!(message(&(0..200).map(|i| if i % 3 == 0 { 64 } else { 128 }).collect::<Vec<_>>(), 8).is_none());
    }

    #[test]
    fn subdomains_are_reordered_by_index() {
        // "flag{dns_index}" in hex, sent out of order.
        let subs = vec![vec!["2", "5f696e6465787d"], vec!["0", "666c61"], vec!["1", "677b646e73"]];
        assert_eq!(dns_payload(&subs).unwrap(), (vec!["hex"], b"flag{dns_index}".to_vec()));
        assert!(dns_payload(&[vec!["www"], vec!["mail"], vec!["cdn"], vec!["images"]]).is_none());
    }

    #[test]
    fn flags_are_recognized_by_shape() {
        assert_eq!(find_flag(b"xx PETIR{a_b} yy").as_deref(), Some("PETIR{a_b}"));
        assert_eq!(find_flag("é{abc} LKSN{ok!}".as_bytes()).as_deref(), Some("LKSN{ok!}"));
        assert!(find_flag(b"a{b}").is_none() && find_flag(b"{}").is_none());
    }

    #[test]
    fn frames_and_fillers_are_removed() {
        assert_eq!(strip_common(&["DATA:UE=;", "DATA:VE=;", "DATA:Ux=;"]), ["UE=", "VE=", "Ux="]);
        let noisy: String = "FLAG{with_noise}".chars().map(|c| format!("{c}ABCDEFGH")).collect();
        assert_eq!(without_filler(noisy.as_bytes()).unwrap(), b"FLAG{with_noise}");
        assert!(without_filler(b"an ordinary sentence that has nothing repeated in it at all").is_none());
    }

    #[test]
    fn numbers_in_addresses() {
        assert_eq!(number_in("/flag/part/12"), Some(("/flag/part/#".into(), 12)));
        assert_eq!(number_in("/é7.txt"), Some(("/é#.txt".into(), 7)));
        assert_eq!(number_in("/none"), None);
    }
}
