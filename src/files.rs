//! Files transferred over HTTP, FTP, TFTP, mail, and plain TCP/UDP, plus the contents of archives.

use crate::decode::{self, magic};
use crate::flow::Flow;
use crate::http::Message;
use memchr::memmem;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;

const MAX_FILES: usize = 5000;
const MAX_TOTAL: usize = 1 << 30;

#[derive(Debug, Clone)]
pub struct File {
    pub name: String,
    /// Translation key of the way it was transferred, such as `http` or `ftp`.
    pub source: &'static str,
    pub pkt: u32,
    pub filter: String,
    pub data: Vec<u8>,
    pub ext: &'static str,
    pub mime: &'static str,
    pub sha256: String,
    /// The archive that contained this file.
    pub parent: Option<usize>,
    /// Names of password-protected entries, for archives.
    pub locked: Vec<String>,
    /// Ordinary web page parts are listed but do not deserve a finding.
    pub notable: bool,
}

#[derive(Default)]
pub struct Files {
    pub list: Vec<File>,
    seen: HashSet<(String, String)>,
    total: usize,
}

impl Files {
    pub fn add(&mut self, name: &str, source: &'static str, pkt: u32, filter: String, data: Vec<u8>, notable: bool) -> Option<usize> {
        if data.is_empty() || self.list.len() >= MAX_FILES || self.total + data.len() > MAX_TOTAL {
            return None;
        }
        let sha256: String = Sha256::digest(&data).iter().map(|b| format!("{b:02x}")).collect();
        let (ext, mime) = magic(&data).unwrap_or(if decode::is_text(&data) { ("txt", "text/plain") } else { ("bin", "application/octet-stream") });
        let name = base_name(name).unwrap_or_else(|| format!("file-{pkt}.{ext}"));
        if !self.seen.insert((name.clone(), sha256.clone())) {
            return None;
        }
        self.total += data.len();
        self.list.push(File { name, source, pkt, filter, data, ext, mime, sha256, parent: None, locked: vec![], notable });
        Some(self.list.len() - 1)
    }

    /// Unpacks archives, including archives inside archives.
    pub fn unpack(&mut self) {
        let mut i = 0;
        let mut depth: HashMap<usize, u8> = HashMap::new();
        while i < self.list.len() {
            let level = depth.get(&i).copied().unwrap_or(0);
            if level < 5 && matches!(self.list[i].ext, "zip" | "gz") {
                let f = &self.list[i];
                let (pkt, filter) = (f.pkt, f.filter.clone());
                let entries = if f.ext == "zip" {
                    decode::unzip(&f.data)
                } else {
                    let name = f.name.strip_suffix(".gz").unwrap_or(&f.name).to_string();
                    vec![decode::ZipEntry { name, encrypted: false, data: decode::inflate(&f.data) }]
                };
                for e in entries {
                    if e.encrypted {
                        self.list[i].locked.push(e.name);
                    } else if let Some(id) = e.data.and_then(|d| self.add(&e.name, "archive", pkt, filter.clone(), d, true)) {
                        self.list[id].parent = Some(i);
                        depth.insert(id, level + 1);
                    }
                }
            }
            i += 1;
        }
    }
}

/// Last path component, without anything that could leave the output folder.
fn base_name(name: &str) -> Option<String> {
    let last = name.rsplit(['/', '\\']).next().unwrap_or("");
    let clean: String = last.chars().filter(|c| !c.is_control() && !"<>:\"|?*".contains(*c)).take(120).collect();
    let clean = clean.trim().trim_matches('.').to_string();
    (!clean.is_empty()).then_some(clean)
}

pub fn from_http(files: &mut Files, msgs: &[Message], flows: &[Flow]) {
    // Pieces of one file requested with Range headers: (host, path) → offset → data.
    let mut ranges: BTreeMap<(String, String), BTreeMap<usize, (u32, usize, &[u8])>> = BTreeMap::new();
    for m in msgs {
        let filter = flows[m.flow].filter();
        if m.request {
            let kind = m.header("content-type").unwrap_or("");
            if let Some(b) = kind.split("boundary=").nth(1) {
                let boundary = b.split(';').next().unwrap_or("").trim().trim_matches('"');
                for (name, data) in multipart(&m.body, boundary) {
                    files.add(&name, "upload", m.pkt, filter.clone(), data, true);
                }
            } else if !m.body.is_empty() && !kind.contains("urlencoded") {
                files.add(m.path(), "upload", m.pkt, filter, m.body.clone(), magic(&m.body).is_some() || m.method == "PUT");
            }
            continue;
        }
        if m.body.is_empty() {
            continue;
        }
        let request = m.answers.map(|i| &msgs[i]);
        let path = request.map_or("", |r| r.path());
        if m.status == 206 {
            let range = m.header("content-range").and_then(|r| {
                let (span, total) = r.trim_start_matches("bytes ").split_once('/')?;
                Some((span.split_once('-')?.0.parse().ok()?, total.parse().unwrap_or(0)))
            });
            if let Some((start, total)) = range {
                let host = request.and_then(|r| r.header("host")).unwrap_or("").to_string();
                ranges.entry((host, path.to_string())).or_default().entry(start).or_insert((m.pkt, total, &m.body));
                continue;
            }
        }
        let attached = m.header("content-disposition").and_then(file_name);
        let known = magic(&m.body).map(|x| x.0);
        let notable = attached.is_some() || known.is_some_and(|e| !matches!(e, "png" | "jpg" | "gif" | "webp" | "gz"));
        files.add(attached.as_deref().unwrap_or(path), "http", m.pkt, filter, m.body.clone(), notable);
    }
    for ((_, path), parts) in ranges {
        let mut data = vec![];
        let first = parts.values().next().map_or(0, |p| p.0);
        let total = parts.values().map(|p| p.1).max().unwrap_or(0);
        for (start, (_, _, body)) in &parts {
            // A gap is filled with zeros so that later parts keep their position.
            if start + body.len() <= data.len() || start + body.len() > MAX_TOTAL {
                continue;
            }
            data.resize((*start).max(data.len()), 0);
            data.truncate(*start);
            data.extend_from_slice(body);
        }
        let complete = total == 0 || data.len() >= total;
        files.add(&path, if complete { "http_parts" } else { "http_partial" }, first, "http.response.code == 206".into(), data, true);
    }
}

fn file_name(header: &str) -> Option<String> {
    let at = header.to_ascii_lowercase().find("filename=")? + 9;
    let v = header.get(at..)?.trim();
    let name = match v.strip_prefix('"') {
        Some(q) => q.split('"').next()?,
        None => v.split([';', '\r', '\n']).next()?,
    };
    (!name.trim().is_empty()).then(|| name.trim().to_string())
}

/// Uploaded files of a multipart body; ordinary form fields are left out.
fn multipart(body: &[u8], boundary: &str) -> Vec<(String, Vec<u8>)> {
    let mark = format!("--{boundary}").into_bytes();
    if boundary.is_empty() {
        return vec![];
    }
    let cuts: Vec<usize> = memmem::find_iter(body, &mark).collect();
    let mut out = vec![];
    for (i, &c) in cuts.iter().enumerate() {
        let part = &body[c + mark.len()..cuts.get(i + 1).copied().unwrap_or(body.len())];
        let Some(gap) = memmem::find(part, b"\r\n\r\n") else { continue };
        let head = String::from_utf8_lossy(&part[..gap]);
        if let Some(name) = file_name(&head) {
            let data = &part[gap + 4..];
            out.push((name, data.strip_suffix(b"\r\n").unwrap_or(data).to_vec()));
        }
    }
    out
}

/// Attachments in SMTP, POP3, and IMAP traffic.
pub fn from_mail(files: &mut Files, flow: &Flow) {
    for dir in &flow.dirs {
        let d = &dir.data;
        for at in memmem::find_iter(d, b"filename=") {
            // The headers of this part run from the previous blank line or boundary to the next blank line.
            let start = memmem::rfind(&d[..at], b"\r\n--").or_else(|| memmem::rfind(&d[..at], b"\r\n\r\n")).unwrap_or(0);
            let Some(gap) = memmem::find(&d[at..], b"\r\n\r\n") else { continue };
            let head = String::from_utf8_lossy(&d[start..at + gap]).to_string();
            let Some(name) = file_name(&head) else { continue };
            let body = &d[at + gap + 4..];
            let end = [&b"\r\n--"[..], b"\r\n.\r\n"].iter().filter_map(|m| memmem::find(body, m)).min().unwrap_or(body.len());
            let data = if head.to_ascii_lowercase().contains("base64") {
                let clean: Vec<u8> = body[..end].iter().copied().filter(|b| !b.is_ascii_whitespace()).collect();
                decode::base64(&clean)
            } else {
                Some(body[..end].to_vec())
            };
            if let Some(data) = data {
                files.add(&name, "mail", dir.packet_at(at), flow.filter(), data, true);
            }
        }
    }
}

/// Matches FTP commands with the data connections they opened.
pub fn from_ftp(files: &mut Files, flows: &[Flow]) -> HashSet<usize> {
    let mut used = HashSet::new();
    for ctl in flows.iter().filter(|f| f.proto == "FTP" && f.tcp) {
        // Lines of both sides in the order in which they were captured.
        let mut lines: Vec<(u32, bool, String)> = vec![];
        for (side, dir) in ctl.dirs.iter().enumerate() {
            let mut at = 0;
            for l in dir.data.split_inclusive(|&b| b == b'\n') {
                lines.push((dir.packet_at(at), side == 0, String::from_utf8_lossy(l).trim().to_string()));
                at += l.len();
            }
        }
        lines.sort_by_key(|l| l.0);
        let mut port: Option<u16> = None;
        for (pkt, client, line) in &lines {
            let upper = line.to_ascii_uppercase();
            if (!client && line.starts_with("227")) || (*client && upper.starts_with("PORT ")) {
                let n: Vec<u16> = line[4..].split(|c: char| !c.is_ascii_digit()).filter_map(|x| x.parse().ok()).collect();
                if let [.., a, b] = n[..] {
                    port = Some(a.wrapping_mul(256).wrapping_add(b));
                }
            } else if (!client && line.starts_with("229")) || (*client && upper.starts_with("EPRT ")) {
                port = line.split('|').filter_map(|x| x.parse().ok()).next_back();
            }
            let verb = upper.split(' ').next().unwrap_or("");
            if *client && matches!(verb, "RETR" | "STOR" | "APPE" | "STOU") {
                let hosts = [ctl.client.0, ctl.server.0];
                let data = flows.iter().enumerate().find(|(i, f)| {
                    let port_ok = match port {
                        Some(p) => f.server.1 == p || f.client.1 == p,
                        None => f.server.1 == 20 || f.client.1 == 20,
                    };
                    f.tcp && port_ok && !used.contains(i) && hosts.contains(&f.client.0) && hosts.contains(&f.server.0) && f.dirs.iter().any(|d| !d.data.is_empty())
                });
                if let Some((i, f)) = data {
                    used.insert(i);
                    let body = f.dirs.iter().map(|d| &d.data).max_by_key(|d| d.len()).unwrap();
                    files.add(line.split_once(' ').map_or("", |x| x.1), "ftp", *pkt, f.filter(), body.clone(), true);
                }
                port = None;
            }
        }
    }
    used
}

pub fn from_tftp(files: &mut Files, flows: &[Flow]) -> HashSet<usize> {
    let mut used = HashSet::new();
    for (i, req) in flows.iter().enumerate().filter(|(_, f)| !f.tcp && f.server.1 == 69) {
        let dir = &req.dirs[0];
        for seg in &dir.segs {
            let d = &dir.data[seg.at..seg.at + seg.len];
            if d.len() < 4 || d[0] != 0 || !matches!(d[1], 1 | 2) {
                continue;
            }
            let name = String::from_utf8_lossy(d[2..].split(|&b| b == 0).next().unwrap_or(b"")).into_owned();
            // The server answers from a new port, so the data is in another conversation of the same client port.
            let same = |e: &(IpAddr, u16)| *e == req.client;
            let mut blocks: BTreeMap<u32, &[u8]> = BTreeMap::new();
            for (j, f) in flows.iter().enumerate().filter(|(_, f)| !f.tcp && (same(&f.client) || same(&f.server))) {
                for dd in &f.dirs {
                    let (mut last, mut wraps) = (0u16, 0u32);
                    for s in &dd.segs {
                        let b = &dd.data[s.at..s.at + s.len];
                        if b.len() >= 4 && b[0] == 0 && b[1] == 3 {
                            let n = u16::from_be_bytes([b[2], b[3]]);
                            // Block numbers start over after 65535.
                            wraps += u32::from(n < 1000 && last > 64000);
                            last = n;
                            blocks.entry(wraps << 16 | n as u32).or_insert(&b[4..]);
                            used.extend([i, j]);
                        }
                    }
                }
            }
            let data: Vec<u8> = blocks.into_values().flatten().copied().collect();
            files.add(&name, "tftp", seg.pkt, req.filter(), data, true);
        }
    }
    used
}

/// Streams that are themselves a file, as sent with netcat.
pub fn from_raw(files: &mut Files, flow: &Flow) -> bool {
    let mut found = false;
    for dir in &flow.dirs {
        if magic(&dir.data).is_some_and(|m| m.0 != "pem") {
            found |= files.add("", if flow.tcp { "raw_tcp" } else { "raw_udp" }, dir.packet_at(0), flow.filter(), dir.data.clone(), true).is_some();
        }
    }
    found
}

/// Files sent inside pings, one per packet. Returns the packets that were used.
pub fn from_icmp(files: &mut Files, msgs: &[crate::Icmp]) -> HashSet<u32> {
    let mut used = HashSet::new();
    for m in msgs {
        // Ping programs put a timestamp of up to 16 bytes in front of the data.
        if let Some(at) = (0..=16).find(|&i| m.payload.get(i..).and_then(magic).is_some_and(|k| !matches!(k.0, "pem" | "txt"))) {
            files.add("", "icmp", m.pkt, format!("frame.number == {}", m.pkt), m.payload[at..].to_vec(), true);
            used.insert(m.pkt);
        }
    }
    used
}

/// Files that begin in the middle of a stream, after other data.
pub fn from_middle(files: &mut Files, flow: &Flow) {
    let filter = flow.filter();
    for dir in &flow.dirs {
        for s in dir.segs.iter().filter(|s| s.at > 0) {
            let d = &dir.data[s.at..];
            if !magic(d).is_some_and(|k| matches!(k.0, "png" | "jpg" | "zip" | "docx" | "xlsx" | "pptx" | "rar" | "7z" | "pdf" | "elf" | "exe" | "sqlite" | "kdbx")) {
                continue;
            }
            // Part of something that was already extracted.
            let start = &d[..d.len().min(64)];
            if files.list.iter().any(|f| f.filter == filter && f.notable && memmem::find(&f.data, start).is_some()) {
                continue;
            }
            files.add("", if flow.tcp { "raw_tcp" } else { "raw_udp" }, s.pkt, filter.clone(), d.to_vec(), true);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_cannot_leave_the_output_folder() {
        assert_eq!(base_name("../../etc/passwd").as_deref(), Some("passwd"));
        assert_eq!(base_name("C:\\x\\a.exe").as_deref(), Some("a.exe"));
        assert_eq!(base_name("/a/.."), None);
        assert_eq!(base_name("a\0b\nc").as_deref(), Some("abc"));
    }

    #[test]
    fn multipart_returns_only_files() {
        let body = b"--X\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nfield\r\n--X\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x.txt\"\r\n\r\nhello\r\n--X--\r\n";
        assert_eq!(multipart(body, "X"), vec![("x.txt".to_string(), b"hello".to_vec())]);
    }
}
