//! HTTP/1.x messages inside reassembled TCP streams.

use crate::decode;
use crate::flow::Flow;
use memchr::memmem;

const METHODS: [&str; 9] = ["GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS ", "PATCH ", "PROPFIND ", "CONNECT "];

#[derive(Debug, Default, Clone)]
pub struct Message {
    pub flow: usize,
    pub pkt: u32,
    pub request: bool,
    pub method: String,
    pub uri: String,
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// For a response: index of the request it answers.
    pub answers: Option<usize>,
}

impl Message {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|h| h.0.eq_ignore_ascii_case(name)).map(|h| h.1.as_str())
    }

    pub fn path(&self) -> &str {
        self.uri.split(['?', '#']).next().unwrap_or("")
    }

    pub fn query(&self) -> Vec<(String, String)> {
        let q = self.uri.split_once('?').map_or("", |x| x.1);
        q.split('&').filter_map(|p| p.split_once('=')).map(|(k, v)| (k.to_string(), String::from_utf8_lossy(&decode::percent(v.as_bytes())).into_owned())).collect()
    }
}

pub fn starts_request(d: &[u8]) -> bool {
    METHODS.iter().any(|m| d.starts_with(m.as_bytes()))
}

fn starts_message(d: &[u8]) -> bool {
    d.starts_with(b"HTTP/1.") || starts_request(d)
}

pub fn parse_flow(id: usize, flow: &Flow, out: &mut Vec<Message>) {
    let first = out.len();
    for dir in &flow.dirs {
        parse_dir(id, dir, out);
    }
    // Pipelined or not, responses come back in the order of the requests.
    let requests: Vec<usize> = (first..out.len()).filter(|&i| out[i].request).collect();
    let mut next = requests.into_iter();
    for m in out[first..].iter_mut().filter(|m| !m.request && m.status >= 200) {
        m.answers = next.next();
    }
}

fn parse_dir(id: usize, dir: &crate::flow::Dir, out: &mut Vec<Message>) {
    let d = &dir.data;
    let mut at = 0;
    while at < d.len() {
        if !starts_message(&d[at..]) {
            // Lost packets or unknown data: continue at the next recognizable message.
            let next = dir.segs.iter().map(|s| s.at).filter(|&a| a > at).find(|&a| starts_message(&d[a..]));
            let Some(n) = next else { return };
            at = n;
        }
        let rest = &d[at..];
        let Some((head_len, gap)) = memmem::find(rest, b"\r\n\r\n").map(|i| (i, 4)).or_else(|| memmem::find(rest, b"\n\n").map(|i| (i, 2))) else { return };
        let head = String::from_utf8_lossy(&rest[..head_len]).into_owned();
        let mut lines = head.lines();
        let start = lines.next().unwrap_or("");
        let mut words = start.split(' ');
        let mut m = Message { flow: id, pkt: dir.packet_at(at), request: !start.starts_with("HTTP/"), ..Default::default() };
        if m.request {
            m.method = words.next().unwrap_or("").into();
            m.uri = words.next().unwrap_or("").into();
        } else {
            m.status = words.nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
        }
        m.headers = lines.filter_map(|l| l.split_once(':')).map(|(k, v)| (k.trim().into(), v.trim().into())).collect();
        let body = &rest[head_len + gap..];
        let chunked = m.header("transfer-encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
        let length = m.header("content-length").and_then(|v| v.parse::<usize>().ok());
        let used = if chunked {
            let (data, used) = unchunk(body);
            m.body = data;
            used
        } else {
            let n = match length {
                Some(n) => n.min(body.len()),
                None if m.request || m.status < 200 || matches!(m.status, 204 | 304) => 0,
                None => body.len(),
            };
            // The answer to HEAD announces a length but has no body.
            let n = if !m.request && starts_message(body) { 0 } else { n };
            m.body = body[..n].to_vec();
            n
        };
        if m.header("content-encoding").is_some() {
            if let Some(v) = decode::inflate(&m.body) {
                m.body = v;
            }
        }
        out.push(m);
        at += head_len + gap + used;
    }
}

fn unchunk(b: &[u8]) -> (Vec<u8>, usize) {
    let (mut out, mut at) = (vec![], 0);
    while let Some(eol) = memmem::find(&b[at..], b"\r\n") {
        let line = String::from_utf8_lossy(&b[at..at + eol]);
        let Ok(n) = usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16) else { break };
        at += eol + 2;
        let end = at.saturating_add(n).min(b.len());
        out.extend_from_slice(&b[at..end]);
        at = (end + 2).min(b.len());
        if n == 0 || end == b.len() {
            break;
        }
    }
    (out, at)
}
