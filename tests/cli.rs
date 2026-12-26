//! Runs the real program on small captures that are built here.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let p = std::env::temp_dir().join(format!("upcap-test-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&p).unwrap();
        Dir(p)
    }
    fn write(&self, name: &str, data: &[u8]) -> PathBuf {
        let p = self.0.join(name);
        std::fs::write(&p, data).unwrap();
        p
    }
    fn upcap(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_upcap"));
        c.env("UPCAP_CONFIG_DIR", self.0.join("config"));
        c
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn pcap(link: u32, packets: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![];
    for v in [0xa1b2_c3d4u32, 0x0004_0002, 0, 0, 65535, link] {
        out.extend(v.to_le_bytes());
    }
    for (i, p) in packets.iter().enumerate() {
        for v in [1_700_000_000 + i as u32, 0, p.len() as u32, p.len() as u32] {
            out.extend(v.to_le_bytes());
        }
        out.extend(p);
    }
    out
}

/// Raw IPv4 packet from 10.0.0.1 to 10.0.0.2 (link type 101).
fn ip(proto: u8, body: &[u8]) -> Vec<u8> {
    let len = (20 + body.len()) as u16;
    let mut p = vec![0x45, 0, (len >> 8) as u8, len as u8, 0, 1, 0, 0, 64, proto, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2];
    p.extend(body);
    p
}

fn udp(dport: u16, body: &[u8]) -> Vec<u8> {
    let mut p = vec![0x9c, 0x40];
    p.extend(dport.to_be_bytes());
    p.extend(((8 + body.len()) as u16).to_be_bytes());
    p.extend([0, 0]);
    p.extend(body);
    ip(17, &p)
}

fn tcp(seq: u32, body: &[u8]) -> Vec<u8> {
    let mut p = vec![0x9c, 0x40, 0x23, 0x28];
    p.extend(seq.to_be_bytes());
    p.extend([0, 0, 0, 0, 0x50, 0x18, 0x20, 0, 0, 0, 0, 0]);
    p.extend(body);
    ip(6, &p)
}

fn dns_query(id: u16, name: &str) -> Vec<u8> {
    let mut q = id.to_be_bytes().to_vec();
    q.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        q.push(label.len() as u8);
        q.extend(label.bytes());
    }
    q.extend([0, 0, 1, 0, 1]);
    udp(53, &q)
}

fn dns_capture(flag: &str) -> Vec<u8> {
    let hex: String = flag.bytes().map(|b| format!("{b:02x}")).collect();
    let packets: Vec<_> = hex.as_bytes().chunks(8).enumerate().map(|(i, c)| dns_query(i as u16, &format!("{}.evil.example", std::str::from_utf8(c).unwrap()))).collect();
    pcap(101, &packets)
}

fn text(o: &Output) -> String {
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[test]
fn finds_a_flag_in_dns_queries() {
    let d = Dir::new("dns");
    let f = d.write("a.pcap", &dns_capture("CTF{hidden_in_subdomains}"));
    let s = text(&d.upcap().arg(&f).output().unwrap());
    assert!(s.contains("[FLAG] Flag: CTF{hidden_in_subdomains}"), "{s}");
    assert!(s.contains("Data hidden in DNS queries to evil.example"), "{s}");
    assert!(!s.contains('\x1b'), "no colors outside of a terminal");
}

#[test]
fn reads_usb_keyboard_input() {
    // usbmon header (link type 220) with an interrupt transfer from device 5, endpoint 0x81.
    let report = |shift: u8, key: u8| {
        let mut p = vec![0u8; 64];
        (p[8], p[9], p[10], p[11], p[12]) = (b'C', 1, 0x81, 5, 1);
        p[32..36].copy_from_slice(&8u32.to_le_bytes());
        p[36..40].copy_from_slice(&8u32.to_le_bytes());
        p.extend([shift, 0, key, 0, 0, 0, 0, 0]);
        p
    };
    // "CTF{", then "x" that is deleted again, then "ok}".
    let keys = [(2, 0x06), (2, 0x17), (2, 0x09), (2, 0x2f), (0, 0x1b), (0, 0x2a), (0, 0x12), (0, 0x0e), (2, 0x30)];
    let packets: Vec<_> = keys.iter().flat_map(|&(s, k)| [report(s, k), report(0, 0)]).collect();
    let d = Dir::new("usb");
    let f = d.write("k.pcap", &pcap(220, &packets));
    let s = text(&d.upcap().arg(&f).output().unwrap());
    assert!(s.contains("CTF{ok}"), "{s}");
}

#[test]
fn analyzes_a_compressed_capture_inside_a_stream() {
    let mut gz = flate2::write::GzEncoder::new(vec![], flate2::Compression::default());
    gz.write_all(&dns_capture("CTF{second_layer}")).unwrap();
    let gz = gz.finish().unwrap();
    // The two halves arrive in the wrong order.
    let (a, b) = gz.split_at(gz.len() / 2);
    let packets = [tcp(1000, b"hello"), tcp(1005 + a.len() as u32, b), tcp(1005, a)];
    let single = pcap(101, &[tcp(1000, &gz)]);
    let d = Dir::new("nested");
    let s = text(&d.upcap().arg(d.write("n.pcap", &single)).output().unwrap());
    assert!(s.contains("CTF{second_layer}"), "{s}");
    // Whether or not data after other content is unpacked, reassembly must not lose bytes.
    let rep = ultimate_pcap::analyze("x", pcap(101, &packets), &Default::default()).unwrap();
    assert_eq!(rep.captures[0].flows[0].dirs[0].data, [b"hello", &gz[..]].concat());
}

#[test]
fn json_and_extracted_files_are_written() {
    let png = [&b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR"[..], &[7; 40]].concat();
    let body = [format!("POST /up HTTP/1.1\r\nHost: h\r\nContent-Type: image/png\r\nContent-Length: {}\r\n\r\n", png.len()).as_bytes(), &png].concat();
    let d = Dir::new("files");
    let f = d.write("f.pcap", &pcap(101, &[tcp(1, &body)]));
    let out = d.0.join("out");
    let o = d.upcap().arg(&f).args(["--json", "-", "-x"]).arg(&out).output().unwrap();
    let v: serde_json::Value = serde_json::from_str(&text(&o)).unwrap();
    assert_eq!(v["captures"][0]["packets"], 1);
    let saved: Vec<_> = std::fs::read_dir(&out).unwrap().map(|e| std::fs::read(e.unwrap().path()).unwrap()).collect();
    assert!(saved.contains(&png), "the uploaded image must be saved unchanged");
}

#[test]
fn language_is_english_until_changed() {
    let d = Dir::new("lang");
    let f = d.write("a.pcap", &dns_capture("CTF{hidden_in_subdomains}"));
    let run = |args: &[&str]| text(&d.upcap().arg(&f).args(args).output().unwrap());
    assert!(run(&[]).contains("Findings"));
    assert!(run(&["--lang", "id"]).contains("Temuan"));
    assert!(run(&[]).contains("Findings"), "--lang must not be saved");
    assert!(d.upcap().args(["--set-lang", "id"]).status().unwrap().success());
    assert!(run(&[]).contains("Temuan"));
    assert!(run(&["--lang", "en"]).contains("Findings"));
}

#[test]
fn errors_are_reported() {
    let d = Dir::new("err");
    let bad = d.write("x.txt", b"not a capture");
    let good = d.write("a.pcap", &dns_capture("CTF{x}"));
    let fails = |args: &[&Path]| {
        let o = d.upcap().args(args).output().unwrap();
        assert_eq!(o.status.code(), Some(1));
        String::from_utf8(o.stderr).unwrap()
    };
    assert!(fails(&[&bad]).contains("not a pcap"));
    assert!(fails(&[&d.0.join("missing")]).contains("could not be read"));
    assert!(fails(&[]).contains("--gui"));
    assert!(fails(&[&good, Path::new("-f"), Path::new("re:(")]).contains("not valid"));
}

#[test]
fn damaged_captures_do_not_crash() {
    let mut whole = dns_capture("CTF{hidden_in_subdomains}");
    whole.extend(&pcap(101, &[tcp(1, b"GET /a?x=1 HTTP/1.1\r\nHost: h\r\nContent-Length: 99999999999\r\n\r\n")])[24..]);
    for end in (0..whole.len()).step_by(7) {
        let _ = ultimate_pcap::analyze("cut", whole[..end].to_vec(), &Default::default());
    }
    let mut seed = 1u32;
    for _ in 0..150 {
        let mut d = whole.clone();
        for _ in 0..6 {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let at = 24 + seed as usize % (d.len() - 24);
            d[at] = (seed >> 24) as u8;
        }
        let _ = ultimate_pcap::analyze("noise", d, &Default::default());
    }
}

#[test]
fn packet_list_is_sorted_as_a_whole() {
    // Sizes differ, and every packet comes from the next address: 10.0.0.12 down to 10.0.0.1.
    let packets: Vec<_> = (1..=12u8).map(|i| {
        let mut p = udp(9, &vec![b'a'; [30, 10, 20][i as usize % 3]]);
        p[15] = 13 - i;
        p
    }).chain([vec![0; 5]]).collect();
    let d = Dir::new("sort");
    let g = Gui::start(&d, &d.write("s.pcap", &pcap(101, &packets)));
    let get = |query: &str| {
        let (code, r) = g.send("GET", &format!("/api/packets?{query}"), &format!("127.0.0.1:{}", g.1), &g.2, "");
        assert_eq!(code, 200, "{r}");
        let v: serde_json::Value = serde_json::from_str(&r[r.find("\r\n\r\n").unwrap() + 4..]).unwrap();
        (v["from"].as_u64().unwrap(), v["rows"].as_array().unwrap().iter().map(|x| x["n"].as_u64().unwrap()).collect::<Vec<_>>())
    };
    assert_eq!(get("n=3"), (1, vec![1, 2, 3]));
    // Equal sizes stay in file order, also when reversed.
    assert_eq!(get("sort=length&n=6"), (1, vec![13, 1, 4, 7, 10, 2]));
    assert_eq!(get("sort=length&desc=1&n=5"), (1, vec![3, 6, 9, 12, 2]));
    // 10.0.0.2 comes before 10.0.0.10, and the packet without an address is last either way.
    assert_eq!(get("sort=src&n=20").1, vec![12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 13]);
    assert_eq!(get("sort=src&desc=1&n=20").1, vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13]);
    assert_eq!(get("sort=time&desc=1&from=3&n=2"), (3, vec![11, 10]));
    assert_eq!(get("sort=src&packet=5&n=2"), (8, vec![5, 4]));
}

struct Gui(Child, u16, String);

impl Drop for Gui {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Gui {
    fn start(d: &Dir, file: &Path) -> Self {
        let mut c = d.upcap().arg(file).args(["--gui", "--no-browser"]).stdout(Stdio::piped()).spawn().unwrap();
        let mut line = String::new();
        BufReader::new(c.stdout.take().unwrap()).read_line(&mut line).unwrap();
        let (address, token) = line.trim().split_once("http://127.0.0.1:").unwrap().1.split_once("/#").unwrap();
        Gui(c, address.parse().unwrap(), token.into())
    }
    fn send(&self, method: &str, path: &str, host: &str, token: &str, body: &str) -> (u16, String) {
        let mut s = TcpStream::connect(("127.0.0.1", self.1)).unwrap();
        write!(s, "{method} {path} HTTP/1.1\r\nHost: {host}\r\nX-Token: {token}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
        let mut r = String::new();
        s.read_to_string(&mut r).unwrap();
        (r[9..12].parse().unwrap(), r)
    }
}

#[test]
fn interface_is_protected_and_changes_language() {
    let d = Dir::new("gui");
    let g = Gui::start(&d, &d.write("a.pcap", &dns_capture("CTF{hidden_in_subdomains}")));
    let host = format!("127.0.0.1:{}", g.1);
    assert_eq!(g.send("GET", "/", &host, "", "").0, 200);
    assert_eq!(g.send("GET", "/api/state", &host, "wrong", "").0, 403);
    assert_eq!(g.send("GET", "/api/state", "evil.example", &g.2, "").0, 403);
    let (code, body) = g.send("GET", "/api/state", &host, &g.2, "");
    assert!(code == 200 && body.contains("CTF{hidden_in_subdomains}") && body.contains("\"Settings\""), "{body}");
    let (code, body) = g.send("POST", "/api/settings", &host, &g.2, r#"{"language":"id","formats":[],"xor":false,"theme":"auto"}"#);
    assert!(code == 200 && body.contains("\"Pengaturan\"") && body.contains("Data tersembunyi di query DNS"), "{body}");
    let (code, body) = g.send("POST", "/api/settings", &host, &g.2, r#"{"language":"id","formats":["re:("],"xor":false,"theme":"auto"}"#);
    assert!(code == 422 && body.contains("tidak valid"), "{body}");
    let saved = std::fs::read_to_string(d.0.join("config/settings.json")).unwrap();
    assert!(saved.contains("\"id\""));
}
