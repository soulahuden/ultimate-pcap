//! Encodings, file signatures, and automatic layer-by-layer decoding.

use std::io::Read;

pub const MAX_UNPACK: u64 = 256 << 20;

/// `(extension, MIME type)` from the first bytes of a file.
pub fn magic(d: &[u8]) -> Option<(&'static str, &'static str)> {
    const SIGS: &[(&[u8], &str, &str)] = &[
        (b"\x89PNG\r\n\x1a\n", "png", "image/png"),
        (b"\xff\xd8\xff", "jpg", "image/jpeg"),
        (b"GIF87a", "gif", "image/gif"),
        (b"GIF89a", "gif", "image/gif"),
        (b"PK\x03\x04", "zip", "application/zip"),
        (b"Rar!\x1a\x07", "rar", "application/vnd.rar"),
        (b"7z\xbc\xaf\x27\x1c", "7z", "application/x-7z-compressed"),
        (b"%PDF-", "pdf", "application/pdf"),
        (b"\x7fELF", "elf", "application/x-elf"),
        (b"\x1f\x8b\x08", "gz", "application/gzip"),
        (b"BZh91AY&SY", "bz2", "application/x-bzip2"),
        (b"\xfd7zXZ\x00", "xz", "application/x-xz"),
        (b"SQLite format 3\x00", "sqlite", "application/vnd.sqlite3"),
        (b"\x03\xd9\xa2\x9a", "kdbx", "application/x-keepass"),
        (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole", "application/x-ole-storage"),
        (b"OggS\x00", "ogg", "audio/ogg"),
        (b"ID3\x03", "mp3", "audio/mpeg"),
        (b"ID3\x04", "mp3", "audio/mpeg"),
        (b"fLaC", "flac", "audio/flac"),
        (b"\x0a\x0d\x0d\x0a", "pcapng", "application/x-pcapng"),
        (b"\xd4\xc3\xb2\xa1", "pcap", "application/vnd.tcpdump.pcap"),
        (b"\xa1\xb2\xc3\xd4", "pcap", "application/vnd.tcpdump.pcap"),
        (b"\xca\xfe\xba\xbe", "class", "application/java-vm"),
        (b"-----BEGIN ", "pem", "application/x-pem-file"),
        (b"ElfFile\x00", "evtx", "application/x-evtx"),
    ];
    if let Some(s) = SIGS.iter().find(|s| d.starts_with(s.0)) {
        if s.1 == "zip" {
            let head = &d[..d.len().min(4096)];
            let has = |n: &[u8]| memchr::memmem::find(head, n).is_some();
            for (mark, ext) in [(&b"word/"[..], "docx"), (b"xl/", "xlsx"), (b"ppt/", "pptx"), (b"META-INF/", "jar")] {
                if has(mark) {
                    return Some((ext, s.2));
                }
            }
        }
        return Some((s.1, s.2));
    }
    if d.len() > 0x40 && d.starts_with(b"MZ") {
        let pe = u32::from_le_bytes(d[0x3c..0x40].try_into().unwrap()) as usize;
        if d.get(pe..pe.saturating_add(4)) == Some(b"PE\0\0") {
            return Some(("exe", "application/vnd.microsoft.portable-executable"));
        }
    }
    match (d.get(..4), d.get(8..12)) {
        (Some(b"RIFF"), Some(b"WAVE")) => return Some(("wav", "audio/wav")),
        (Some(b"RIFF"), Some(b"WEBP")) => return Some(("webp", "image/webp")),
        _ => {}
    }
    if d.get(257..262) == Some(b"ustar") {
        return Some(("tar", "application/x-tar"));
    }
    if d.get(4..8) == Some(b"ftyp") {
        return Some(("mp4", "video/mp4"));
    }
    None
}

pub fn is_text(d: &[u8]) -> bool {
    !d.is_empty() && std::str::from_utf8(d).is_ok_and(|s| s.chars().all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t')))
}

/// Text that a person might have written: mostly letters, digits, and common punctuation.
pub fn is_plausible(d: &[u8]) -> bool {
    let good = d.iter().filter(|b| b.is_ascii_alphanumeric() || b" _-{}.,:/=!?@\r\n".contains(b)).count();
    is_text(d) && good * 100 >= d.len() * 85
}

pub fn hex(d: &[u8]) -> Option<Vec<u8>> {
    if !d.len().is_multiple_of(2) {
        return None;
    }
    let v = |b: u8| (b as char).to_digit(16).map(|x| x as u8);
    d.chunks(2).map(|p| Some(v(p[0])? << 4 | v(p[1])?)).collect()
}

fn bits(d: &[u8], width: u32, value: impl Fn(u8) -> Option<u8>) -> Option<Vec<u8>> {
    let body = &d[..d.iter().rposition(|&b| b != b'=').map_or(0, |i| i + 1)];
    let (mut acc, mut n) = (0u32, 0u32);
    let mut out = Vec::with_capacity(body.len() * width as usize / 8);
    for &b in body {
        acc = acc << width | value(b)? as u32;
        n += width;
        if n >= 8 {
            n -= 8;
            out.push((acc >> n) as u8);
            acc &= (1 << n) - 1;
        }
    }
    // Leftover bits of a valid encoding are always fewer than one symbol, and zero.
    (n < width && acc == 0).then_some(out)
}

pub fn base64(d: &[u8]) -> Option<Vec<u8>> {
    bits(d, 6, |b| {
        Some(match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        })
    })
}

pub fn base32(d: &[u8]) -> Option<Vec<u8>> {
    bits(d, 5, |b| {
        Some(match b.to_ascii_uppercase() {
            c @ b'A'..=b'Z' => c - b'A',
            c @ b'2'..=b'7' => c - b'2' + 26,
            _ => return None,
        })
    })
}

pub fn binary(d: &[u8]) -> Option<Vec<u8>> {
    if d.len() < 16 || !d.len().is_multiple_of(8) {
        return None;
    }
    d.chunks(8).map(|c| c.iter().try_fold(0u8, |a, &b| matches!(b, b'0' | b'1').then(|| a << 1 | (b - b'0')))).collect()
}

pub fn percent(d: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(d.len());
    let mut i = 0;
    while i < d.len() {
        if d[i] == b'%' {
            if let Some(v) = d.get(i + 1..i + 3).and_then(hex) {
                out.push(v[0]);
                i += 3;
                continue;
            }
        }
        out.push(d[i]);
        i += 1;
    }
    out
}

pub fn inflate(d: &[u8]) -> Option<Vec<u8>> {
    let mut out = vec![];
    if d.starts_with(&[0x1f, 0x8b]) {
        let _ = flate2::read::MultiGzDecoder::new(d).take(MAX_UNPACK).read_to_end(&mut out);
    } else if d.len() > 6 && d[0] == 0x78 && (u16::from(d[0]) << 8 | u16::from(d[1])) % 31 == 0 {
        let _ = flate2::read::ZlibDecoder::new(d).take(MAX_UNPACK).read_to_end(&mut out);
    }
    (!out.is_empty()).then_some(out)
}

#[derive(Clone, Debug, PartialEq)]
pub struct Decoded {
    /// Names of the decoding steps, outermost first.
    pub chain: Vec<&'static str>,
    pub data: Vec<u8>,
}

/// Peels off encodings until the result is readable text or a known file.
/// Returns `None` when nothing sensible comes out.
pub fn smart(input: &[u8]) -> Option<Decoded> {
    let mut chain = vec![];
    let mut data = input.to_vec();
    while chain.len() < 8 {
        let Some((name, next)) = peel(&data) else { break };
        chain.push(name);
        data = next;
    }
    (!chain.is_empty()).then_some(Decoded { chain, data })
}

fn peel(d: &[u8]) -> Option<(&'static str, Vec<u8>)> {
    if let Some(v) = inflate(d) {
        return Some(("gzip/zlib", v));
    }
    let clean: Vec<u8> = d.iter().copied().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.len() < 8 {
        return None;
    }
    let good = |v: &[u8]| !v.is_empty() && (magic(v).is_some() || inflate(v).is_some_and(|x| is_text(&x) || magic(&x).is_some()) || is_plausible(v));
    let mixed_case = clean.iter().any(u8::is_ascii_uppercase) && clean.iter().any(u8::is_ascii_lowercase);
    let mut tries: Vec<(&'static str, Option<Vec<u8>>)> = vec![("binary", binary(&clean)), ("hex", hex(&clean))];
    if !mixed_case {
        tries.push(("base32", base32(&clean)));
    }
    tries.push(("base64", base64(&clean)));
    if let Some((n, Some(v))) = tries.into_iter().find(|(_, v)| v.as_deref().is_some_and(good)) {
        return Some((n, v));
    }
    let un = percent(d);
    (un != d && is_text(&un)).then_some(("url", un))
}

/// A file inside a ZIP archive.
pub struct ZipEntry {
    pub name: String,
    pub encrypted: bool,
    /// Absent for encrypted entries, directories, and unsupported compression methods.
    pub data: Option<Vec<u8>>,
}

pub fn unzip(d: &[u8]) -> Vec<ZipEntry> {
    let le16 = |at: usize| Some(u16::from_le_bytes(d.get(at..at + 2)?.try_into().ok()?) as usize);
    let le32 = |at: usize| Some(u32::from_le_bytes(d.get(at..at + 4)?.try_into().ok()?) as usize);
    let mut out = vec![];
    let mut total = 0u64;
    for at in memchr::memmem::find_iter(d, b"PK\x01\x02").take(2000) {
        let entry = (|| {
            let (flags, method, size) = (le16(at + 8)?, le16(at + 10)?, le32(at + 20)?);
            let (nlen, local) = (le16(at + 28)?, le32(at + 42)?);
            let name = String::from_utf8_lossy(d.get(at + 46..at + 46 + nlen)?).into_owned();
            let encrypted = flags & 1 != 0;
            let start = local + 30 + le16(local + 26)? + le16(local + 28)?;
            let raw = d.get(start..(start + size).min(d.len()))?;
            let mut data = vec![];
            let ok = !encrypted && !name.ends_with('/') && match method {
                0 => {
                    data = raw.to_vec();
                    true
                }
                8 => flate2::read::DeflateDecoder::new(raw).take(MAX_UNPACK.saturating_sub(total)).read_to_end(&mut data).is_ok(),
                _ => false,
            };
            total += data.len() as u64;
            Some(ZipEntry { name, encrypted, data: ok.then_some(data) })
        })();
        out.extend(entry);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decoders_accept_valid_and_reject_invalid_input() {
        assert_eq!(base64(b"ZmxhZ3t4fQ==").unwrap(), b"flag{x}");
        assert_eq!(base64(b"ZmxhZ3t4fQ").unwrap(), b"flag{x}");
        assert_eq!(base32(b"mzwgcz33pb6q").unwrap(), b"flag{x}");
        assert_eq!(hex(b"666c6167").unwrap(), b"flag");
        assert!(base64(b"not valid!").is_none() && hex(b"abc").is_none() && hex(b"zz").is_none());
    }

    #[test]
    fn smart_peels_several_layers() {
        // hex(base64("flag{two_layers}"))
        let d = smart(b"5a6d78685a33743064323966624746355a584a7a66513d3d").unwrap();
        assert_eq!((d.chain, d.data), (vec!["hex", "base64"], b"flag{two_layers}".to_vec()));
        assert!(smart(b"wwwmailcdnimages").is_none());
        assert!(smart(b"flag{already_plain}").is_none());
    }

    #[test]
    fn hostile_zip_does_not_panic() {
        let mut z = b"PK\x01\x02".to_vec();
        z.extend([0xff; 60]);
        assert!(unzip(&z).is_empty());
        assert!(unzip(b"PK\x01\x02").is_empty());
    }
}
