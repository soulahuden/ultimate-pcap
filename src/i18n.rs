//! Every text shown to the user, in every language. English is the default.

use crate::Finding;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Lang {
    #[default]
    En,
    Id,
}

/// `(key, English, Indonesian)`. Findings use `KEY` for the title and `KEY.about` for the explanation.
const TEXTS: &[(&str, &str, &str)] = &[
    // Findings
    ("flag.found", "Flag: {flag}", "Flag: {flag}"),
    ("flag.found.about", "Found in {where} ({how}).", "Ditemukan di {where} ({how})."),
    ("flag.fragment", "Part of a flag: {flag}", "Potongan flag: {flag}"),
    ("flag.fragment.about", "Starts like a flag but has no closing bracket. The rest may be elsewhere. Found in {where} ({how}).", "Awalnya seperti flag tetapi kurung tutupnya tidak ada. Sisanya mungkin di tempat lain. Ditemukan di {where} ({how})."),
    ("flag.similar", "Looks like a flag: {flag}", "Mirip flag: {flag}"),
    ("flag.similar.about", "Has the shape of a flag, but may be code or ordinary text. Found in {where} ({how}).", "Bentuknya seperti flag, tetapi bisa jadi kode atau teks biasa. Ditemukan di {where} ({how})."),
    ("usb.keyboard", "USB keyboard {device}: {count} key presses", "Keyboard USB {device}: {count} ketikan"),
    ("usb.keyboard.about", "The typed text after corrections and cursor movement, assuming a US keyboard layout.", "Teks yang diketik setelah koreksi dan gerakan kursor, dengan asumsi layout keyboard US."),
    ("usb.keyboard.short", "typed USB keyboard text", "teks ketikan keyboard USB"),
    ("usb.mouse", "USB mouse {device}: {count} strokes drawn", "Mouse USB {device}: {count} goresan"),
    ("usb.mouse.about", "Movement with a button held is shown as a drawing. {points} positions in total.", "Gerakan saat tombol ditekan ditampilkan sebagai gambar. Total {points} posisi."),
    ("usb.tablet", "USB tablet {device}: {count} strokes drawn", "Tablet USB {device}: {count} goresan"),
    ("usb.tablet.about", "Pen strokes shown as a drawing. {points} positions in total.", "Goresan pena ditampilkan sebagai gambar. Total {points} posisi."),
    ("dns.exfil", "Data hidden in DNS queries to {domain}", "Data tersembunyi di query DNS ke {domain}"),
    ("dns.exfil.about", "{count} queries carry pieces of data in their subdomains. This is the reassembled result.", "{count} query membawa potongan data di subdomainnya. Ini hasil rakitannya."),
    ("dns.exfil.short", "DNS queries", "query DNS"),
    ("dns.suspicious", "Unusual DNS queries to {domain}", "Query DNS tidak wajar ke {domain}"),
    ("dns.suspicious.about", "{count} different long, random-looking subdomains. Possibly tunnelling or encrypted data; it could not be decoded automatically.", "{count} subdomain panjang yang terlihat acak. Mungkin tunnelling atau data terenkripsi; tidak bisa di-decode otomatis."),
    ("dns.suspicious.short", "unusual DNS queries", "query DNS tidak wajar"),
    ("dns.answer", "Data in DNS {type} answers from {domain}", "Data di jawaban DNS {type} dari {domain}"),
    ("dns.answer.about", "The {type} records contain encoded data.", "Record {type} berisi data yang di-encode."),
    ("dns.answer.short", "DNS answers", "jawaban DNS"),
    ("icmp.data", "Data in pings from {src} to {dst}", "Data di ping dari {src} ke {dst}"),
    ("icmp.data.about", "{count} ICMP packets carry {bytes} bytes that no ordinary ping program sends.", "{count} paket ICMP membawa {bytes} byte yang tidak dikirim program ping biasa."),
    ("icmp.data.short", "ICMP payloads", "payload ICMP"),
    ("icmp.repeat", "{count} pings with the same unusual content", "{count} ping dengan isi tidak biasa yang sama"),
    ("icmp.repeat.about", "Every packet carries the same text. This is often noise meant to distract.", "Semua paket membawa teks yang sama. Ini sering kali noise untuk mengecoh."),
    ("icmp.repeat.short", "repeated ICMP payload", "payload ICMP berulang"),
    ("header.covert", "Message in the {field} field of {proto} packets", "Pesan di field {field} pada paket {proto}"),
    ("header.covert.about", "Read from {count} packets ({src} → {dst}), one value per packet, {order}. {how}", "Dibaca dari {count} paket ({src} → {dst}), satu nilai per paket, {order}. {how}"),
    ("header.covert.short", "packet header values", "nilai header paket"),
    ("how.value", "Each value is a character code.", "Setiap nilai adalah kode karakter."),
    ("how.bits", "Two different values stand for 0 and 1.", "Dua nilai berbeda mewakili 0 dan 1."),
    ("how.thousands", "The last three digits are a character code.", "Tiga digit terakhir adalah kode karakter."),
    ("how.high", "The high byte is a character code.", "Byte tinggi adalah kode karakter."),
    ("how.top", "The highest byte is a character code.", "Byte tertinggi adalah kode karakter."),
    ("how.ascii", "Every byte of the value is a character.", "Setiap byte dari nilai adalah satu karakter."),
    ("order.file", "in file order", "sesuai urutan file"),
    ("order.time", "in time order", "sesuai urutan waktu"),
    ("http.param", "Data sent through the \"{param}\" parameter of {url}", "Data dikirim lewat parameter \"{param}\" di {url}"),
    ("http.param.about", "{client} sent it in {count} {method} requests. This is the reassembled result.", "{client} mengirimnya dalam {count} request {method}. Ini hasil rakitannya."),
    ("http.param.short", "HTTP parameters", "parameter HTTP"),
    ("http.body", "Data sent in pieces to {url}", "Data dikirim bertahap ke {url}"),
    ("http.body.about", "{client} sent it in the bodies of {count} requests. This is the reassembled result.", "{client} mengirimnya di body {count} request. Ini hasil rakitannya."),
    ("http.body.short", "HTTP request bodies", "body request HTTP"),
    ("http.parts", "Data received in pieces from {url}", "Data diterima bertahap dari {url}"),
    ("http.parts.about", "{client} requested {count} numbered addresses. Their answers are joined in numeric order.", "{client} meminta {count} alamat bernomor. Jawabannya digabung sesuai urutan nomor."),
    ("http.parts.short", "numbered HTTP answers", "jawaban HTTP bernomor"),
    ("file.found", "File: {name} ({type}, {size})", "File: {name} ({type}, {size})"),
    ("file.found.about", "Transferred via {source}.", "Dikirim lewat {source}."),
    ("file.many", "{count} files of type {type}", "{count} file berjenis {type}"),
    ("file.many.about", "Transferred via {source}. They may be parts of one whole.", "Dikirim lewat {source}. Mungkin bagian dari satu kesatuan."),
    ("file.locked", "Password-protected archive: {name} ({size})", "Arsip berpassword: {name} ({size})"),
    ("file.locked.about", "Transferred via {source}. The password may be elsewhere in this capture. Locked: {entries}", "Dikirim lewat {source}. Passwordnya mungkin ada di bagian lain capture ini. Terkunci: {entries}"),
    ("nested", "Another capture inside: {name}", "Ada capture lain di dalamnya: {name}"),
    ("nested.about", "Its {packets} packets were analyzed as well.", "Isinya, {packets} paket, ikut dianalisis."),
    ("capture.comment", "Comment stored in the capture", "Komentar tersimpan di capture"),
    ("capture.comment.about", "Written by whoever saved the file. Wireshark shows it under Capture File Properties or in the packet.", "Ditulis oleh orang yang menyimpan file. Wireshark menampilkannya di Capture File Properties atau di paketnya."),
    ("capture.comment.short", "a capture comment", "komentar capture"),
    ("capture.secrets", "TLS keys stored in the capture", "Kunci TLS tersimpan di capture"),
    ("capture.secrets.about", "Wireshark uses these keys automatically to decrypt the TLS traffic.", "Wireshark otomatis memakai kunci ini untuk mendekripsi lalu lintas TLS."),
    ("capture.secrets.short", "embedded TLS keys", "kunci TLS tertanam"),
    ("capture.truncated", "The capture is damaged or cut off", "Capture rusak atau terpotong"),
    ("capture.truncated.about", "Reading stopped at offset {offset}, after {packets} packets.", "Pembacaan berhenti di offset {offset}, setelah {packets} paket."),
    ("capture.order", "Packets are not in time order", "Urutan paket tidak sesuai waktu"),
    ("capture.order.about", "{count} packets are older than the one before them. Sorting by time may reveal a message.", "{count} paket lebih tua dari paket sebelumnya. Mengurutkan berdasarkan waktu mungkin memunculkan pesan."),
    // Places and sources
    ("where.stream", "stream {0} ({1})", "stream {0} ({1})"),
    ("where.file", "the file {0}", "file {0}"),
    ("where.http", "an HTTP body in stream {0}", "body HTTP di stream {0}"),
    ("where.icmp", "ICMP payloads ({0})", "payload ICMP ({0})"),
    ("where.raw", "the capture file at offset {0}", "file capture di offset {0}"),
    ("via.plain", "plain text", "teks biasa"),
    ("source.http", "HTTP", "HTTP"),
    ("source.upload", "HTTP upload", "upload HTTP"),
    ("source.http_parts", "HTTP in several parts", "HTTP dalam beberapa bagian"),
    ("source.http_partial", "HTTP in several parts, some of which are missing", "HTTP dalam beberapa bagian, sebagian hilang"),
    ("source.ftp", "FTP", "FTP"),
    ("source.tftp", "TFTP", "TFTP"),
    ("source.mail", "mail attachment", "lampiran email"),
    ("source.raw_tcp", "a plain TCP connection", "koneksi TCP langsung"),
    ("source.raw_udp", "plain UDP packets", "paket UDP langsung"),
    ("source.icmp", "ping packets", "paket ping"),
    ("source.archive", "an archive in this capture", "arsip di dalam capture ini"),
    ("source.decoded", "hidden data that was decoded", "data tersembunyi yang sudah di-decode"),
    // Severity
    ("sev.flag", "Flag", "Flag"),
    ("sev.high", "High", "Tinggi"),
    ("sev.medium", "Medium", "Sedang"),
    ("sev.low", "Low", "Rendah"),
    ("sev.info", "Info", "Info"),
    // Errors
    ("err.not_capture", "This is not a pcap or pcapng file.", "Ini bukan file pcap atau pcapng."),
    ("err.bad_format", "The flag format is not valid. Example: picoCTF{...}", "Format flag tidak valid. Contoh: picoCTF{...}"),
    ("err.too_large", "The file is larger than 2 GiB.", "Ukuran file lebih dari 2 GiB."),
    ("err.read", "The file could not be read: {0}", "File tidak bisa dibaca: {0}"),
    ("err.write", "The files could not be saved: {0}", "File tidak bisa disimpan: {0}"),
    ("err.server", "The interface could not be started: {0}", "Antarmuka tidak bisa dijalankan: {0}"),
    ("err.settings", "The settings could not be saved: {0}", "Pengaturan tidak bisa disimpan: {0}"),
    ("err.no_file", "Name a capture file, or use --gui to open the interface.", "Sebutkan file capture, atau pakai --gui untuk membuka antarmuka."),
    // Command line
    ("cli.packets", "Packets", "Paket"),
    ("cli.time", "Captured", "Direkam"),
    ("cli.protocols", "Protocols", "Protokol"),
    ("cli.findings", "Findings", "Temuan"),
    ("cli.none", "Nothing notable was found. Try --xor, a flag format with -f, or --gui to look around.", "Tidak ada temuan penting. Coba --xor, format flag dengan -f, atau --gui untuk melihat-lihat."),
    ("cli.packet", "packets", "paket"),
    ("cli.filter", "filter", "filter"),
    ("cli.steps", "decoded", "decode"),
    ("cli.more", "... {0} more (use -a to show all)", "... {0} lagi (pakai -a untuk melihat semua)"),
    ("cli.cut", "... {0} more bytes (use -x DIR to save everything)", "... {0} byte lagi (pakai -x DIR untuk menyimpan semua)"),
    ("cli.saved", "{0} files saved to {1}", "{0} file disimpan ke {1}"),
    ("cli.unsafe", "Files come straight from the capture and may be malicious.", "File berasal langsung dari capture dan bisa berbahaya."),
    ("cli.binary", "{0} bytes of binary data", "{0} byte data biner"),
    ("cli.drawing", "Use --gui to see the drawing, or -x DIR to save it as SVG.", "Pakai --gui untuk melihat gambarnya, atau -x DIR untuk menyimpannya sebagai SVG."),
    ("cli.inside", "Inside {0}", "Di dalam {0}"),
    ("cli.gui", "Ultimate PCAP is running at {0}", "Ultimate PCAP berjalan di {0}"),
    ("cli.stop", "Press Ctrl+C to stop.", "Tekan Ctrl+C untuk berhenti."),
    ("cli.enter", "Press Enter to close this window.", "Tekan Enter untuk menutup jendela ini."),
    ("cli.lang_saved", "Language saved: English", "Bahasa disimpan: Indonesia"),
    // Interface
    ("ui.open", "Open capture", "Buka capture"),
    ("ui.drop", "Drop a pcap or pcapng file here", "Letakkan file pcap atau pcapng di sini"),
    ("ui.drop_hint", "The file stays on this computer.", "File tetap di komputer ini."),
    ("ui.busy", "Analyzing…", "Menganalisis…"),
    ("ui.findings", "Findings", "Temuan"),
    ("ui.overview", "Overview", "Ringkasan"),
    ("ui.streams", "Streams", "Stream"),
    ("ui.files", "Files", "File"),
    ("ui.usb", "USB input", "Input USB"),
    ("ui.dns", "DNS", "DNS"),
    ("ui.packets", "Packets", "Paket"),
    ("ui.settings", "Settings", "Pengaturan"),
    ("ui.language", "Language", "Bahasa"),
    ("ui.formats", "Flag formats", "Format flag"),
    ("ui.formats_hint", "One per line, for example picoCTF{...}. Leave empty to search for common formats.", "Satu per baris, misalnya picoCTF{...}. Kosongkan untuk mencari format yang umum."),
    ("ui.xor", "Also try single-byte XOR", "Coba juga XOR satu byte"),
    ("ui.xor_hint", "Slower, and short formats give false matches.", "Lebih lambat, dan format pendek menghasilkan kecocokan palsu."),
    ("ui.theme", "Theme", "Tema"),
    ("ui.theme_auto", "Same as system", "Ikuti sistem"),
    ("ui.theme_light", "Light", "Terang"),
    ("ui.theme_dark", "Dark", "Gelap"),
    ("ui.save", "Save", "Simpan"),
    ("ui.cancel", "Cancel", "Batal"),
    ("ui.copy", "Copy", "Salin"),
    ("ui.copied", "Copied", "Tersalin"),
    ("ui.download", "Download", "Unduh"),
    ("ui.evidence", "Evidence packets", "Paket bukti"),
    ("ui.filter", "Wireshark filter", "Filter Wireshark"),
    ("ui.decoded", "Decoded with", "Di-decode dengan"),
    ("ui.result", "Result", "Hasil"),
    ("ui.none", "Nothing here.", "Tidak ada isinya."),
    ("ui.no_findings", "Nothing notable was found. Try setting the flag format, or look through the streams.", "Tidak ada temuan penting. Coba atur format flag, atau telusuri stream."),
    ("ui.select", "Select an item to see its details.", "Pilih item untuk melihat detailnya."),
    ("ui.search", "Search", "Cari"),
    ("ui.capture", "Capture", "Capture"),
    ("ui.inside", "inside {0}", "di dalam {0}"),
    ("ui.start", "First packet", "Paket pertama"),
    ("ui.duration", "Duration", "Durasi"),
    ("ui.protocols", "Packets by protocol", "Paket per protokol"),
    ("ui.hosts", "Busiest hosts", "Host tersibuk"),
    ("ui.host", "Host", "Host"),
    ("ui.bytes", "Bytes", "Byte"),
    ("ui.protocol", "Protocol", "Protokol"),
    ("ui.client", "Client", "Klien"),
    ("ui.server", "Server", "Server"),
    ("ui.name", "Name", "Nama"),
    ("ui.type", "Type", "Jenis"),
    ("ui.size", "Size", "Ukuran"),
    ("ui.source", "Source", "Sumber"),
    ("ui.answer", "Answer", "Jawaban"),
    ("ui.time", "Time", "Waktu"),
    ("ui.src", "Source", "Asal"),
    ("ui.dst", "Destination", "Tujuan"),
    ("ui.info", "Info", "Info"),
    ("ui.length", "Length", "Panjang"),
    ("ui.text", "Text", "Teks"),
    ("ui.hex", "Hex", "Hex"),
    ("ui.keys", "All key presses", "Semua ketikan"),
    ("ui.typed", "Typed text", "Teks yang diketik"),
    ("ui.hover", "Show movement without a button", "Tampilkan gerakan tanpa tombol"),
    ("ui.progress", "Progress", "Progres"),
    ("ui.cut", "Only the first part is shown.", "Hanya bagian awal yang ditampilkan."),
    ("ui.prev", "Previous", "Sebelumnya"),
    ("ui.next", "Next", "Berikutnya"),
    ("ui.show_stream", "Show stream", "Lihat stream"),
    ("ui.show_file", "Show file", "Lihat file"),
    ("ui.show_usb", "Show input", "Lihat input"),
    ("ui.show_capture", "Go to inner capture", "Buka capture di dalamnya"),
    ("ui.sent", "Sent", "Terkirim"),
    ("ui.received", "Received", "Diterima"),
    ("ui.limited", "Showing {0} of {1}. Use the search to narrow it down.", "Menampilkan {0} dari {1}. Pakai pencarian untuk mempersempit."),
    ("ui.go_packet", "Go to packet", "Ke paket nomor"),
    ("ui.locked", "Locked entries", "Isi yang terkunci"),
    ("ui.close", "Close", "Tutup"),
    ("ui.retry", "The request failed. Try again.", "Permintaan gagal. Coba lagi."),
    ("ui.lost", "The connection to upcap was lost. Start it again in the terminal.", "Koneksi ke upcap terputus. Jalankan lagi di terminal."),
    ("ui.unsafe", "Extracted files may be malicious. Open them with care.", "File hasil ekstraksi bisa berbahaya. Buka dengan hati-hati."),
];

/// The text for a key, or the key itself if it is unknown.
pub fn t(lang: Lang, key: &str) -> &str {
    TEXTS.iter().find(|t| t.0 == key).map_or(key, |t| if lang == Lang::Id { t.2 } else { t.1 })
}

/// Text with positional values: `{0}`, `{1}`.
pub fn fmt(lang: Lang, key: &str, args: &[&str]) -> String {
    let named: Vec<(String, String)> = args.iter().enumerate().map(|(i, a)| (i.to_string(), a.to_string())).collect();
    fill(t(lang, key), |n| named.iter().find(|x| x.0 == n).map(|x| x.1.clone()))
}

/// Replaces `{name}` once; braces inside the inserted values are left alone.
fn fill(template: &str, value: impl Fn(&str) -> Option<String>) -> String {
    let mut out = String::new();
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        match after.find('}').and_then(|c| Some((c, value(&after[..c])?))) {
            Some((close, v)) => {
                out.push_str(&v);
                rest = &after[close + 1..];
            }
            None => {
                out.push('{');
                rest = after;
            }
        }
    }
    out + rest
}

/// Title and explanation of a finding.
pub fn finding(lang: Lang, f: &Finding) -> (String, String) {
    let value = |name: &str| {
        let v = f.params.get(name)?;
        // Values starting with `@` are keys, followed by their own arguments. Only our own code
        // creates them: data from the capture is never placed at the start of these parameters.
        if matches!(name, "where" | "how" | "source" | "order") {
            if let Some(key) = v.strip_prefix('@') {
                let mut parts = key.split('|');
                let key = parts.next().unwrap_or("");
                return Some(fmt(lang, key, &parts.collect::<Vec<_>>()));
            }
        }
        Some(v.clone())
    };
    (fill(t(lang, f.key), value), fill(t(lang, &format!("{}.about", f.key)), value))
}

/// All texts of the interface, for the browser.
pub fn interface(lang: Lang) -> BTreeMap<&'static str, &'static str> {
    TEXTS.iter().filter(|t| t.0.starts_with("ui.") || t.0.starts_with("sev.")).map(|x| (x.0, if lang == Lang::Id { x.2 } else { x.1 })).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn names(s: &str) -> BTreeSet<&str> {
        s.split('{').skip(1).filter_map(|p| p.split_once('}')).map(|p| p.0).collect()
    }

    #[test]
    fn both_languages_use_the_same_placeholders() {
        let mut keys = BTreeSet::new();
        for (key, en, id) in TEXTS {
            assert!(keys.insert(key), "{key} is defined twice");
            assert!(!en.is_empty() && !id.is_empty(), "{key}");
            assert_eq!(names(en), names(id), "{key}");
        }
    }

    #[test]
    fn values_from_the_capture_are_not_interpreted() {
        let f = Finding::new("flag.found", crate::Severity::Flag, vec![], String::new()).with("flag", "CTF{where}").with("where", "@where.file|{0}").with("how", "x");
        let (title, about) = finding(Lang::En, &f);
        assert_eq!(title, "Flag: CTF{where}");
        assert_eq!(about, "Found in the file {0} (x).");
    }
}
