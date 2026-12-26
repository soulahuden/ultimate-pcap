//! USB input devices: keyboards become text, mice and tablets become drawings.

use crate::net::Usb;
use serde::Serialize;
use std::collections::BTreeMap;
use std::fmt::Write;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Keyboard,
    Mouse,
    Tablet,
}

/// A position after one report. `buttons` is a bit mask; zero means the pointer only moved.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct Point {
    pub x: i32,
    pub y: i32,
    pub buttons: u8,
    pub pkt: u32,
}

#[derive(Debug, Serialize)]
pub struct Device {
    pub address: String,
    pub kind: Kind,
    pub reports: usize,
    pub first: u32,
    pub filter: String,
    /// Keyboard: the text as it stood at the end, after corrections.
    pub text: String,
    /// Keyboard: every key press in order, with special keys in brackets.
    pub keys: String,
    pub presses: usize,
    pub points: Vec<Point>,
}

type Address = (u16, u16, u8);

#[derive(Default)]
pub struct Collector {
    /// Interrupt reports per endpoint: (packet, bytes).
    reports: BTreeMap<Address, Vec<(u32, Vec<u8>)>>,
    /// HID protocol from the interface descriptors: 1 keyboard, 2 mouse.
    hints: BTreeMap<Address, u8>,
}

impl Collector {
    pub fn add(&mut self, u: &Usb, pkt: u32) {
        if !u.to_host || u.data.is_empty() {
            return;
        }
        match u.transfer {
            1 if u.data.len() <= 64 => self.reports.entry((u.bus, u.device, u.endpoint)).or_default().push((pkt, u.data.to_vec())),
            2 => self.read_descriptors(u),
            _ => {}
        }
    }

    fn read_descriptors(&mut self, u: &Usb) {
        let d = u.data;
        if d.len() < 9 || d[0] != 9 || d[1] != 2 {
            return;
        }
        let (mut at, mut protocol) = (0, 0);
        while at + 2 <= d.len() && d[at] >= 2 {
            let item = &d[at..(at + d[at] as usize).min(d.len())];
            if item[1] == 4 && item.len() >= 9 {
                protocol = if item[5] == 3 { item[7] } else { 0 };
            } else if item[1] == 5 && item.len() >= 7 && item[2] & 0x80 != 0 && protocol != 0 {
                self.hints.insert((u.bus, u.device, item[2] & 0x7f), protocol);
            }
            at += d[at] as usize;
        }
    }

    pub fn finish(self) -> Vec<Device> {
        let mut out = vec![];
        for (addr, reports) in &self.reports {
            let hint = self.hints.get(addr).copied().unwrap_or(0);
            let views: Vec<(u32, &[u8])> = reports.iter().map(|r| (r.0, &r.1[..])).collect();
            let mut dev = Device {
                address: format!("{}.{}.{}", addr.0, addr.1, addr.2),
                kind: Kind::Keyboard,
                reports: reports.len(),
                first: reports[0].0,
                filter: format!("usb.bus_id == {} && usb.device_address == {} && usb.endpoint_address == {:#04x}", addr.0, addr.1, addr.2 | 0x80),
                text: String::new(),
                keys: String::new(),
                presses: 0,
                points: vec![],
            };
            let keyboard = if hint == 2 { None } else { keyboard_offset(&views) };
            if let Some(base) = keyboard {
                let typed = type_keys(&views, base);
                if typed.presses == 0 {
                    continue;
                }
                (dev.text, dev.keys, dev.presses) = (typed.text, typed.keys, typed.presses);
            } else if let Some((layout, points)) = pointer(&views) {
                dev.kind = if layout == Layout::Absolute { Kind::Tablet } else { Kind::Mouse };
                dev.points = points;
            } else {
                continue;
            }
            out.push(dev);
        }
        out
    }
}

/// Finds where the standard 8-byte keyboard report starts (0, or 1 after a report ID).
fn keyboard_offset(reports: &[(u32, &[u8])]) -> Option<usize> {
    let valid = |r: &[u8]| r.len() >= 8 && r[1] == 0 && r[2..8].iter().all(|&k| k <= 0x73) && {
        // Unused key slots are always at the end.
        let used = r[2..8].iter().take_while(|&&k| k != 0).count();
        r[2 + used..8].iter().all(|&k| k == 0)
    };
    [0, 1].into_iter().find(|&base| {
        let sized: Vec<&[u8]> = reports.iter().filter(|r| r.1.len() >= 8 + base).map(|r| &r.1[base..]).collect();
        let ok = sized.iter().filter(|r| valid(r)).count();
        let keys = sized.iter().filter(|r| valid(r) && r[2] >= 4).count();
        // A report ID never changes, while the first byte of a plain report is mostly zero.
        let id_ok = base == 0 || reports.iter().all(|r| r.1[0] == reports[0].1[0] && r.1[0] != 0);
        sized.len() * 10 >= reports.len() * 8 && ok * 10 >= sized.len() * 9 && keys > 0 && id_ok
    })
}

struct Typed {
    text: String,
    keys: String,
    presses: usize,
}

/// A small text editor that replays the key presses, including cursor movement.
#[derive(Default)]
struct Editor {
    lines: Vec<Vec<char>>,
    row: usize,
    col: usize,
}

impl Editor {
    fn insert(&mut self, c: char) {
        if c == '\n' {
            let tail = self.lines[self.row].split_off(self.col);
            self.row += 1;
            self.lines.insert(self.row, tail);
            self.col = 0;
        } else {
            self.lines[self.row].insert(self.col, c);
            self.col += 1;
        }
    }

    fn backspace(&mut self) {
        if self.col > 0 {
            self.col -= 1;
            self.lines[self.row].remove(self.col);
        } else if self.row > 0 {
            let tail = self.lines.remove(self.row);
            self.row -= 1;
            self.col = self.lines[self.row].len();
            self.lines[self.row].extend(tail);
        }
    }

    fn step(&mut self, right: bool) -> bool {
        if right && self.col < self.lines[self.row].len() {
            self.col += 1;
        } else if right && self.row + 1 < self.lines.len() {
            (self.row, self.col) = (self.row + 1, 0);
        } else if !right && self.col > 0 {
            self.col -= 1;
        } else if !right && self.row > 0 {
            self.row -= 1;
            self.col = self.lines[self.row].len();
        } else {
            return false;
        }
        true
    }

    fn vertical(&mut self, down: bool) {
        if down && self.row + 1 < self.lines.len() {
            self.row += 1;
        } else if !down && self.row > 0 {
            self.row -= 1;
        }
        self.col = self.col.min(self.lines[self.row].len());
    }

    fn special(&mut self, name: &str) {
        match name {
            "Backspace" => self.backspace(),
            "Delete"
                if self.step(true) => {
                    self.backspace();
                }
            "Left" | "Right" => {
                self.step(name == "Right");
            }
            "Up" | "Down" => self.vertical(name == "Down"),
            "Home" => self.col = 0,
            "End" => self.col = self.lines[self.row].len(),
            _ => {}
        }
    }
}

fn type_keys(reports: &[(u32, &[u8])], base: usize) -> Typed {
    let mut ed = Editor { lines: vec![vec![]], ..Default::default() };
    let mut out = Typed { text: String::new(), keys: String::new(), presses: 0 };
    let mut caps = false;
    let mut held: Vec<u8> = vec![];
    for (_, r) in reports {
        let Some(r) = r.get(base..base + 8) else { continue };
        let now: Vec<u8> = r[2..8].iter().copied().filter(|&k| k >= 4).collect();
        // 1 to 3 are error codes such as "too many keys at once"; the held keys stay as they were.
        if r[2..8].iter().any(|k| (1..4).contains(k)) {
            continue;
        }
        let shift = r[0] & 0x22 != 0;
        let command: String = [(0x11, "Ctrl+"), (0x44, "Alt+"), (0x88, "Win+")].iter().filter(|m| r[0] & m.0 != 0).map(|m| m.1).collect();
        for &k in now.iter().filter(|k| !held.contains(k)) {
            out.presses += 1;
            match key(k, shift, caps) {
                Key::Char(c) if command.is_empty() => {
                    ed.insert(c);
                    out.keys.push(c);
                }
                Key::Char(c) => {
                    let _ = write!(out.keys, "[{command}{}]", c.to_ascii_uppercase());
                }
                Key::Special(name) => {
                    if name == "CapsLock" {
                        caps = !caps;
                    }
                    ed.special(name);
                    let _ = write!(out.keys, "[{command}{name}]");
                }
                Key::Unknown => {
                    let _ = write!(out.keys, "[{command}{k:#04x}]");
                }
            }
        }
        held = now;
    }
    out.text = ed.lines.iter().map(|l| l.iter().collect::<String>()).collect::<Vec<_>>().join("\n");
    out
}

enum Key {
    Char(char),
    Special(&'static str),
    Unknown,
}

/// US layout, HID usage page 7.
fn key(k: u8, shift: bool, caps: bool) -> Key {
    const DIGITS: &[u8] = b"1234567890";
    const DIGITS_SHIFT: &[u8] = b"!@#$%^&*()";
    const SYMBOLS: &[u8] = b"-=[]\\#;'`,./";
    const SYMBOLS_SHIFT: &[u8] = b"_+{}|~:\"~<>?";
    let pick = |plain: &[u8], shifted: &[u8], i: u8| Key::Char(if shift { shifted[i as usize] } else { plain[i as usize] } as char);
    match k {
        0x04..=0x1d => {
            let c = (b'a' + k - 4) as char;
            Key::Char(if shift != caps { c.to_ascii_uppercase() } else { c })
        }
        0x1e..=0x27 => pick(DIGITS, DIGITS_SHIFT, k - 0x1e),
        0x28 | 0x58 => Key::Char('\n'),
        0x29 => Key::Special("Esc"),
        0x2a => Key::Special("Backspace"),
        0x2b => Key::Char('\t'),
        0x2c => Key::Char(' '),
        0x2d..=0x38 => pick(SYMBOLS, SYMBOLS_SHIFT, k - 0x2d),
        0x39 => Key::Special("CapsLock"),
        0x3a..=0x45 => Key::Special(["F1", "F2", "F3", "F4", "F5", "F6", "F7", "F8", "F9", "F10", "F11", "F12"][(k - 0x3a) as usize]),
        0x49 => Key::Special("Insert"),
        0x4a => Key::Special("Home"),
        0x4b => Key::Special("PageUp"),
        0x4c => Key::Special("Delete"),
        0x4d => Key::Special("End"),
        0x4e => Key::Special("PageDown"),
        0x4f => Key::Special("Right"),
        0x50 => Key::Special("Left"),
        0x51 => Key::Special("Down"),
        0x52 => Key::Special("Up"),
        0x53 => Key::Special("NumLock"),
        0x54..=0x57 => Key::Char(b"/*-+"[(k - 0x54) as usize] as char),
        0x59..=0x61 => Key::Char((b'1' + k - 0x59) as char),
        0x62 => Key::Char('0'),
        0x63 => Key::Char('.'),
        _ => Key::Unknown,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Layout {
    /// Buttons, then 8-bit movement.
    Relative8,
    /// Buttons, then 16-bit movement.
    Relative16,
    /// Buttons, then 16-bit positions, as sent by graphics tablets.
    Absolute,
}

/// Works out the report format from the data and replays it.
fn pointer(reports: &[(u32, &[u8])]) -> Option<(Layout, Vec<Point>)> {
    // Composite devices send several report sizes on one endpoint; the most common one matters.
    let mut sizes: BTreeMap<usize, usize> = BTreeMap::new();
    reports.iter().for_each(|r| *sizes.entry(r.1.len()).or_default() += 1);
    let len = *sizes.iter().filter(|s| *s.0 >= 3).max_by_key(|s| s.1)?.0;
    let rows: Vec<(u32, &[u8])> = reports.iter().filter(|r| r.1.len() == len).copied().collect();
    if rows.len() < 4 {
        return None;
    }
    let constant = rows.iter().all(|r| r.1[0] == rows[0].1[0]);
    // A report ID is followed by the button byte. Without that check, a capture in which the button is
    // held all the time would look as if it had an ID.
    let has_id = constant && rows[0].1[0] != 0 && len >= 4 && rows.iter().all(|r| r.1[1] <= 0x1f);
    let base = usize::from(has_id);
    if rows.iter().any(|r| r.1[base].count_ones() > 4 && !has_id) {
        return None;
    }
    let i16_at = |r: &[u8], at: usize| i16::from_le_bytes([r[at], r[at + 1]]) as i32;
    let distinct = |f: &dyn Fn(&[u8]) -> i32| {
        let mut v: Vec<i32> = rows.iter().map(|r| f(r.1)).collect();
        v.sort_unstable();
        v.dedup();
        v.len()
    };
    let layout = if len >= base + 5 {
        // 16-bit movement: the high byte only extends the sign of the low byte.
        let extends = |at: usize| rows.iter().filter(|r| i16_at(r.1, at).abs() < 1024 && matches!(r.1[at + 1], 0..=3 | 0xfc..=0xff)).count() * 100 >= rows.len() * 98;
        let varied = distinct(&|r| i16_at(r, base + 1)) > 3 && distinct(&|r| i16_at(r, base + 3)) > 3;
        let signed = rows.iter().any(|r| r.1[base + 2] >= 0xfc || r.1[base + 4] >= 0xfc);
        if varied && signed && extends(base + 1) && extends(base + 3) {
            Layout::Relative16
        } else if varied && smooth(&rows, base) {
            Layout::Absolute
        } else {
            Layout::Relative8
        }
    } else {
        Layout::Relative8
    };
    if layout == Layout::Relative8 && (distinct(&|r| r[base + 1] as i32) < 2 || distinct(&|r| r[(base + 2).min(len - 1)] as i32) < 2) {
        return None;
    }
    let (mut x, mut y) = (0i32, 0i32);
    let mut out = Vec::with_capacity(rows.len());
    for (pkt, r) in &rows {
        match layout {
            Layout::Relative8 => {
                x = x.saturating_add(r[base + 1] as i8 as i32);
                y = y.saturating_add(r.get(base + 2).map_or(0, |&v| v as i8 as i32));
            }
            Layout::Relative16 => {
                x = x.saturating_add(i16_at(r, base + 1));
                y = y.saturating_add(i16_at(r, base + 3));
            }
            Layout::Absolute => {
                x = i16_at(r, base + 1) as u16 as i32;
                y = i16_at(r, base + 3) as u16 as i32;
            }
        }
        // Tablets set extra bits such as "pen in range"; only the tip and side buttons count.
        let buttons = if layout == Layout::Absolute { r[base] & 7 } else { r[base] & 0x1f };
        out.push(Point { x, y, buttons, pkt: *pkt });
    }
    Some((layout, out))
}

/// Positions of a pen change little from one report to the next compared with their full range.
fn smooth(rows: &[(u32, &[u8])], base: usize) -> bool {
    [base + 1, base + 3].into_iter().all(|at| {
        let v: Vec<i32> = rows.iter().map(|r| u16::from_le_bytes([r.1[at], r.1[at + 1]]) as i32).collect();
        let range = v.iter().max().unwrap() - v.iter().min().unwrap();
        let mut steps: Vec<i32> = v.windows(2).map(|w| (w[1] - w[0]).abs()).collect();
        steps.sort_unstable();
        range > 300 && steps[steps.len() * 9 / 10] * 10 < range
    })
}

impl Device {
    /// Lines between consecutive points with the same pressed buttons.
    pub fn strokes(&self) -> Vec<&[Point]> {
        let mut out = vec![];
        let mut start = 0;
        for i in 1..=self.points.len() {
            if i == self.points.len() || self.points[i].buttons != self.points[start].buttons {
                if self.points[start].buttons != 0 {
                    // Begin at the position before the press, so that short strokes stay visible.
                    out.push(&self.points[start.saturating_sub(1)..i]);
                }
                start = i;
            }
        }
        out
    }

    /// Only what was drawn with a button held, or the whole path if no button was ever pressed.
    pub fn svg(&self) -> String {
        let mut strokes = self.strokes();
        if strokes.is_empty() {
            strokes.push(&self.points);
        }
        let all = || strokes.iter().flat_map(|s| s.iter());
        let (x0, x1) = (all().map(|p| p.x).min().unwrap_or(0), all().map(|p| p.x).max().unwrap_or(0));
        let (y0, y1) = (all().map(|p| p.y).min().unwrap_or(0), all().map(|p| p.y).max().unwrap_or(0));
        let (w, h) = ((x1 - x0).max(1), (y1 - y0).max(1));
        let pad = (w.max(h) / 20).max(5);
        let width = (w.max(h) as f64 / 400.0).max(0.8);
        let mut s = format!(
            "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"{} {} {} {}\"><rect x=\"{0}\" y=\"{1}\" width=\"100%\" height=\"100%\" fill=\"#fff\"/><g fill=\"none\" stroke-width=\"{width:.2}\" stroke-linecap=\"round\" stroke-linejoin=\"round\">",
            x0 - pad, y0 - pad, w + 2 * pad, h + 2 * pad
        );
        for st in strokes {
            let color = match st.last().map_or(0, |p| p.buttons) {
                b if b & 1 != 0 => "#111",
                b if b & 2 != 0 => "#c22",
                0 => "#111",
                _ => "#26c",
            };
            let _ = write!(s, "<polyline stroke=\"{color}\" points=\"");
            for p in st {
                let _ = write!(s, "{},{} ", p.x, p.y);
            }
            s.push_str("\"/>");
        }
        s.push_str("</g></svg>\n");
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn typed(presses: &[(u8, u8)]) -> Typed {
        let raw: Vec<[u8; 8]> = presses.iter().flat_map(|&(m, k)| [[m, 0, k, 0, 0, 0, 0, 0], [0; 8]]).collect();
        let views: Vec<(u32, &[u8])> = raw.iter().enumerate().map(|(i, r)| (i as u32 + 1, &r[..])).collect();
        type_keys(&views, keyboard_offset(&views).unwrap())
    }

    #[test]
    fn keyboard_handles_shift_caps_and_backspace() {
        // Shift+h, i, x, Backspace, CapsLock, a, Shift+b, Shift+[
        let t = typed(&[(2, 0x0b), (0, 0x0c), (0, 0x1b), (0, 0x2a), (0, 0x39), (0, 0x04), (2, 0x05), (2, 0x2f)]);
        assert_eq!(t.text, "HiAb{");
        assert_eq!(t.keys, "Hix[Backspace][CapsLock]Ab{");
    }

    #[test]
    fn keyboard_follows_the_cursor() {
        // b, Left, a, End, c, Enter, d, Up, e, Ctrl+c
        let t = typed(&[(0, 5), (0, 0x50), (0, 4), (0, 0x4d), (0, 6), (0, 0x28), (0, 7), (0, 0x52), (0, 8), (1, 6)]);
        assert_eq!(t.text, "aebc\nd");
        assert!(t.keys.ends_with("[Ctrl+C]"));
    }

    #[test]
    fn pointer_tells_8_and_16_bit_reports_apart() {
        let small: Vec<Vec<u8>> = (0..20).map(|i| vec![1, i as u8, (-(i as i8)) as u8, 0]).collect();
        // The button is held all the time, so the first byte never changes. It is still not a report ID.
        let far: Vec<Vec<u8>> = small.iter().map(|r| vec![1, r[1].wrapping_mul(5), r[2], 0]).collect();
        let held: Vec<(u32, &[u8])> = far.iter().map(|r| (1, &r[..])).collect();
        let (layout, points) = pointer(&held).unwrap();
        assert_eq!(layout, Layout::Relative8);
        assert!(points.iter().all(|p| p.buttons == 1));
        // With a report ID the buttons are in the second byte.
        let with_id: Vec<Vec<u8>> = small.iter().map(|r| [&[2u8, 1], &r[1..]].concat()).collect();
        let v: Vec<(u32, &[u8])> = with_id.iter().map(|r| (1, &r[..])).collect();
        assert_eq!(pointer(&v).unwrap().1[19].x, 190);

        let wide: Vec<Vec<u8>> = (0..20i16).map(|i| [vec![(i % 2) as u8], (i * 9).to_le_bytes().to_vec(), (-i * 7).to_le_bytes().to_vec(), vec![0]].concat()).collect();
        let v: Vec<(u32, &[u8])> = wide.iter().map(|r| (1, &r[..])).collect();
        let (layout, points) = pointer(&v).unwrap();
        assert_eq!(layout, Layout::Relative16);
        assert_eq!((points[19].x, points[19].y), (190 * 9, -190 * 7));
    }
}
