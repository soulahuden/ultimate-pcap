# Ultimate PCAP (`upcap`)

**Packet captures for CTF forensics, answers first.** Give it a `.pcap` or `.pcapng` file and it looks
for what challenge authors usually hide: flags, data smuggled through DNS, ping, or HTTP, transferred
files, and USB keyboard or mouse input. Every finding names the packets it came from and most include a
Wireshark filter, so you can check the result yourself. Written in Rust.

<p align="center">
  <img src="docs/screenshots/findings.jpg" alt="The interface showing a flag that was hidden in DNS queries, with its Wireshark filter and evidence packets" width="760">
</p>

- **Reassembles hidden data**: pieces are put in order, joined, and decoded (hex, base32, base64, gzip, and combinations).
- **Follows nested files**: a capture inside a ZIP inside a TCP stream is unpacked and analyzed as well.
- **Command line and graphical interface** in one program, in **English or Indonesian**.
- **Works offline**: needs neither Wireshark nor `tshark`, and nothing leaves your computer.

## Contents

- [Install on Linux](#install-on-linux)
- [Windows](#windows)
- [Quick start](#quick-start)
- [What it finds](#what-it-finds)
- [Graphical interface](#graphical-interface)
- [Language and settings](#language-and-settings)
- [Options](#options)
- [Limitations](#limitations)
- [Development](#development)

## Install on Linux

You need Git and Rust 1.87 or newer (check with `rustc --version`). If your distribution's version is
older, install Rust from [rustup.rs](https://rustup.rs). The first build needs an internet connection.

```sh
git clone https://github.com/soulahuden/ultimate-pcap.git
cd ultimate-pcap
```

**For your user only**, no root needed:

```sh
cargo install --locked --path .
```

The command is placed in `~/.cargo/bin`. If your shell answers `command not found`, add that folder to
your `PATH`:

```sh
echo 'export PATH="$HOME/.cargo/bin:$PATH"' >> ~/.zshrc   # Kali default; for bash use ~/.bashrc
source ~/.zshrc
```

**For all users**, also works with `sudo`:

```sh
cargo build --release --locked
sudo install -m 755 target/release/upcap /usr/local/bin/upcap
```

To update, run `git pull` and repeat the step you chose. To uninstall, run
`cargo uninstall ultimate-pcap` or `sudo rm /usr/local/bin/upcap`.

## Windows

`upcap.exe` is a single file that needs no installation. Double-click it to open the interface, or drop
a capture on it. All commands below work in PowerShell too, as `.\upcap.exe chall.pcap`.

To build it, install Rust from [rustup.rs](https://rustup.rs) and run this in the source folder. The
result is `dist\upcap.exe`.

```powershell
powershell -ExecutionPolicy Bypass -File build-windows.ps1
```

The program is not signed, so Windows SmartScreen may warn when it was downloaded from the internet.

## Quick start

```sh
upcap chall.pcap                      # analyze and print the findings
upcap chall.pcap --gui                # open the interface in the browser
upcap chall.pcap -f 'picoCTF{...}'    # search for the competition's flag format
upcap chall.pcap -x out               # save files, decoded data, and USB drawings to out/
upcap chall.pcap --json - | jq .      # process the results with other tools
```

Two small captures to try are included: `examples/network.pcap` and `examples/mouse.pcap`.

![Terminal output with a flag found in DNS queries and an uploaded image](docs/screenshots/cli.png)

## What it finds

| Challenge type | What `upcap` does |
|---|---|
| Flag in a stream | Searches reassembled streams, unpacked HTTP bodies, and extracted files for flags in plain text, UTF-16, base64, hex, ROT13, and reversed text |
| DNS exfiltration | Groups queries by domain, orders the pieces, and decodes the subdomains; also checks encoded data in answers |
| Data in pings | Joins ICMP payloads, removes repeated filler text, and extracts files |
| HTTP, one piece at a time | Joins numbered parameters, request bodies, and numbered addresses such as `/part/1`, `/part/2` |
| Values in packet headers | Reads messages from TTL, IP ID, ports, sequence numbers, window size, ICMP code, and packet length |
| Transferred files | Extracts files from HTTP (including uploads and partial downloads), FTP, TFTP, mail attachments, and plain TCP or UDP |
| USB keyboard | Rebuilds the typed text, including Shift, Caps Lock, Backspace, and arrow keys |
| USB mouse or tablet | Draws the strokes, with a slider that replays them |
| Clues in the capture file | Shows comments, embedded TLS keys, damaged captures, and shuffled packets |

## Graphical interface

`upcap --gui` opens the interface in your browser. Drop a capture on the page, or name one when starting.
From a finding you can go straight to its stream, file, or drawing.

![A mouse capture shown as a drawing that spells a flag](docs/screenshots/usb-mouse.jpg)

![Extracted files with a preview of an uploaded image](docs/screenshots/files.jpg)

The interface is only reachable from your own computer, and only through the full address printed in the
terminal, including the part after `#`. In WSL, that address also works in the Windows browser.

## Language and settings

The language is English unless you change it. In the interface, open **Settings** and choose
**Bahasa Indonesia**; the current results switch immediately. On the command line:

```sh
upcap --set-lang id          # save Indonesian for all future runs
upcap --set-lang en          # back to English
upcap chall.pcap --lang id   # only this run
```

Settings also holds the flag formats, single-byte XOR, and the light or dark theme. They are stored in
`~/.config/ultimate-pcap/settings.json` (on Windows `%APPDATA%\ultimate-pcap`) and apply to the command line too.

## Options

| Option | Purpose |
|---|---|
| `-g`, `--gui` | open the graphical interface |
| `-f`, `--format-flag FORMAT` | flag format to search for (repeatable): `picoCTF`, `ARA{...}`, `re:HTB\{[a-f0-9]{32}\}` |
| `--xor` | also try single-byte XOR when searching for flags |
| `-x`, `--extract DIR` | save files, decoded data, typed text, and drawings; existing files are kept |
| `--json FILE` | save the results as JSON (`-` for stdout) |
| `-a`, `--all` | show all findings in full length |
| `--lang LANG`, `--set-lang LANG` | `en` or `id`, for this run or permanently |
| `--port PORT`, `--no-browser` | fixed port for the interface, and do not open the browser |
| `--no-color` | turn off colors |

`upcap -` reads a capture from stdin.

Extracted files come straight from the capture and may be malicious. Open them with care.

## Limitations

- Encrypted traffic (TLS, SSH, QUIC, WPA) is not decrypted.
- Wi-Fi (802.11) and Bluetooth captures are opened and searched for flags, but not dissected.
- Files sent over SMB or USB storage are not extracted, and DNS over TCP appears only as a stream.
- Messages hidden in the time between packets are not detected.
- Keyboard input assumes a US layout. A flag drawn with a mouse is shown, but you have to read it.
- A hint is not proof: check the evidence packets when a result looks odd.
- The whole capture is loaded into memory, up to 2 GiB.

## Development

```sh
cargo test
```

The flag search uses the engine of [ultimate-strings](https://github.com/soulahuden/ultimate-strings).
All texts are in `src/i18n.rs`; a test checks that both languages are complete.
