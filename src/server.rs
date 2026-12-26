//! Local web interface. Only this computer can reach it, and only with the token from the start address.

use crate::i18n::{self, fmt, t};
use crate::settings::Settings;
use crate::{analyze, capture, report, Analysis, Report};
use serde_json::{json, Value};
use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard};
use tiny_http::{Header, Method, Request, Response, Server};

const PAGE: &str = include_str!("../web/index.html");
const SCRIPT: &str = include_str!("../web/app.js");
const STYLE: &str = include_str!("../web/style.css");
const POLICY: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' blob:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

struct State {
    settings: Settings,
    report: Option<Report>,
    /// Shown once in the interface, for example when the file given at the start is not a capture.
    problem: Option<String>,
    /// The last sorted packet list, so that turning a page does not sort everything again.
    order: Option<Order>,
}

struct Order {
    capture: usize,
    column: String,
    descending: bool,
    packets: Vec<u32>,
}

struct App {
    state: Mutex<State>,
    token: String,
    port: u16,
}

struct Reply {
    status: u16,
    kind: String,
    body: Vec<u8>,
}

impl Reply {
    fn json(v: &Value) -> Self {
        Reply { status: 200, kind: "application/json".into(), body: v.to_string().into_bytes() }
    }
    fn file(kind: &str, body: impl Into<Vec<u8>>) -> Self {
        Reply { status: 200, kind: kind.into(), body: body.into() }
    }
    fn error(status: u16, text: &str) -> Self {
        Reply { status, kind: "application/json".into(), body: json!({ "error": text }).to_string().into_bytes() }
    }
}

fn random_token() -> Result<String, String> {
    // RandomState takes its keys from the random generator of the operating system.
    use std::hash::{BuildHasher, RandomState};
    let mut seed = vec![];
    for i in 0..8u64 {
        seed.extend(RandomState::new().hash_one((i, std::process::id(), std::time::SystemTime::now())).to_le_bytes());
    }
    let digest = <sha2::Sha256 as sha2::Digest>::digest(&seed);
    Ok(digest.iter().take(16).map(|b| format!("{b:02x}")).collect())
}

pub fn run(settings: Settings, file: Option<(String, Vec<u8>)>, port: u16, browser: bool) -> Result<(), String> {
    let server = Arc::new(Server::http(("127.0.0.1", port)).map_err(|e| e.to_string())?);
    let port = server.server_addr().to_ip().map_or(port, |a| a.port());
    let lang = settings.language;
    let mut state = State { settings, report: None, problem: None, order: None };
    if let Some((name, data)) = file {
        open(&mut state, &name, data);
    }
    let app = Arc::new(App { state: Mutex::new(state), token: random_token()?, port });
    // The part after `#` is never sent over the network or stored in logs.
    let url = format!("http://127.0.0.1:{port}/#{}", app.token);
    println!("{}\n{}", fmt(lang, "cli.gui", &[&url]), t(lang, "cli.stop"));
    if browser {
        open_browser(&url);
    }
    let workers: Vec<_> = (0..4)
        .map(|_| {
            let (server, app) = (server.clone(), app.clone());
            std::thread::spawn(move || {
                while let Ok(rq) = server.recv() {
                    handle(&app, rq);
                }
            })
        })
        .collect();
    for w in workers {
        let _ = w.join();
    }
    Ok(())
}

fn open(state: &mut State, name: &str, data: Vec<u8>) {
    state.order = None;
    match analyze(name, data, &state.settings.options()) {
        Ok(r) => (state.report, state.problem) = (Some(r), None),
        Err(e) => state.problem = Some(t(state.settings.language, &format!("err.{e}")).to_string()),
    }
}

fn open_browser(url: &str) {
    let wsl = std::fs::read_to_string("/proc/version").is_ok_and(|v| v.to_ascii_lowercase().contains("microsoft"));
    let (program, args): (&str, Vec<&str>) = if cfg!(windows) || wsl {
        ("rundll32.exe", vec!["url.dll,FileProtocolHandler", url])
    } else if cfg!(target_os = "macos") {
        ("open", vec![url])
    } else {
        ("xdg-open", vec![url])
    };
    // The address is printed as well, so a missing browser is not an error.
    let _ = Command::new(program).args(args).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn();
}

fn header<'a>(rq: &'a Request, name: &'static str) -> Option<&'a str> {
    rq.headers().iter().find(|h| h.field.equiv(name)).map(|h| h.value.as_str())
}

fn handle(app: &App, mut rq: Request) {
    let reply = respond(app, &mut rq);
    let head = |k: &str, v: &str| Header::from_bytes(k, v).expect("valid header");
    let r = Response::from_data(reply.body)
        .with_status_code(reply.status)
        .with_header(head("Content-Type", &reply.kind))
        .with_header(head("Content-Security-Policy", POLICY))
        .with_header(head("X-Content-Type-Options", "nosniff"))
        .with_header(head("Referrer-Policy", "no-referrer"))
        .with_header(head("Cache-Control", "no-store"));
    let _ = rq.respond(r);
}

fn respond(app: &App, rq: &mut Request) -> Reply {
    // A page elsewhere could point its own host name at this address.
    let host_ok = header(rq, "Host").is_some_and(|h| h == format!("127.0.0.1:{}", app.port) || h == format!("localhost:{}", app.port));
    if !host_ok {
        return Reply::error(403, "forbidden");
    }
    let url = rq.url().to_string();
    let (path, query) = url.split_once('?').unwrap_or((&url, ""));
    match path {
        "/" => return Reply::file("text/html; charset=utf-8", PAGE),
        "/app.js" => return Reply::file("text/javascript; charset=utf-8", SCRIPT),
        "/style.css" => return Reply::file("text/css; charset=utf-8", STYLE),
        _ => {}
    }
    if header(rq, "X-Token") != Some(app.token.as_str()) {
        return Reply::error(403, "forbidden");
    }
    let arg = |name: &str| query.split('&').filter_map(|p| p.split_once('=')).find(|p| p.0 == name).map(|p| String::from_utf8_lossy(&crate::decode::percent(p.1.as_bytes())).into_owned());
    let num = |name: &str| arg(name).and_then(|v| v.parse::<usize>().ok());
    // A panic while handling one capture must not disable the interface.
    let lock = || app.state.lock().unwrap_or_else(|e| e.into_inner());

    match (rq.method(), path) {
        (Method::Get, "/api/state") => Reply::json(&state_json(&mut lock())),
        (Method::Post, "/api/open") => {
            let lang = lock().settings.language;
            let mut data = vec![];
            if rq.as_reader().take(capture::MAX_INPUT + 1).read_to_end(&mut data).is_err() || data.len() as u64 > capture::MAX_INPUT {
                return Reply::error(413, t(lang, "err.too_large"));
            }
            let name = arg("name").unwrap_or_else(|| "capture".into());
            let options = lock().settings.options();
            let result = std::panic::catch_unwind(|| analyze(&name, data, &options)).unwrap_or(Err("not_capture".into()));
            let mut state = lock();
            match result {
                Ok(r) => {
                    (state.report, state.order) = (Some(r), None);
                    Reply::json(&state_json(&mut state))
                }
                Err(e) => Reply::error(422, t(lang, &format!("err.{e}"))),
            }
        }
        (Method::Post, "/api/settings") => {
            let mut body = vec![];
            let _ = rq.as_reader().take(1 << 16).read_to_end(&mut body);
            let mut state = lock();
            let Ok(new) = serde_json::from_slice::<Settings>(&body) else { return Reply::error(400, "invalid settings") };
            let (old, new_opt) = (state.settings.options(), new.options());
            let changed = old.formats != new_opt.formats || old.xor != new_opt.xor;
            if crate::flags::check(&new_opt).is_err() {
                return Reply::error(422, t(new.language, "err.bad_format"));
            }
            state.settings = new;
            if changed {
                if let Some(r) = state.report.take() {
                    let main = r.captures.into_iter().next().unwrap();
                    open(&mut state, &main.name, main.capture.data);
                }
            }
            if let Err(e) = state.settings.save() {
                state.problem = Some(fmt(state.settings.language, "err.settings", &[&e.to_string()]));
            }
            Reply::json(&state_json(&mut state))
        }
        (Method::Get, "/api/packets") => {
            let column = arg("sort").unwrap_or_default();
            packets_route(&mut lock(), &column, &num).unwrap_or_else(|| Reply::error(404, "not found"))
        }
        (Method::Get, _) => {
            let state = lock();
            capture_route(&state, path, &num).unwrap_or_else(|| Reply::error(404, "not found"))
        }
        _ => Reply::error(405, "method not allowed"),
    }
}

/// One page of the packet list. It starts at the position `from`, or at the packet number `packet`.
fn packets_route(state: &mut State, column: &str, num: &dyn Fn(&str) -> Option<usize>) -> Option<Reply> {
    let (capture, descending) = (num("c").unwrap_or(0), num("desc") == Some(1));
    let a = state.report.as_ref()?.captures.get(capture)?;
    if !state.order.as_ref().is_some_and(|o| o.capture == capture && o.column == column && o.descending == descending) {
        state.order = Some(Order { capture, column: column.into(), descending, packets: report::packet_order(a, column, descending) });
    }
    let order = &state.order.as_ref()?.packets;
    let from = match num("packet") {
        Some(n) => order.iter().position(|&p| p as usize == n)?,
        None => num("from").unwrap_or(1).max(1) - 1,
    };
    let rows: Vec<Value> = order.iter().skip(from).take(num("n").unwrap_or(100).min(500)).filter_map(|&n| report::packet_row(a, n)).collect();
    Some(Reply::json(&json!({ "from": from + 1, "rows": rows })))
}

/// Details of one capture; `c` selects it and `id` the item.
fn capture_route(state: &MutexGuard<State>, path: &str, num: &dyn Fn(&str) -> Option<usize>) -> Option<Reply> {
    let a: &Analysis = state.report.as_ref()?.captures.get(num("c").unwrap_or(0))?;
    let id = num("id").unwrap_or(0);
    Some(match path {
        "/api/stream" => Reply::json(&report::stream_json(a, id, 512 << 10)?),
        "/api/usb" => Reply::json(&json!(a.usb.get(id)?.points)),
        "/api/svg" => Reply::file("application/octet-stream", a.usb.get(id)?.svg()),
        "/api/file" => {
            let f = a.files.get(id)?;
            // Only image formats that cannot contain scripts keep their type.
            let kind = if matches!(f.ext, "png" | "jpg" | "gif" | "webp") { f.mime } else { "application/octet-stream" };
            Reply::file(kind, f.data.clone())
        }
        "/api/preview" => Reply::json(&report::text_or_hex(&a.files.get(id)?.data, 64 << 10)),
        "/api/output" => Reply::file("application/octet-stream", a.findings.get(id)?.output.clone()),
        "/api/evidence" => {
            let f = a.findings.get(id)?;
            let rows: Vec<Value> = f.packets.iter().take(200).filter_map(|&n| report::packet_row(a, n)).collect();
            Reply::json(&json!(rows))
        }
        "/api/packet" => {
            let p = a.capture.packets.get(id.checked_sub(1)?)?;
            let bytes = a.capture.bytes(p);
            Reply::json(&json!({ "row": report::packet_row(a, id as u32), "hex": report::hexdump(&bytes[..bytes.len().min(16 << 10)]) }))
        }
        _ => return None,
    })
}

fn state_json(state: &mut State) -> Value {
    let lang = state.settings.language;
    json!({
        "version": env!("CARGO_PKG_VERSION"),
        "settings": state.settings,
        "texts": i18n::interface(lang),
        "problem": state.problem.take(),
        "report": state.report.as_ref().map(|r| report::to_json(r, lang)),
    })
}
