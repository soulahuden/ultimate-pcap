"use strict";
// Everything from a capture is inserted as text, never as HTML.

const token = location.hash.slice(1);
const $ = (id) => document.getElementById(id);
const S = { data: null, cap: 0, tab: "findings", sel: {}, query: {}, page: 1, sort: { key: "n", desc: false }, hex: false, busy: false };
const ROWS = 1000;

function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k in el && k !== "list") el[k] = v;
    else el.setAttribute(k, v);
  }
  el.append(...kids.flat().filter((x) => x !== null && x !== undefined && x !== false));
  return el;
}

const t = (key, ...args) => (S.data?.texts[key] ?? key).replace(/\{(\d)\}/g, (m, i) => args[i] ?? m);
const cap = () => S.data.report?.captures[S.cap];
const num = (n) => n.toLocaleString("en-US");

function size(n) {
  const units = ["B", "KiB", "MiB", "GiB"];
  let i = 0;
  while (n >= 1024 && i < 3) { n /= 1024; i++; }
  return `${i ? n.toFixed(1) : n} ${units[i]}`;
}

let toastTimer;
function toast(text) {
  const el = $("toast");
  el.textContent = text;
  el.className = "on";
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.className = ""; }, 4000);
}

async function api(path, options = {}) {
  let r;
  try {
    r = await fetch(path, { ...options, headers: { "X-Token": token } });
  } catch {
    throw new Error(t("ui.lost"));
  }
  if (!r.ok) {
    const e = await r.json().catch(() => ({}));
    throw new Error(e.error || t("ui.retry"));
  }
  return r;
}
const item = (name, id) => `/api/${name}?c=${S.cap}&id=${id}`;
const getJson = async (path) => (await api(path)).json();

/// Loads into an element, unless the user has moved on in the meantime.
function later(path, build) {
  const box = h("div", {});
  getJson(path).then((v) => box.replaceChildren(...[build(v)].flat()), (e) => box.replaceChildren(h("p", { className: "problem" }, e.message)));
  return box;
}

async function download(path, name) {
  try {
    const url = URL.createObjectURL(new Blob([await (await api(path)).arrayBuffer()], { type: "application/octet-stream" }));
    h("a", { href: url, download: name }).click();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
  } catch (e) { toast(e.message); }
}

async function copy(text) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    // The clipboard interface can be blocked; selecting the text still works.
    const area = h("textarea", { value: text });
    document.body.append(area);
    area.select();
    document.execCommand("copy");
    area.remove();
  }
  toast(t("ui.copied"));
}
const btn = (label, onclick, extra = "") => h("button", { className: `btn ${extra}`, type: "button", onclick }, label);

// ---------- State ----------

function apply(data) {
  S.data = data;
  document.documentElement.lang = data.settings.language;
  theme();
  if (S.cap >= (data.report?.captures.length ?? 0)) S.cap = 0;
  render();
  if (data.problem) toast(data.problem);
}

const systemDark = matchMedia("(prefers-color-scheme: dark)");
function theme() {
  const want = S.data?.settings.theme ?? "auto";
  document.documentElement.dataset.theme = want === "auto" ? (systemDark.matches ? "dark" : "light") : want;
}
systemDark.addEventListener("change", theme);

async function open(file) {
  if (!file || S.busy) return;
  S.busy = true;
  render();
  try {
    const data = await (await api(`/api/open?name=${encodeURIComponent(file.name)}`, { method: "POST", body: file })).json();
    Object.assign(S, { cap: 0, tab: "findings", sel: {}, query: {}, page: 1, sort: { key: "n", desc: false }, busy: false });
    apply(data);
  } catch (e) {
    S.busy = false;
    render();
    toast(e.message);
  }
}

function go(tab, id) {
  S.tab = tab;
  if (id !== undefined) { S.sel[tab] = id; S.query[tab] = ""; }
  render();
  $("main").querySelector('[aria-current="true"]')?.scrollIntoView({ block: "nearest" });
}

function chooseCapture(i) {
  Object.assign(S, { cap: i, sel: {}, query: {}, page: 1 });
  render();
}

// ---------- Frame ----------

function render() {
  const a = cap();
  const captures = S.data.report?.captures ?? [];
  $("top").replaceChildren(...[
    h("span", { className: "brand" }, "Ultimate PCAP"),
    captures.length > 1
      ? h("select", { className: "field", "aria-label": t("ui.capture"), onchange: (e) => chooseCapture(+e.target.value) },
          captures.map((c, i) => h("option", { value: i, selected: i === S.cap }, i ? `${c.name} (${t("ui.inside", captures[c.parent].name)})` : c.name)))
      : a && h("span", { className: "file", title: a.name }, a.name),
    h("span", { className: "grow" }),
    btn(t("ui.open"), () => $("pick").click(), a ? "" : "main"),
    btn(t("ui.settings"), showSettings),
  ].filter(Boolean));

  const counts = a && { findings: a.findings.length, overview: null, streams: a.stream_count, files: a.files.length, usb: a.usb.length, dns: a.dns_count, packets: a.packets };
  $("tabs").replaceChildren(...(a && !S.busy ? Object.entries(counts) : []).filter(([k, n]) => k === S.tab || n !== 0 || k === "findings").map(([k, n]) =>
    h("button", { className: "tab", role: "tab", type: "button", "aria-selected": String(k === S.tab), onclick: () => go(k) }, t(`ui.${k}`), n === null ? null : h("small", {}, num(n)))));

  const main = $("main");
  if (S.busy) main.replaceChildren(h("div", { className: "drop" }, h("h1", {}, t("ui.busy"))));
  else if (!a) main.replaceChildren(h("div", { className: "drop" }, h("h1", {}, t("ui.drop")), h("p", { className: "dim" }, t("ui.drop_hint")), btn(t("ui.open"), () => $("pick").click(), "main")));
  else main.replaceChildren(views[S.tab](a));
}

/// A list on the left with details on the right.
function split(list, detail) {
  return h("div", { className: "split" }, h("div", { className: "panel list" }, list), h("div", { className: "panel detail" }, detail ?? h("p", { className: "dim" }, t("ui.select"))));
}

/// A table with a search field. `cells` returns the row; numbers are right-aligned.
function table(tab, rows, heads, cells, total = rows.length, onpick = (r) => go(tab, r.id)) {
  const body = h("tbody", {});
  const note = h("p", { className: "dim" });
  const fill = () => {
    const q = (S.query[tab] ?? "").toLowerCase();
    const found = q ? rows.filter((r) => cells(r).join("\n").toLowerCase().includes(q)) : rows;
    body.replaceChildren(...found.slice(0, ROWS).map((r) => {
      const pick = () => onpick(r);
      return h("tr", { className: "pick", tabIndex: 0, "aria-current": String(r.id !== undefined && r.id === S.sel[tab]), onclick: pick, onkeydown: (e) => { if (e.key === "Enter") pick(); } },
        cells(r).map((c) => h("td", { className: typeof c === "number" ? "num" : "" }, typeof c === "number" ? num(c) : c)));
    }));
    const shown = Math.min(found.length, ROWS);
    const all = q ? found.length : total;
    note.textContent = all === 0 ? t("ui.none") : shown < all ? t("ui.limited", num(shown), num(all)) : "";
    note.hidden = !note.textContent;
  };
  fill();
  const numeric = rows[0] ? cells(rows[0]).map((c) => typeof c === "number") : [];
  return h("div", {},
    h("div", { className: "row search" }, h("input", { className: "field grow", type: "search", placeholder: t("ui.search"), "aria-label": t("ui.search"), value: S.query[tab] ?? "", oninput: (e) => { S.query[tab] = e.target.value; fill(); } })),
    note,
    h("table", {}, h("thead", {}, h("tr", {}, heads.map((x, i) => h("th", { className: numeric[i] ? "num" : "" }, x)))), body));
}

// ---------- Parts ----------

function content(v) {
  const pre = v.text !== undefined ? h("pre", {}, v.text) : h("pre", { className: "hex" }, v.hex);
  return [pre, v.cut && h("p", { className: "dim" }, t("ui.cut"))].filter(Boolean);
}

/// With `onsort`, the column heads are buttons that sort the list.
function packetRows(rows, onsort) {
  const head = (key, label, className = "") => {
    if (!onsort) return h("th", { className }, label);
    const on = S.sort.key === key;
    return h("th", { className, "aria-sort": on ? (S.sort.desc ? "descending" : "ascending") : "none" },
      h("button", { className: "sort", type: "button", "data-key": key, onclick: () => onsort(key) }, label, h("span", { "aria-hidden": "true" }, on ? (S.sort.desc ? " ▼" : " ▲") : "")));
  };
  return h("div", { className: "scroll" }, h("table", {},
    h("thead", {}, h("tr", {}, head("n", "#", "num"), ["time", "src", "dst", "protocol"].map((k) => head(k, t(`ui.${k}`))), head("length", t("ui.size"), "num"), head("info", t("ui.info")))),
    h("tbody", {}, rows.map((r) => h("tr", { className: "pick", tabIndex: 0, onclick: () => showPacket(r.n), onkeydown: (e) => { if (e.key === "Enter") showPacket(r.n); } },
      h("td", { className: "num" }, r.n), h("td", { className: "fix mono" }, r.time.slice(11)), h("td", { className: "fix" }, r.src), h("td", { className: "fix" }, r.dst), h("td", { className: "fix" }, r.proto), h("td", { className: "num" }, `${num(r.length)} B`), h("td", { className: "info" }, r.info))))));
}

async function showPacket(n) {
  try {
    const v = await getJson(item("packet", n));
    $("packet").replaceChildren(h("h2", {}, `#${n}`), h("p", {}, `${v.row.time} UTC, ${v.row.proto}, ${num(v.row.length)} B`), h("p", {}, [v.row.src, v.row.dst].filter(Boolean).join(" → ")), h("p", { className: "mono" }, v.row.info),
      h("pre", { className: "hex" }, v.hex), h("div", { className: "row right" }, btn(t("ui.copy"), () => copy(v.hex)), btn(t("ui.close"), () => $("packet").close(), "main")));
    $("packet").showModal();
  } catch (e) { toast(e.message); }
}

function drawing(id) {
  const canvas = h("canvas", { width: 1400, height: 700 });
  const range = h("input", { type: "range", min: 0, max: 1000, value: 1000, "aria-label": t("ui.progress") });
  const hover = h("input", { type: "checkbox" });
  let points = [];
  const paint = () => {
    const g = canvas.getContext("2d");
    const shown = (p) => hover.checked || p.buttons;
    const used = points.filter(shown);
    if (!used.length) return;
    let [x0, x1, y0, y1] = [Infinity, -Infinity, Infinity, -Infinity];
    for (const p of used) { x0 = Math.min(x0, p.x); x1 = Math.max(x1, p.x); y0 = Math.min(y0, p.y); y1 = Math.max(y1, p.y); }
    const pad = 24;
    const k = Math.min((canvas.width - 2 * pad) / Math.max(x1 - x0, 1), 1200 / Math.max(y1 - y0, 1));
    canvas.height = Math.max(200, Math.round((y1 - y0) * k + 2 * pad));
    g.clearRect(0, 0, canvas.width, canvas.height);
    g.lineWidth = 3;
    g.lineCap = g.lineJoin = "round";
    const end = Math.round(points.length * range.value / 1000);
    for (let i = 1; i < end; i++) {
      const [a, b] = [points[i - 1], points[i]];
      if (!shown(b)) continue;
      g.strokeStyle = b.buttons & 1 ? "#111418" : b.buttons ? "#c02a1d" : "#b9c4ce";
      g.beginPath();
      // A stroke starts where the button went down, not at the end of the previous one.
      const from = b.buttons && !a.buttons ? b : a;
      g.moveTo((from.x - x0) * k + pad, (from.y - y0) * k + pad);
      g.lineTo((b.x - x0) * k + pad, (b.y - y0) * k + pad);
      g.stroke();
    }
  };
  range.addEventListener("input", paint);
  hover.addEventListener("change", paint);
  getJson(item("usb", id)).then((v) => { points = v; paint(); }, (e) => toast(e.message));
  return [canvas,
    h("div", { className: "row" }, h("span", {}, t("ui.progress")), range, h("label", { className: "check" }, hover, t("ui.hover"))),
    h("div", { className: "row" }, btn(`${t("ui.download")} SVG`, () => download(item("svg", id), `usb-${cap().usb[id].address}.svg`)))];
}

function usbDetail(d) {
  if (d.kind !== "keyboard") return drawing(d.id);
  return [h("h3", {}, t("ui.typed")), h("pre", {}, d.text), h("div", { className: "row" }, btn(t("ui.copy"), () => copy(d.text))), h("h3", {}, t("ui.keys")), h("pre", {}, d.keys)];
}

// ---------- Views ----------

const views = {
  findings(a) {
    // A flag inside an inner capture must be visible right after opening the file.
    const deeper = S.cap ? [] : S.data.report.captures.flatMap((c, i) => i ? c.findings.filter((x) => x.severity === "flag").map((x) => ({ x, i, name: c.name })) : []);
    if (!a.findings.length && !deeper.length) return h("div", { className: "panel empty" }, t("ui.no_findings"));
    const f = a.findings[S.sel.findings ?? 0] ?? a.findings[0];
    const list = deeper.map(({ x, i, name }) => h("button", { className: "item", type: "button", onclick: () => { chooseCapture(i); go("findings", x.id); } },
      h("span", { className: "sev sev-flag" }, `${t("sev.flag")}, ${t("ui.inside", name)}`), x.title)).concat(a.findings.map((x) => h("button", { className: "item", type: "button", "aria-current": String(x === f), onclick: () => go("findings", x.id) },
      h("span", { className: `sev sev-${x.severity}` }, t(`sev.${x.severity}`)), x.title)));
    if (!f) return split(list);
    const flagText = f.key.startsWith("flag.") && f.output?.text;
    const device = f.device !== null && a.usb[f.device];
    const inner = f.key === "nested" ? S.data.report.captures.findIndex((c, i) => i && c.parent === S.cap && f.file !== null && a.files[f.file].name === c.name) : -1;
    return split(list, [
      h("span", { className: `sev sev-${f.severity}` }, t(`sev.${f.severity}`)),
      h("h2", {}, f.title), h("p", {}, f.about),
      h("div", { className: "row" },
        flagText && btn(t("ui.copy"), () => copy(flagText), "main"),
        inner > 0 && btn(t("ui.show_capture"), () => chooseCapture(inner), "main"),
        f.stream !== null && btn(t("ui.show_stream"), () => go("streams", f.stream)),
        f.file !== null && btn(t("ui.show_file"), () => go("files", f.file)),
        device && btn(t("ui.show_usb"), () => go("usb", f.device))),
      f.steps.length > 0 && !flagText && [h("h3", {}, t("ui.decoded")), h("p", {}, f.steps.join(" → "))],
      device ? usbDetail(device)
        : f.output && !flagText && [h("h3", {}, t("ui.result")), content(f.output),
            h("div", { className: "row" }, f.output.text && btn(t("ui.copy"), () => copy(f.output.text)), btn(t("ui.download"), () => download(item("output", f.id), `finding-${f.id}.${f.output.text ? "txt" : "bin"}`)))],
      f.filter && [h("h3", {}, t("ui.filter")), h("div", { className: "copy" }, h("code", {}, f.filter), btn(t("ui.copy"), () => copy(f.filter)))],
      f.packet_count > 0 && [h("h3", {}, `${t("ui.evidence")} (${num(f.packet_count)})`), later(item("evidence", f.id), (rows) => packetRows(rows))],
    ].flat(3).filter(Boolean));
  },

  overview(a) {
    const max = Math.max(...a.protocols.map((p) => p[1]), 1);
    const fact = (k, v) => [h("dt", {}, t(k)), h("dd", {}, v)];
    return h("div", { className: "cols" },
      h("section", { className: "panel" }, h("h2", {}, a.name), h("dl", { className: "facts" },
        fact("ui.type", a.format), fact("ui.size", size(a.size)), fact("ui.packets", num(a.packets)), fact("ui.start", `${a.start.slice(0, 19)} UTC`), fact("ui.duration", `${a.duration.toFixed(1)} s`))),
      h("section", { className: "panel" }, h("h2", {}, t("ui.protocols")), a.protocols.slice(0, 16).map(([name, n]) => {
        const bar = h("i", {});
        bar.style.width = `${(n / max) * 100}%`;
        return h("div", { className: "bar" }, h("span", {}, name), bar, h("span", {}, num(n)));
      })),
      a.hosts.length > 0 && h("section", { className: "panel" }, h("h2", {}, t("ui.hosts")), h("div", { className: "scroll" }, h("table", {},
        h("thead", {}, h("tr", {}, h("th", {}, t("ui.host")), h("th", { className: "num" }, t("ui.packets")), h("th", { className: "num" }, t("ui.bytes")))),
        h("tbody", {}, a.hosts.slice(0, 20).map((x) => h("tr", {}, h("td", {}, x.address), h("td", { className: "num" }, num(x.packets)), h("td", { className: "num" }, size(x.bytes)))))))));
  },

  streams(a) {
    const list = table("streams", a.streams, ["#", t("ui.protocol"), t("ui.client"), t("ui.server"), t("ui.sent"), t("ui.received")], (s) => [s.id, s.proto, s.client, s.server, s.sent, s.received], a.stream_count);
    const id = S.sel.streams;
    if (id === undefined) return split(list);
    return split(list, later(item("stream", id), (v) => [
      h("h2", {}, v.label),
      h("div", { className: "row" }, btn(t("ui.text"), () => { S.hex = false; go("streams", id); }, S.hex ? "" : "main"), btn(t("ui.hex"), () => { S.hex = true; go("streams", id); }, S.hex ? "main" : ""), btn(`${t("ui.copy")}: ${t("ui.filter")}`, () => copy(v.filter))),
      ...v.turns.map((x) => h("div", { className: `turn ${x.client ? "client" : ""}` }, h("pre", { className: S.hex ? "hex" : "" }, S.hex ? x.hex : x.text))),
      v.turns.length ? "" : h("p", { className: "dim" }, t("ui.none")),
      v.cut ? h("p", { className: "dim" }, t("ui.cut")) : "",
    ]));
  },

  files(a) {
    const list = table("files", a.files, [t("ui.name"), t("ui.type"), t("ui.size"), t("ui.source")], (f) => [f.name, f.type, f.size, f.source]);
    const f = a.files[S.sel.files];
    if (!f) return split(list);
    const image = h("div", {});
    if (["png", "jpg", "gif", "webp"].includes(f.type)) {
      api(item("file", f.id)).then((r) => r.blob()).then((b) => {
        const url = URL.createObjectURL(b);
        const done = () => URL.revokeObjectURL(url);
        image.append(h("img", { className: "preview", alt: f.name, src: url, onload: done, onerror: done }));
      }, (e) => toast(e.message));
    }
    return split(list, [
      h("h2", {}, f.name),
      h("dl", { className: "facts" }, h("dt", {}, t("ui.type")), h("dd", {}, `${f.type} (${f.mime})`), h("dt", {}, t("ui.size")), h("dd", {}, size(f.size)), h("dt", {}, t("ui.source")), h("dd", {}, f.source), h("dt", {}, "SHA-256"), h("dd", { className: "mono" }, f.sha256),
        f.locked.length > 0 && [h("dt", {}, t("ui.locked")), h("dd", {}, f.locked.join(", "))]),
      h("div", { className: "row" }, btn(t("ui.download"), () => download(item("file", f.id), f.name), "main"), btn(`#${f.packet}`, () => showPacket(f.packet))),
      h("p", { className: "dim" }, t("ui.unsafe")), image, later(item("preview", f.id), content),
    ]);
  },

  usb(a) {
    if (!a.usb.length) return h("div", { className: "panel empty" }, t("ui.none"));
    const d = a.usb[S.sel.usb ?? 0];
    const title = (x) => `${x.kind} ${x.address}`;
    return split(a.usb.map((x) => h("button", { className: "item", type: "button", "aria-current": String(x === d), onclick: () => go("usb", x.id) }, title(x))), [h("h2", {}, title(d)), usbDetail(d)].flat());
  },

  dns(a) {
    return h("div", { className: "panel list" }, table("dns", a.dns, ["#", t("ui.client"), t("ui.type"), t("ui.name"), t("ui.answer")], (m) => [m.packet, m.client, m.type, m.name, m.answers.join(", ")], a.dns_count, (m) => showPacket(m.packet)));
  },

  packets(a) {
    const box = h("div", { className: "panel" });
    const range = h("span", { className: "dim" });
    const jump = h("input", { className: "field", type: "number", min: 1, max: a.packets, onchange: () => load(`packet=${Math.min(Math.max(1, Math.round(+jump.value) || 1), a.packets)}`) });
    const prev = btn(t("ui.prev"), () => load(`from=${Math.max(1, S.page - 100)}`));
    const next = btn(t("ui.next"), () => load(`from=${S.page + 100}`));
    let latest = 0;
    const load = async (where, focus) => {
      const mine = ++latest;
      try {
        const v = await getJson(`/api/packets?c=${S.cap}&sort=${S.sort.key}&desc=${+S.sort.desc}&n=100&${where}`);
        if (mine !== latest) return;
        S.page = v.from;
        const last = v.from + v.rows.length - 1;
        box.replaceChildren(packetRows(v.rows, sort));
        range.textContent = v.rows.length ? `${num(v.from)}–${num(last)} / ${num(a.packets)}` : "";
        jump.value = v.rows[0]?.n ?? 1;
        prev.disabled = v.from <= 1;
        next.disabled = last >= a.packets;
        $("main").scrollTop = 0;
        if (focus) box.querySelector(`[data-key="${focus}"]`).focus();
      } catch (e) { box.replaceChildren(h("p", { className: "problem empty" }, e.message)); }
    };
    // The first click sorts from low to high, the second one reverses the order.
    const sort = (key) => {
      S.sort = { key, desc: S.sort.key === key && !S.sort.desc };
      load("from=1", key);
    };
    load(`from=${S.page}`);
    return h("div", {}, h("div", { className: "row" }, prev, next, h("label", { className: "check" }, t("ui.go_packet"), jump), range), box);
  },
};

// ---------- Settings ----------

function showSettings() {
  const s = S.data.settings;
  const options = (list, current) => list.map(([v, label]) => h("option", { value: v, selected: v === current }, label));
  const language = h("select", { className: "field" }, options([["en", "English"], ["id", "Bahasa Indonesia"]], s.language));
  const look = h("select", { className: "field" }, options([["auto", t("ui.theme_auto")], ["light", t("ui.theme_light")], ["dark", t("ui.theme_dark")]], s.theme));
  const formats = h("textarea", { className: "field", rows: 3, value: s.formats.join("\n"), spellcheck: false });
  const xor = h("input", { type: "checkbox", checked: s.xor });
  const problem = h("p", { className: "problem", role: "alert" });
  const save = h("button", { className: "btn main", type: "submit" }, t("ui.save"));
  const form = h("form", { onsubmit: async (e) => {
    e.preventDefault();
    save.disabled = true;
    try {
      const body = JSON.stringify({ language: language.value, theme: look.value, xor: xor.checked, formats: formats.value.split("\n").map((x) => x.trim()).filter(Boolean) });
      const data = await (await api("/api/settings", { method: "POST", body })).json();
      $("settings").close();
      // A new search can change the number and order of the findings.
      delete S.sel.findings;
      apply(data);
    } catch (err) { problem.textContent = err.message; }
    save.disabled = false;
  } },
    h("h2", {}, t("ui.settings")),
    h("label", { className: "set" }, h("b", {}, t("ui.language")), language),
    h("label", { className: "set" }, h("b", {}, t("ui.formats")), formats, h("small", {}, t("ui.formats_hint"))),
    h("div", { className: "set" }, h("label", { className: "check" }, xor, h("b", {}, t("ui.xor"))), h("small", {}, t("ui.xor_hint"))),
    h("label", { className: "set" }, h("b", {}, t("ui.theme")), look),
    problem,
    h("div", { className: "row right" }, btn(t("ui.cancel"), () => $("settings").close()), save));
  $("settings").replaceChildren(form);
  $("settings").showModal();
}

// ---------- Start ----------

$("pick").addEventListener("change", (e) => { open(e.target.files[0]); e.target.value = ""; });
addEventListener("dragover", (e) => { e.preventDefault(); document.body.classList.add("over"); });
addEventListener("dragleave", (e) => { if (!e.relatedTarget) document.body.classList.remove("over"); });
addEventListener("drop", (e) => { e.preventDefault(); document.body.classList.remove("over"); open(e.dataTransfer.files[0]); });
getJson("/api/state").then(apply, (e) => { $("main").replaceChildren(h("div", { className: "drop" }, h("h1", {}, "Ultimate PCAP"), h("p", {}, e.message === "forbidden" ? "Open the full address shown in the terminal, including the part after #." : e.message))); });
