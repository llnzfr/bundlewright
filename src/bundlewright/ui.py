"""Static HTML/CSS/JS for the localhost review workbench (no external assets)."""

WORKBENCH_HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>bundlewright review workbench</title>
<style>
  :root {
    --bg: #0d1020;
    --panel: #151a30;
    --panel-2: #1b2140;
    --line: #2b3358;
    --text: #eef0ff;
    --muted: #9aa3c7;
    --pink: #f472b6;
    --pink-soft: #f9a8d4;
    --gold: #fbbf24;
    --green: #34d399;
    --red: #fb7185;
    --violet: #c4b5fd;
    --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace;
    --sans: Inter, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  }
  * { box-sizing: border-box; }
  html, body { margin: 0; padding: 0; }
  body { background: radial-gradient(1200px 500px at 85% -10%, #2a1d46 0%, transparent 60%), var(--bg); color: var(--text); font-family: var(--sans); font-size: 15px; line-height: 1.5; min-height: 100vh; }
  .mono { font-family: var(--mono); }
  .muted { color: var(--muted); }
  .small { font-size: 12.5px; }
  button, input, select { font: inherit; }
  button:focus-visible, input:focus-visible, select:focus-visible, .code:focus-visible { outline: 2px solid var(--gold); outline-offset: 2px; }
  .topbar { display: flex; align-items: center; justify-content: space-between; gap: 18px; flex-wrap: wrap; padding: 16px 24px; border-bottom: 1px solid var(--line); background: rgba(13, 16, 32, 0.86); position: sticky; top: 0; z-index: 5; backdrop-filter: blur(8px); }
  .brand { display: flex; align-items: center; gap: 12px; }
  .logo { width: 42px; height: 42px; border-radius: 11px; display: grid; place-items: center; font-weight: 800; letter-spacing: -0.5px; color: #1a0f1f; background: linear-gradient(135deg, var(--pink), var(--gold)); }
  .brand h1 { font-size: 20px; margin: 0; line-height: 1.1; }
  .brand p { margin: 2px 0 0; color: var(--pink-soft); font-size: 12px; letter-spacing: 0.09em; text-transform: uppercase; }
  .bundle-meta { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
  .badge { display: inline-flex; align-items: center; padding: 2px 9px; border-radius: 999px; font-size: 11.5px; font-weight: 700; letter-spacing: 0.03em; border: 1px solid transparent; white-space: nowrap; }
  .badge.locked { background: rgba(251, 113, 133, 0.14); color: var(--red); border-color: rgba(251, 113, 133, 0.4); }
  .badge.ok { background: rgba(52, 211, 153, 0.13); color: var(--green); border-color: rgba(52, 211, 153, 0.4); }
  .badge.inc { background: rgba(52, 211, 153, 0.12); color: var(--green); border-color: rgba(52, 211, 153, 0.3); }
  .badge.exc { background: rgba(251, 113, 133, 0.12); color: var(--red); border-color: rgba(251, 113, 133, 0.3); }
  .layout { display: grid; grid-template-columns: 300px minmax(0, 1fr); gap: 20px; padding: 20px 24px 32px; max-width: 1600px; margin: 0 auto; }
  .sidebar { position: sticky; top: 92px; align-self: start; max-height: calc(100vh - 115px); overflow: auto; background: var(--panel); border: 1px solid var(--line); border-radius: 14px; padding: 14px; }
  .side-head { display: flex; align-items: baseline; justify-content: space-between; gap: 8px; margin-bottom: 10px; }
  .side-head h2 { font-size: 13px; text-transform: uppercase; letter-spacing: 0.09em; color: var(--violet); margin: 0; }
  .file-list { display: flex; flex-direction: column; gap: 8px; }
  .file-item { text-align: left; width: 100%; background: var(--panel-2); border: 1px solid var(--line); border-radius: 10px; padding: 10px 11px; color: var(--text); cursor: pointer; transition: border-color 0.12s ease, transform 0.12s ease; }
  .file-item:hover { border-color: var(--pink); }
  .file-item.active { border-color: var(--gold); box-shadow: 0 0 0 1px rgba(251, 191, 36, 0.35); }
  .file-top { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
  .file-name { font-size: 13px; overflow-wrap: anywhere; }
  .file-meta { margin-top: 5px; }
  .notice-mini { margin-top: 5px; font-size: 11px; color: var(--gold); overflow-wrap: anywhere; }
  .side-note { margin-top: 14px; padding-top: 12px; border-top: 1px dashed var(--line); color: var(--muted); font-size: 12px; }
  .content { min-width: 0; display: flex; flex-direction: column; gap: 16px; }
  .empty { padding: 40px; text-align: center; color: var(--muted); background: var(--panel); border: 1px dashed var(--line); border-radius: 14px; }
  .file-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 14px; flex-wrap: wrap; margin-bottom: 10px; }
  .eyebrow { color: var(--pink-soft); font-size: 11.5px; text-transform: uppercase; letter-spacing: 0.1em; font-weight: 700; }
  .file-head h2 { margin: 3px 0 2px; font-size: 18px; overflow-wrap: anywhere; }
  .decision-buttons { display: flex; gap: 8px; flex-wrap: wrap; }
  .btn { border: 1px solid var(--line); background: var(--panel-2); color: var(--text); border-radius: 9px; padding: 8px 13px; font-weight: 600; font-size: 13.5px; cursor: pointer; transition: border-color 0.12s ease, background 0.12s ease, opacity 0.12s ease; }
  .btn:hover:not(:disabled) { border-color: var(--violet); }
  .btn:disabled { opacity: 0.45; cursor: not-allowed; }
  .btn.primary { background: linear-gradient(135deg, var(--pink), var(--gold)); color: #1b1020; border: none; font-weight: 800; }
  .btn.danger { border-color: rgba(251, 113, 133, 0.45); color: var(--pink-soft); }
  .btn.small { padding: 5px 10px; font-size: 12px; }
  .notices { background: rgba(251, 191, 36, 0.08); border: 1px solid rgba(251, 191, 36, 0.3); color: var(--gold); border-radius: 10px; padding: 9px 12px; margin-bottom: 12px; font-size: 12.5px; }
  .diff-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 14px; margin-bottom: 16px; }
  .panel { background: var(--panel); border: 1px solid var(--line); border-radius: 13px; overflow: hidden; min-width: 0; }
  .panel > header { display: flex; align-items: baseline; justify-content: space-between; gap: 10px; padding: 10px 13px; border-bottom: 1px solid var(--line); background: rgba(27, 33, 64, 0.65); }
  .panel h3 { margin: 0; font-size: 13px; letter-spacing: 0.02em; }
  .code { margin: 0; padding: 10px 0; font-family: var(--mono); font-size: 12.5px; line-height: 1.55; max-height: 480px; overflow: auto; background: #0a0d1b; tab-size: 4; }
  .code-line { display: grid; grid-template-columns: 3.2rem minmax(0, 1fr); }
  .ln { text-align: right; padding: 0 10px 0 6px; color: #5c678f; user-select: none; border-right: 1px solid #1c2340; }
  .code-text { padding: 0 12px; white-space: pre-wrap; overflow-wrap: anywhere; word-break: break-word; min-height: 1.55em; }
  mark.ph { background: rgba(244, 114, 182, 0.2); color: var(--pink-soft); border: 1px solid rgba(244, 114, 182, 0.45); border-radius: 4px; padding: 0 3px; }
  .card { background: var(--panel); border: 1px solid var(--line); border-radius: 13px; padding: 14px 16px; }
  .card-head { display: flex; align-items: baseline; justify-content: space-between; gap: 12px; flex-wrap: wrap; margin-bottom: 10px; }
  .card-head h3 { margin: 0; font-size: 14px; color: var(--violet); }
  .table-wrap { overflow: auto; max-height: 260px; border: 1px solid var(--line); border-radius: 9px; }
  table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
  th, td { padding: 7px 10px; text-align: left; border-bottom: 1px solid var(--line); vertical-align: top; }
  th { position: sticky; top: 0; background: var(--panel-2); color: var(--muted); font-weight: 700; font-size: 11.5px; text-transform: uppercase; letter-spacing: 0.05em; }
  tr:last-child td { border-bottom: none; }
  td.mono, td .mono { font-family: var(--mono); font-size: 11.5px; overflow-wrap: anywhere; }
  .chips { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 12px; align-items: center; }
  .chip { display: inline-flex; align-items: center; gap: 6px; padding: 4px 6px 4px 10px; border-radius: 999px; font-size: 12px; border: 1px solid var(--line); background: var(--panel-2); max-width: 100%; }
  .chip span { overflow-wrap: anywhere; }
  .chip.keep { border-color: rgba(52, 211, 153, 0.4); color: #a7f3d0; }
  .chip.redact { border-color: rgba(244, 114, 182, 0.4); color: var(--pink-soft); }
  .chip.base { border-color: rgba(196, 181, 253, 0.35); color: var(--violet); padding-right: 10px; }
  .chip button { border: none; background: transparent; color: inherit; cursor: pointer; font-size: 14px; line-height: 1; padding: 2px 6px; border-radius: 999px; }
  .chip button:hover { background: rgba(255, 255, 255, 0.12); }
  .chip-label { color: var(--muted); font-size: 11.5px; padding-right: 2px; }
  .inline-form { display: flex; gap: 8px; flex-wrap: wrap; }
  .inline-form input { flex: 1 1 260px; min-width: 0; }
  input[type="text"], select { background: #0c1022; color: var(--text); border: 1px solid var(--line); border-radius: 9px; padding: 8px 11px; }
  input[type="text"]::placeholder { color: #6e78a0; }
  .ack-card { border-color: rgba(251, 191, 36, 0.35); }
  .ack-details { color: var(--pink-soft); font-size: 13px; margin-bottom: 10px; }
  .ack-details strong { color: var(--text); }
  .ack-form { display: flex; flex-direction: column; gap: 10px; }
  .ack-form > label:first-child { display: flex; flex-direction: column; gap: 5px; color: var(--muted); font-size: 12.5px; max-width: 360px; }
  label.check { display: flex; gap: 9px; align-items: flex-start; font-size: 13px; color: var(--text); cursor: pointer; }
  label.check input { margin-top: 3px; accent-color: var(--gold); width: 16px; height: 16px; flex: 0 0 auto; }
  .ack-actions { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; }
  .next-step { margin-top: 13px; padding-top: 12px; border-top: 1px dashed var(--line); display: flex; align-items: center; gap: 9px; flex-wrap: wrap; }
  .next-step code { background: #0a0d1b; border: 1px solid var(--line); padding: 4px 8px; border-radius: 7px; font-size: 12px; overflow-wrap: anywhere; }
  .banner { margin: 12px 24px 0; padding: 10px 14px; border-radius: 10px; background: rgba(251, 113, 133, 0.12); border: 1px solid rgba(251, 113, 133, 0.4); color: #fecdd3; font-size: 13px; }
  .toast { position: fixed; right: 20px; bottom: 20px; max-width: min(420px, calc(100vw - 40px)); background: #202849; color: var(--text); border: 1px solid var(--line); border-radius: 11px; padding: 10px 14px; font-size: 13px; box-shadow: 0 12px 35px rgba(0, 0, 0, 0.4); opacity: 0; transform: translateY(8px); pointer-events: none; transition: opacity 0.18s ease, transform 0.18s ease; z-index: 20; }
  .toast.show { opacity: 1; transform: translateY(0); }
  .toast.ok { border-color: rgba(52, 211, 153, 0.5); }
  footer { text-align: center; color: #6e78a0; font-size: 12px; padding: 0 20px 24px; }
  @media (max-width: 980px) {
    .layout { grid-template-columns: 1fr; padding: 14px; }
    .sidebar { position: static; max-height: none; }
    .diff-grid { grid-template-columns: 1fr; }
    .topbar { padding: 12px 14px; }
    .banner { margin: 10px 14px 0; }
  }
</style>
</head>
<body>
<header class="topbar">
  <div class="brand">
    <span class="logo" aria-hidden="true">bw</span>
    <div><h1>bundlewright</h1><p>review workbench</p></div>
  </div>
  <div class="bundle-meta">
    <strong id="bundleName">…</strong>
    <span id="fingerprint" class="mono muted small"></span>
    <span id="ackBadge" class="badge locked">loading</span>
  </div>
</header>
<div id="errorBanner" class="banner" role="alert" hidden></div>
<main class="layout">
  <aside class="sidebar" aria-label="Bundle files">
    <div class="side-head"><h2>Bundle files</h2><span id="fileCounts" class="muted small"></span></div>
    <div id="fileList" class="file-list"></div>
    <div class="side-note">Original snapshots exist only in this local review session and never enter the exported bundle.</div>
  </aside>
  <section class="content">
    <div class="empty" id="emptyState">Loading session…</div>
    <div id="fileView" hidden>
      <div class="file-head">
        <div>
          <div class="eyebrow" id="fileKind"></div>
          <h2 class="mono" id="fileTitle"></h2>
          <div class="muted small" id="fileSource"></div>
        </div>
        <div class="decision-buttons" role="group" aria-label="File decision">
          <button id="btnInclude" class="btn" type="button">Include in bundle</button>
          <button id="btnExclude" class="btn danger" type="button">Exclude from bundle</button>
        </div>
      </div>
      <div id="notices" class="notices" hidden></div>
      <div class="diff-grid">
        <section class="panel" aria-label="Original text">
          <header><h3>Original (local only)</h3><span id="origMeta" class="muted small"></span></header>
          <pre id="origText" class="code" tabindex="0"></pre>
        </section>
        <section class="panel" aria-label="Redacted output">
          <header><h3>Redacted output</h3><span id="redMeta" class="muted small"></span></header>
          <pre id="redText" class="code" tabindex="0"></pre>
        </section>
      </div>
      <section class="card" aria-label="Findings">
        <div class="card-head"><h3>Findings</h3><span id="findingsCount" class="muted small"></span></div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Rule</th><th>Class</th><th>Placeholder</th><th>Location</th></tr></thead>
            <tbody id="findingsBody"></tbody>
          </table>
        </div>
      </section>
    </div>

    <section class="card" aria-label="Literal overrides">
      <div class="card-head"><h3>Literal overrides</h3><span class="muted small">Applied to every file · locks export until re-acknowledged</span></div>
      <div id="overrideChips" class="chips"></div>
      <form id="overrideForm" class="inline-form">
        <select id="overrideAction" aria-label="Override action">
          <option value="redact">Redact a missed literal</option>
          <option value="keep">Keep a false positive</option>
        </select>
        <input id="overrideLiteral" type="text" placeholder="Exact literal text (2–256 characters)" maxlength="256" autocomplete="off" spellcheck="false" required aria-label="Literal text">
        <button class="btn" type="submit">Apply override</button>
      </form>
    </section>

    <section class="card ack-card" aria-label="Reviewer acknowledgement">
      <div class="card-head"><h3>Reviewer acknowledgement</h3><span id="ackStatus" class="badge locked">Locked</span></div>
      <div id="ackDetails" class="ack-details"></div>
      <form id="ackForm" class="ack-form">
        <label>Reviewer name
          <input id="reviewerName" type="text" maxlength="120" placeholder="Your name" autocomplete="off" required>
        </label>
        <label class="check"><input id="ackConfirm" type="checkbox"> I reviewed every included file and its redacted output, and every exclusion decision.</label>
        <div class="ack-actions">
          <button id="ackButton" class="btn primary" type="submit">Acknowledge &amp; unlock export</button>
          <span id="ackHint" class="muted small"></span>
        </div>
      </form>
      <div class="next-step">
        <span class="muted small">Next command</span>
        <code id="nextStep" class="mono"></code>
        <button id="copyCmd" class="btn small" type="button">Copy</button>
      </div>
    </section>
  </section>
</main>
<div id="toast" class="toast" role="status" aria-live="polite"></div>
<footer>bundlewright 1.0.0 · llnzfr · local-first support bundles · no external requests</footer>
<script>
(function () {
  "use strict";
  var token = new URLSearchParams(window.location.search).get("token") || "";
  var state = { summary: null, current: null, file: null, busy: false, toastTimer: null };
  function $(id) { return document.getElementById(id); }

  function showError(message) {
    var el = $("errorBanner");
    el.textContent = message || "Unexpected error";
    el.hidden = false;
  }
  function clearError() { $("errorBanner").hidden = true; $("errorBanner").textContent = ""; }
  function toast(message, kind) {
    var el = $("toast");
    el.textContent = message;
    el.className = "toast show" + (kind ? " " + kind : "");
    if (state.toastTimer) { window.clearTimeout(state.toastTimer); }
    state.toastTimer = window.setTimeout(function () { el.className = "toast"; }, 3600);
  }
  async function api(path, options) {
    var url = new URL(path, window.location.origin);
    url.searchParams.set("token", token);
    var opts = Object.assign({ cache: "no-store" }, options || {});
    if (opts.body) { opts.headers = { "Content-Type": "application/json" }; }
    var res;
    try { res = await fetch(url.toString(), opts); }
    catch (err) { throw new Error("Cannot reach the local workbench server. Is it still running?"); }
    var data = null;
    try { data = await res.json(); } catch (err) { data = null; }
    if (!res.ok || (data && data.ok === false)) {
      throw new Error((data && data.error) || ("Request failed with HTTP " + res.status));
    }
    return data;
  }
  function post(path, body) { return api(path, { method: "POST", body: JSON.stringify(body) }); }
  function text(tag, cls, content) {
    var el = document.createElement(tag);
    if (cls) { el.className = cls; }
    if (content !== undefined) { el.textContent = content; }
    return el;
  }
  function fmtBytes(n) {
    if (n < 1024) { return n + " B"; }
    if (n < 1048576) { return (n / 1024).toFixed(1) + " KB"; }
    return (n / 1048576).toFixed(1) + " MB";
  }
  var PH_RE = /\[REDACTED:[a-z][a-z0-9_.-]*:[0-9a-f]{10}\]/g;
  function appendHighlighted(container, line) {
    var last = 0;
    var match;
    PH_RE.lastIndex = 0;
    if (!line.length) { container.textContent = " "; return; }
    while ((match = PH_RE.exec(line)) !== null) {
      if (match.index > last) { container.appendChild(document.createTextNode(line.slice(last, match.index))); }
      var mark = document.createElement("mark");
      mark.className = "ph";
      mark.textContent = match[0];
      container.appendChild(mark);
      last = match.index + match[0].length;
    }
    if (last < line.length) { container.appendChild(document.createTextNode(line.slice(last))); }
  }
  function renderCode(el, content, highlight) {
    el.replaceChildren();
    var lines = content.split("\n");
    if (lines.length > 1 && content.endsWith("\n")) { lines.pop(); }
    var frag = document.createDocumentFragment();
    lines.forEach(function (line, idx) {
      var row = document.createElement("div");
      row.className = "code-line";
      var num = document.createElement("span");
      num.className = "ln";
      num.textContent = String(idx + 1);
      row.appendChild(num);
      var code = document.createElement("span");
      code.className = "code-text";
      if (highlight) { appendHighlighted(code, line); } else if (line.length) { code.textContent = line; } else { code.textContent = " "; }
      row.appendChild(code);
      frag.appendChild(row);
    });
    el.appendChild(frag);
  }
  function renderHeader() {
    var s = state.summary;
    $("bundleName").textContent = s.bundle.name;
    $("fingerprint").textContent = "session " + s.fingerprint.slice(0, 12);
    var reviewed = !!s.reviewed;
    $("ackBadge").textContent = reviewed ? "Acknowledged" : "Review locked";
    $("ackBadge").className = "badge " + (reviewed ? "ok" : "locked");
    $("fileCounts").textContent = s.counts.files_included + " included · " + s.counts.files_excluded + " excluded";
  }
  function renderFileList() {
    var wrap = $("fileList");
    wrap.replaceChildren();
    state.summary.files.forEach(function (f) {
      var btn = document.createElement("button");
      btn.type = "button";
      btn.className = "file-item" + (f.path === state.current ? " active" : "");
      var top = document.createElement("div");
      top.className = "file-top";
      top.appendChild(text("span", "file-name mono", f.path.replace(/^files\//, "")));
      top.appendChild(text("span", "badge " + (f.decision === "include" ? "inc" : "exc"), f.decision));
      btn.appendChild(top);
      btn.appendChild(text("div", "file-meta muted small", fmtBytes(f.original_size) + " → " + fmtBytes(f.redacted_size) + " · " + f.findings_count + " finding" + (f.findings_count === 1 ? "" : "s")));
      if (f.notices && f.notices.length) { btn.appendChild(text("div", "notice-mini", f.notices.join(" · "))); }
      btn.addEventListener("click", function () { selectFile(f.path); });
      wrap.appendChild(btn);
    });
  }
  function renderFile() {
    var f = state.file;
    if (!f) { return; }
    $("emptyState").hidden = true;
    $("fileView").hidden = false;
    var decisionWord = f.decision === "include" ? "INCLUDED" : "EXCLUDED";
    $("fileKind").textContent = (f.kind || "file").toUpperCase() + " · " + decisionWord;
    $("fileTitle").textContent = f.path;
    $("fileSource").textContent = "Source: " + f.source + " · SHA-256 " + f.redacted_sha256.slice(0, 16) + "…";
    $("btnInclude").disabled = f.decision === "include";
    $("btnExclude").disabled = f.decision === "exclude";
    $("btnInclude").setAttribute("aria-pressed", String(f.decision === "include"));
    $("btnExclude").setAttribute("aria-pressed", String(f.decision === "exclude"));
    var notices = $("notices");
    notices.replaceChildren();
    if (f.notices && f.notices.length) {
      notices.hidden = false;
      f.notices.forEach(function (note) { notices.appendChild(text("div", "", "Notice: " + note)); });
    } else { notices.hidden = true; }
    $("origMeta").textContent = fmtBytes(f.original_size);
    $("redMeta").textContent = fmtBytes(f.redacted_size);
    renderCode($("origText"), f.original_text, false);
    renderCode($("redText"), f.redacted_text, true);
    var body = $("findingsBody");
    body.replaceChildren();
    var classSummary = Object.keys(f.classes || {}).sort().map(function (k) { return k + "=" + f.classes[k]; }).join(", ");
    $("findingsCount").textContent = f.findings.length + " finding" + (f.findings.length === 1 ? "" : "s") + (classSummary ? " · " + classSummary : "");
    if (!f.findings.length) {
      var emptyRow = document.createElement("tr");
      var td = text("td", "muted", "No redactions recorded in this file.");
      td.colSpan = 4;
      emptyRow.appendChild(td);
      body.appendChild(emptyRow);
      return;
    }
    f.findings.forEach(function (finding) {
      var row = document.createElement("tr");
      row.appendChild(text("td", "mono", finding.rule));
      row.appendChild(text("td", "", finding.class));
      row.appendChild(text("td", "mono", finding.placeholder));
      row.appendChild(text("td", "mono", finding.location));
      body.appendChild(row);
    });
  }
  function renderOverrides() {
    var wrap = $("overrideChips");
    wrap.replaceChildren();
    var ov = state.summary.overrides;
    var base = ov.base_allowlist || [];
    var keep = ov.keep || [];
    var redact = ov.redact_terms || [];
    if (!base.length && !keep.length && !redact.length) {
      wrap.appendChild(text("span", "muted small", "No literal overrides. Policy allowlist is empty."));
      return;
    }
    function chip(label, literal, kind, removable, action) {
      var el = document.createElement("span");
      el.className = "chip " + kind;
      el.appendChild(text("span", "chip-label", label));
      el.appendChild(text("span", "mono", literal));
      if (removable) {
        var btn = document.createElement("button");
        btn.type = "button";
        btn.textContent = "×";
        btn.setAttribute("aria-label", "Remove " + label + " " + literal);
        btn.addEventListener("click", function () { applyOverride(action, literal); });
        el.appendChild(btn);
      }
      return el;
    }
    base.forEach(function (literal) { wrap.appendChild(chip("policy keep", literal, "base", false)); });
    keep.forEach(function (literal) { wrap.appendChild(chip("reviewer keep", literal, "keep", true, "unkeep")); });
    redact.forEach(function (literal) { wrap.appendChild(chip("redact", literal, "redact", true, "unredact")); });
  }
  function renderAck() {
    var s = state.summary;
    var reviewed = !!s.reviewed;
    $("ackStatus").textContent = reviewed ? "Acknowledged" : "Locked";
    $("ackStatus").className = "badge " + (reviewed ? "ok" : "locked");
    var details = $("ackDetails");
    details.replaceChildren();
    if (reviewed && s.ack) {
      details.appendChild(document.createTextNode("Acknowledged by "));
      details.appendChild(text("strong", "", s.ack.reviewer));
      details.appendChild(document.createTextNode(" at " + s.ack.acknowledged_at + " · fingerprint " + s.ack.session_fingerprint.slice(0, 12) + "…"));
    } else {
      details.textContent = s.ack_error || "Review has not been acknowledged yet.";
    }
    $("ackButton").disabled = reviewed;
    $("ackButton").textContent = reviewed ? "Already acknowledged" : "Acknowledge & unlock export";
    $("ackHint").textContent = reviewed ? "Any decision or override change locks export again." : "Export stays locked until this step succeeds.";
    $("nextStep").textContent = s.next_step;
  }
  async function refreshSummary(selectPath) {
    var data = await api("/api/session");
    state.summary = data;
    renderHeader();
    renderFileList();
    renderOverrides();
    renderAck();
    var files = data.files || [];
    var target = selectPath || state.current || (files.length ? files[0].path : null);
    if (target && files.some(function (f) { return f.path === target; })) {
      await selectFile(target);
    } else {
      state.current = null;
      state.file = null;
      $("fileView").hidden = true;
      $("emptyState").hidden = false;
      $("emptyState").textContent = "No files in this session.";
    }
  }
  async function selectFile(path) {
    state.current = path;
    var data = await api("/api/file?path=" + encodeURIComponent(path));
    state.file = data;
    renderFileList();
    renderFile();
  }
  async function setDecision(decision) {
    if (!state.file || state.busy) { return; }
    state.busy = true;
    clearError();
    try {
      await post("/api/decision", { path: state.file.path, decision: decision });
      toast("Decision saved: " + decision + ". Export is locked until you acknowledge again.", "ok");
      await refreshSummary(state.file.path);
    } catch (err) { showError(err.message); }
    finally { state.busy = false; }
  }
  async function applyOverride(action, literal) {
    if (state.busy) { return; }
    state.busy = true;
    clearError();
    try {
      var result = await post("/api/override", { action: action, literal: literal });
      if (result.summary) { state.summary = result.summary; }
      toast(result.changed ? "Override applied; every file was re-redacted." : "No change: literal was already in that state.", "ok");
      await refreshSummary(state.current);
    } catch (err) { showError(err.message); }
    finally { state.busy = false; }
  }
  $("btnInclude").addEventListener("click", function () { setDecision("include"); });
  $("btnExclude").addEventListener("click", function () { setDecision("exclude"); });
  $("overrideForm").addEventListener("submit", async function (event) {
    event.preventDefault();
    if (state.busy) { return; }
    var literal = $("overrideLiteral").value;
    if (literal.length < 2) { showError("Literal must contain at least 2 characters."); return; }
    state.busy = true;
    clearError();
    try {
      var action = $("overrideAction").value;
      await post("/api/override", { action: action, literal: literal });
      $("overrideLiteral").value = "";
      toast("Override applied; every file was re-redacted and export is locked until re-acknowledgement.", "ok");
      await refreshSummary(state.current);
    } catch (err) { showError(err.message); }
    finally { state.busy = false; }
  });
  $("ackForm").addEventListener("submit", async function (event) {
    event.preventDefault();
    if (state.busy) { return; }
    var reviewer = $("reviewerName").value.trim();
    if (!reviewer) { showError("Enter your name as reviewer."); return; }
    if (!$("ackConfirm").checked) { showError("Confirm that you reviewed every file before acknowledging."); return; }
    state.busy = true;
    clearError();
    try {
      var result = await post("/api/ack", { reviewer: reviewer, confirm: true });
      if (result.summary) { state.summary = result.summary; }
      $("ackConfirm").checked = false;
      toast("Review acknowledged. Export is unlocked for this exact session state.", "ok");
      await refreshSummary(state.current);
    } catch (err) { showError(err.message); }
    finally { state.busy = false; }
  });
  $("copyCmd").addEventListener("click", async function () {
    var cmd = $("nextStep").textContent;
    try {
      await navigator.clipboard.writeText(cmd);
      toast("Command copied.", "ok");
    } catch (err) {
      var range = document.createRange();
      range.selectNodeContents($("nextStep"));
      var sel = window.getSelection();
      sel.removeAllRanges();
      sel.addRange(range);
      toast("Select the highlighted command and copy it.", "");
    }
  });
  async function init() {
    if (!token) {
      showError("Missing workbench token. Open the URL printed by 'bundlewright serve' (it includes ?token=…).");
      $("emptyState").textContent = "Open the tokenized workbench URL printed in the terminal.";
      return;
    }
    try { await refreshSummary(); }
    catch (err) {
      showError(err.message);
      $("emptyState").textContent = "Could not load the session: " + err.message;
    }
  }
  init();
})();
</script>
</body>
</html>
"""
