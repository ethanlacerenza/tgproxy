/* SPDX-License-Identifier: AGPL-3.0-or-later
   Copyright (C) 2026 eth3rn5l */
"use strict";
/* tg//proxy console. No inline scripts and no inline styles: the CSP forbids both. */
const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c]));
const pad = n => String(n).padStart(2, "0");
const ORIGIN = location.origin;
const RM = matchMedia("(prefers-reduced-motion: reduce)");
const LOCALE = "en-GB"; // day-month order and 24-hour clock

function store(k, v) { try { if (v !== undefined) localStorage.setItem(k, v); return localStorage.getItem(k); } catch (e) { return null; } }

/* ------------------------------------------------------------ visual effects */
const FX = {on: true};
function applyFx() {
  FX.on = !RM.matches && store("tgp_fx") !== "off";
  document.body.classList.toggle("fx", FX.on);
  $$("[data-fx-label]").forEach(el => { el.textContent = FX.on ? "on" : "off"; });
  if (!FX.on) { if (fullRain) fullRain.still(); if (heroRain) heroRain.still(); }
  else { if (fullRain && !$("#auth").hidden) fullRain.start(); if (heroRain) heroRain.start(); }
}
document.addEventListener("click", e => {
  if (e.target.closest("[data-fx-toggle]")) { store("tgp_fx", FX.on ? "off" : "on"); applyFx(); }
});
RM.addEventListener?.("change", applyFx);

const KIND = {
  out:     {from: 0, to: 2, col: "amber", label: "machine → telegram"},
  local:   {from: 0, to: 1, col: "amber", label: "machine → proxy"},
  update:  {from: 2, to: 1, col: "cyan",  label: "telegram → proxy"},
  deliver: {from: 1, to: 0, col: "cyan",  label: "proxy → machine"},
  blocked: {from: 2, to: 1, col: "mag",   label: "telegram → proxy, blocked"},
  ui:      {from: 1, to: 2, col: "phos",  label: "console → telegram"},
};
const KIND_FILTERS = [
  ["", "All traffic"], ["machine", "From the machine"], ["telegram", "From Telegram"],
  ["deliver", "Deliveries to the machine"], ["blocked", "Blocked"], ["ui", "From the console"], ["errors", "Errors only"],
];
const VIEWS = ["overview", "chats", "log", "bots", "account"];

const S = {
  me: null, csrf: "", idleSecs: 1800,
  bot: null, bots: [], view: "overview", ov: null,
  chats: [], filterActive: false, filterOpen: false, chat: null, chatQ: "", tl: [], tlMore: true,
  log: [], logMore: true, f: {q: "", kind: "", method: "", chat: ""},
  es: null, timers: {},
};

function tfmt(ts, full) {
  if (!ts) return "—";
  const d = new Date(ts * 1000), n = new Date();
  const t = `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  if (full) return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${t}.${String(d.getMilliseconds()).padStart(3, "0")}`;
  return d.toDateString() === n.toDateString() ? t : `${d.toLocaleDateString(LOCALE, {day: "numeric", month: "short"})} ${t.slice(0, 5)}`;
}
function dfmt(ts) {
  if (!ts) return "never";
  return new Date(ts * 1000).toLocaleString(LOCALE, {day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit"});
}
function rel(ts) {
  if (!ts) return "never";
  const s = Math.max(0, Math.round(Date.now() / 1000 - ts));
  if (s < 5) return "just now";
  if (s < 60) return s + " s ago";
  if (s < 3600) return Math.floor(s / 60) + " min ago";
  if (s < 86400) return Math.floor(s / 3600) + " h ago";
  return Math.floor(s / 86400) + " d ago";
}
const relSpan = ts => `<span data-rel="${Number(ts) || 0}">${rel(ts)}</span>`;
setInterval(() => $$("[data-rel]").forEach(el => { el.textContent = rel(Number(el.dataset.rel)); }), 1000);
function mmss(s) { s = Math.max(0, Math.ceil(s)); return s >= 60 ? `${Math.floor(s / 60)}:${pad(s % 60)}` : `${s} s`; }
const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;

function toast(msg, bad) {
  const el = document.createElement("div");
  el.className = "toast" + (bad ? " err" : "");
  el.setAttribute("role", bad ? "alert" : "status");
  el.textContent = msg;
  $("#toasts").append(el);
  setTimeout(() => el.remove(), bad ? 7000 : 3000);
}
async function copyText(t, what) {
  try { await navigator.clipboard.writeText(t); toast((what || "Text") + " copied"); }
  catch (e) { toast("Copying isn't available here. Select the text and copy it by hand.", true); }
}
function busy(btn, on, label) {
  if (!btn) return;
  if (on) { btn.dataset.label = btn.textContent; btn.disabled = true; btn.setAttribute("aria-busy", "true"); if (label) btn.textContent = label; }
  else { btn.disabled = false; btn.removeAttribute("aria-busy"); if (btn.dataset.label) btn.textContent = btn.dataset.label; }
}

/* ------------------------------------------------------------ API calls */
class ApiError extends Error { constructor(msg, status, data) { super(msg); this.status = status; this.data = data || {}; } }

async function api(path, opts = {}) {
  const method = (opts.method || "GET").toUpperCase();
  const headers = {...(opts.headers || {})};
  if (opts.body !== undefined) headers["Content-Type"] = "application/json";
  if (method !== "GET") headers["X-CSRF-Token"] = S.csrf;
  if (opts.background) headers["X-Background"] = "1";
  let r;
  try {
    r = await fetch(path, {method, headers, credentials: "same-origin", cache: "no-store",
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined});
  } catch (e) { throw new ApiError("The proxy isn't responding. Check your connection.", 0); }
  const data = await r.json().catch(() => ({}));
  if (data && typeof data.csrf === "string") S.csrf = data.csrf;
  if (!r.ok && !opts.raw) {
    if (r.status === 401 && (data.code === "session_expired") && !path.startsWith("/api/auth/")) {
      showAuth("login", {msg: "Your session has expired. Sign in again.", kind: "info"});
    }
    if (r.status === 403 && data.code === "must_change_password") showAuth("change");
    throw new ApiError(data.error || r.statusText || "Error", r.status, data);
  }
  if (!opts.raw && !(opts.background || method !== "GET")) noteActivity(true);
  return opts.raw ? {status: r.status, data} : data;
}

/* ------------------------------------------------------------ Matrix rain */
class Rain {
  constructor(canvas) {
    this.c = canvas; this.ctx = canvas.getContext("2d"); this.run = false; this.last = 0;
    this.chars = "アイウエオカキクケコサシスセソタチツテトナニヌネノハヒフヘホマミムメモヤユヨラリルレロワン0123456789:/<>{}[]$#";
    this.ro = new ResizeObserver(() => this.resize()); this.ro.observe(canvas); this.resize();
  }
  resize() {
    const r = this.c.getBoundingClientRect(); const dpr = Math.min(devicePixelRatio || 1, 2);
    this.c.width = Math.max(1, r.width * dpr); this.c.height = Math.max(1, r.height * dpr); this.ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    this.fs = 15; this.cols = Math.ceil(r.width / this.fs); this.w = r.width; this.h = r.height;
    this.y = Array.from({length: this.cols}, () => Math.random() * -this.h / this.fs);
    if (!FX.on) this.still();
  }
  still() {
    this.stop(); const x = this.ctx; x.fillStyle = "#000804"; x.fillRect(0, 0, this.w, this.h); x.font = this.fs + "px monospace";
    for (let i = 0; i < this.cols; i++) for (let j = 0; j < this.h / this.fs; j++) if (Math.random() < .1) {
      x.fillStyle = `rgba(61,255,122,${Math.random() * .5})`; x.fillText(this.chars[(Math.random() * this.chars.length) | 0], i * this.fs, j * this.fs);
    }
  }
  start() {
    if (!FX.on || this.run) return; this.run = true;
    const loop = t => { if (!this.run) return; if (t - this.last > 55 && !document.hidden) { this.last = t; this.step(); } requestAnimationFrame(loop); };
    requestAnimationFrame(loop);
  }
  stop() { this.run = false; }
  destroy() { this.stop(); this.ro.disconnect(); }
  step() {
    const x = this.ctx; x.fillStyle = "rgba(0,8,4,.11)"; x.fillRect(0, 0, this.w, this.h); x.font = this.fs + "px monospace";
    for (let i = 0; i < this.cols; i++) {
      const ch = this.chars[(Math.random() * this.chars.length) | 0], y = this.y[i] * this.fs;
      x.fillStyle = Math.random() < .08 ? "#d8ffe4" : "#3dff7a"; x.fillText(ch, i * this.fs, y);
      if (y > this.h && Math.random() > .975) this.y[i] = 0; this.y[i] += 1;
    }
  }
}
let fullRain = null, heroRain = null;

/* the wordmark "decodes" once when the sign-in screen opens */
function decode(el) {
  const text = "tg//proxy", final = 'tg<span>//</span>proxy';
  if (!FX.on) { el.innerHTML = final; return; }
  const glyphs = "アカサタナ01<>/#$";
  let f = 0;
  const id = setInterval(() => {
    el.innerHTML = [...text].map((c, i) => i < f / 2 ? esc(c) : `<span class="g">${glyphs[(Math.random() * glyphs.length) | 0]}</span>`).join("");
    if (++f > text.length * 2) { clearInterval(id); el.innerHTML = final; }
  }, 45);
}

/* ============================================================ SIGN-IN */
const PANES = {login: "#pLogin", mfa: "#pMfa", enroll: "#pEnroll", codes: "#pCodes", change: "#pChange", setup: "#pSetup"};
const A = {stage: "", user: "", lockTimer: null, ringTimer: null, codes: null, afterCodes: null};

function setSteps(stage) {
  const idx = {login: 0, setup: 0, mfa: 1, enroll: 1, codes: 2, change: 2}[stage] ?? 0;
  $$("#steps li").forEach((li, i) => {
    li.classList.toggle("on", i === idx); li.classList.toggle("done", i < idx);
    if (i === idx) li.setAttribute("aria-current", "step"); else li.removeAttribute("aria-current");
  });
}
function authAlert(msg, kind) {
  const el = $("#aalert");
  el.hidden = !msg; el.textContent = msg || "";
  el.className = "auth-alert" + (kind === "info" ? " info" : kind === "ok" ? " okk" : "");
}

function showAuth(stage, opt = {}) {
  if (S.es) { S.es.close(); S.es = null; }
  idleStop();
  closeDrawer(true);
  $("#app").hidden = true; $("#auth").hidden = false; $("#rain-full").hidden = false;
  if (!fullRain) fullRain = new Rain($("#rain-full"));
  if (FX.on) fullRain.start(); else fullRain.still();
  if (A.stage !== stage || opt.redecode) decode($("#ltitle"));
  A.stage = stage;
  Object.entries(PANES).forEach(([k, sel]) => { $(sel).hidden = k !== stage; });
  setSteps(stage);
  authAlert(opt.msg || "", opt.kind);
  clearInterval(A.ringTimer);
  if (stage === "login") { const u = $("#luser"); setTimeout(() => (u.value ? $("#lpass") : u).focus(), 30); }
  if (stage === "mfa") { $("#mUser").textContent = A.user || "this account"; mfaMode(false); startRing(); setTimeout(() => $("#mcode").focus(), 30); }
  if (stage === "enroll") loadEnroll();
  if (stage === "change") mountPwForm($("[data-pwform=force]"), true);
  if (stage === "codes") renderCodes();
}

function fieldErr(input, on) { input.setAttribute("aria-invalid", on ? "true" : "false"); }

function lockCountdown(secs, btn) {
  clearInterval(A.lockTimer);
  const end = Date.now() + secs * 1000;
  btn.disabled = true;
  const tick = () => {
    const left = (end - Date.now()) / 1000;
    if (left <= 0) { clearInterval(A.lockTimer); btn.disabled = false; authAlert("You can try again now.", "info"); return; }
    authAlert(`Sign-in is locked after too many attempts. Try again in ${mmss(left)}.`);
  };
  tick(); A.lockTimer = setInterval(tick, 1000);
}

/* --- step 1 */
$("#lpass").addEventListener("keyup", e => { $("#lcaps").hidden = !(e.getModifierState && e.getModifierState("CapsLock")); });
document.addEventListener("click", e => {
  const t = e.target.closest("[data-toggle-pw]"); if (!t) return;
  const i = document.getElementById(t.dataset.togglePw); const show = i.type === "password";
  i.type = show ? "text" : "password"; t.textContent = show ? "hide" : "show";
  t.setAttribute("aria-pressed", String(show)); t.setAttribute("aria-label", show ? "Hide password" : "Show password");
});
$("#pLogin").addEventListener("submit", async e => {
  e.preventDefault();
  const u = $("#luser"), p = $("#lpass"), btn = $("#lbtn");
  fieldErr(u, !u.value.trim()); fieldErr(p, !p.value);
  if (!u.value.trim() || !p.value) { authAlert("Enter your username and password."); (u.value.trim() ? p : u).focus(); return; }
  busy(btn, true, "Checking…"); authAlert("");
  const r = await api("/api/auth/login", {method: "POST", body: {username: u.value, password: p.value}, raw: true}).catch(err => ({status: 0, data: {error: err.message}}));
  busy(btn, false);
  if (r.status === 200) {
    p.value = ""; A.user = u.value.trim().toLowerCase(); store("tgp_user", A.user);
    fieldErr(u, false); fieldErr(p, false);
    showAuth(r.data.stage === "enroll" ? "enroll" : "mfa");
    return;
  }
  p.value = ""; p.focus();
  if (r.status === 429) { lockCountdown(r.data.retry_after || 60, btn); return; }
  if (r.status === 401) { fieldErr(u, true); fieldErr(p, true); }
  authAlert(r.data.error || "Sign-in failed.");
});

/* --- step 2: code */
function startRing() {
  const fg = $("#mring"), ring = fg.closest(".ring"), secs = $("#msecs");
  const tick = () => {
    const left = 30 - (Math.floor(Date.now() / 1000) % 30);
    fg.style.strokeDashoffset = String(97.4 * (1 - left / 30));
    secs.textContent = left; ring.classList.toggle("low", left <= 5);
    $("#mtimer").textContent = `The code changes in ${left} s.`;
  };
  tick(); A.ringTimer = setInterval(tick, 1000);
}
function mfaMode(recovery) {
  $("#mCodeField").hidden = recovery; $("#mRecField").hidden = !recovery;
  $("#mSwitch").textContent = recovery ? "Use the authenticator code" : "I don't have my phone: use a recovery code";
  $("#mcode").required = !recovery; $("#mcode").value = ""; $("#mrec").value = "";
  setTimeout(() => (recovery ? $("#mrec") : $("#mcode")).focus(), 20);
}
$("#mSwitch").addEventListener("click", () => mfaMode($("#mRecField").hidden));
function digitsOnly(input, submitForm) {
  input.addEventListener("input", () => {
    const v = input.value.replace(/\D/g, "").slice(0, 6);
    if (input.value !== v) input.value = v;
    fieldErr(input, false);
    if (v.length === 6 && submitForm) submitForm.requestSubmit();
  });
}
digitsOnly($("#mcode"), $("#pMfa"));
$("#pMfa").addEventListener("submit", async e => {
  e.preventDefault();
  const rec = !$("#mRecField").hidden, inp = rec ? $("#mrec") : $("#mcode"), btn = $("#mbtn");
  const val = inp.value.trim();
  if (rec ? val.replace(/[^A-Za-z0-9]/g, "").length !== 10 : !/^\d{6}$/.test(val)) {
    fieldErr(inp, true); authAlert(rec ? "A recovery code has 10 characters (e.g. ABCDE-FGHJK)." : "The code has 6 digits."); inp.focus(); return;
  }
  busy(btn, true, "Verifying…"); authAlert("");
  const r = await api("/api/auth/mfa", {method: "POST", body: rec ? {recovery_code: val} : {code: val}, raw: true}).catch(err => ({status: 0, data: {error: err.message}}));
  busy(btn, false);
  if (r.status === 200) { onLoggedIn(r.data); return; }
  inp.value = ""; fieldErr(inp, true); inp.focus();
  if (r.status === 429) { showAuth("login"); lockCountdown(r.data.retry_after || 60, $("#lbtn")); return; }
  if (r.data.code === "restart" || r.data.code === "session_expired") { showAuth("login", {msg: r.data.error || "Start signing in again."}); return; }
  const left = r.data.attempts_left;
  authAlert((r.data.error || "Invalid code.") + (left ? ` Attempts left: ${left}.` : ""));
});
document.addEventListener("click", async e => {
  if (!e.target.closest("[data-restart]")) return;
  await api("/api/auth/logout", {method: "POST", raw: true}).catch(() => {});
  showAuth("login");
});

/* --- first sign-in: MFA setup */
async function loadEnroll() {
  $("#eqr").removeAttribute("src"); $("#esecret").textContent = "…"; $("#ecode").value = "";
  try {
    const d = await api("/api/auth/mfa/setup");
    $("#eqr").src = d.qr; $("#esecret").textContent = d.secret;
    setTimeout(() => $("#ecode").focus(), 30);
  } catch (err) { if (err.status === 401) showAuth("login", {msg: "Your session has expired. Start again."}); else authAlert(err.message); }
}
$("#ecopy").addEventListener("click", () => copyText($("#esecret").textContent.replace(/\s/g, ""), "Key"));
digitsOnly($("#ecode"), null);
$("#pEnroll").addEventListener("submit", async e => {
  e.preventDefault();
  const inp = $("#ecode"), btn = $("#ebtn");
  if (!/^\d{6}$/.test(inp.value)) { fieldErr(inp, true); authAlert("Enter the 6-digit code shown in the app."); inp.focus(); return; }
  busy(btn, true, "Activating…"); authAlert("");
  const r = await api("/api/auth/mfa/enroll", {method: "POST", body: {code: inp.value}, raw: true}).catch(err => ({status: 0, data: {error: err.message}}));
  busy(btn, false);
  if (r.status === 200) {
    A.codes = r.data.recovery_codes; A.afterCodes = {...r.data, recovery_codes: null};
    showAuth("codes", {msg: "Authenticator app linked.", kind: "ok"});
    return;
  }
  inp.value = ""; fieldErr(inp, true); inp.focus();
  if (r.data.code === "restart" || r.status === 401 && r.data.code === "session_expired") { showAuth("login", {msg: r.data.error}); return; }
  if (r.status === 429) { showAuth("login"); lockCountdown(r.data.retry_after || 60, $("#lbtn")); return; }
  authAlert((r.data.error || "Invalid code.") + " Make sure your phone sets its time automatically.");
});

/* --- recovery codes */
function codesText(codes) {
  return `tg//proxy recovery codes for ${A.user || S.me || ""}\n${location.host}, generated ${new Date().toLocaleString(LOCALE)}\n` +
    "Each code works once.\n\n" + codes.join("\n") + "\n";
}
function renderCodes() {
  $("#clist").innerHTML = (A.codes || []).map(c => `<li>${esc(c)}</li>`).join("");
  $("#cok").checked = false; $("#cbtn").disabled = true;
}
$("#cok").addEventListener("change", () => { $("#cbtn").disabled = !$("#cok").checked; });
$("#ccopy").addEventListener("click", () => copyText(codesText(A.codes || []), "Codes"));
$("#cdl").addEventListener("click", () => downloadCodes(A.codes || []));
function downloadCodes(codes) {
  const url = URL.createObjectURL(new Blob([codesText(codes)], {type: "text/plain"}));
  const a = document.createElement("a"); a.href = url; a.download = `tgproxy-recovery-codes-${A.user || S.me || "user"}.txt`;
  document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 1000);
}
$("#cbtn").addEventListener("click", () => { A.codes = null; onLoggedIn(A.afterCodes, true); });

/* --- password change form (also used on the Account page) */
function mountPwForm(host, force) {
  const id = force ? "f" : "a";
  host.innerHTML = `
    <div class="field"><label for="pwc${id}">Current password</label>
      <div class="pw"><input id="pwc${id}" type="password" autocomplete="current-password" required maxlength="1024">
      <button type="button" class="pw-toggle" data-toggle-pw="pwc${id}" aria-label="Show password" aria-pressed="false">show</button></div></div>
    <div class="field"><label for="pwn${id}">New password</label>
      <div class="pw"><input id="pwn${id}" type="password" autocomplete="new-password" required maxlength="128" aria-describedby="pwh${id}">
      <button type="button" class="pw-toggle" data-toggle-pw="pwn${id}" aria-label="Show password" aria-pressed="false">show</button></div>
      <div class="meter" id="pwm${id}" data-s="0" aria-hidden="true"><i></i><i></i><i></i><i></i></div>
      <p class="field-note" id="pwh${id}" aria-live="polite">At least 12 characters. A phrase of 4 or 5 words works well.</p></div>
    <div class="field"><label for="pwr${id}">Repeat the new password</label>
      <input id="pwr${id}" type="password" autocomplete="new-password" required maxlength="128" aria-describedby="pwq${id}">
      <p class="field-note" id="pwq${id}" aria-live="polite"></p></div>
    <button class="btn ${force ? "block" : ""}" type="submit" id="pwb${id}">Change password</button>`;
  const cur = $(`#pwc${id}`), nw = $(`#pwn${id}`), rp = $(`#pwr${id}`), hint = $(`#pwh${id}`), m = $(`#pwm${id}`), q = $(`#pwq${id}`);
  const form = host.closest("form");
  const local = v => {
    const len = [...v].length, classes = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter(r => r.test(v)).length;
    return len === 0 ? 0 : len < 12 ? 1 : len < 16 && classes < 3 ? 2 : len < 20 ? 3 : 4;
  };
  nw.addEventListener("input", () => {
    m.dataset.s = String(local(nw.value));
    hint.className = "field-note"; hint.textContent = nw.value.length < 12 ? `At least 12 characters (${[...nw.value].length} so far).` : "Checking…";
    debounce("pwcheck" + id, async () => {
      if ([...nw.value].length < 12) return;
      try {
        const r = await api("/api/account/password-check", {method: "POST", body: {password: nw.value}});
        hint.className = "field-note " + (r.ok ? "good" : "bad");
        hint.textContent = r.ok ? "This password is fine." : r.error;
        if (!r.ok) m.dataset.s = "1";
      } catch (e) { /* the server runs the final check when saving */ }
    }, 350);
  });
  rp.addEventListener("input", () => { q.textContent = rp.value && rp.value !== nw.value ? "The passwords don't match." : ""; q.className = "field-note bad"; });
  form.onsubmit = async e => {
    e.preventDefault();
    const btn = $(`#pwb${id}`);
    [cur, nw, rp].forEach(i => fieldErr(i, false));
    if (!cur.value) { fieldErr(cur, true); cur.focus(); return; }
    if (nw.value !== rp.value) { fieldErr(rp, true); q.textContent = "The passwords don't match."; rp.focus(); return; }
    busy(btn, true, "Saving…");
    const r = await api("/api/account/password", {method: "POST", body: {current: cur.value, new: nw.value}, raw: true}).catch(err => ({status: 0, data: {error: err.message}}));
    busy(btn, false);
    if (r.status === 200) {
      [cur, nw, rp].forEach(i => { i.value = ""; }); m.dataset.s = "0";
      const n = r.data.other_sessions_closed;
      toast("Password changed" + (n ? `, ${plural(n, "other session", "other sessions")} closed` : ""));
      if (force) onLoggedIn(r.data, true); else if (S.view === "account") viewAccount();
      return;
    }
    if (r.status === 429) { toast(r.data.error, true); if (r.data.code === "locked") showAuth("login", {msg: r.data.error}); return; }
    if (r.data.code === "invalid_password") { fieldErr(cur, true); cur.focus(); }
    else { fieldErr(nw, true); nw.focus(); hint.className = "field-note bad"; hint.textContent = r.data.error; }
    if (force) authAlert(r.data.error); else toast(r.data.error || "Password not changed", true);
  };
  setTimeout(() => cur.focus(), 30);
}

/* --- signed in */
function onLoggedIn(d, quiet) {
  if (!d) { bootSession(); return; }
  if (d.recovery_codes && d.recovery_codes.length) { A.codes = d.recovery_codes; A.afterCodes = {...d, recovery_codes: null}; showAuth("codes", {kind: "ok", msg: "Authenticator app linked."}); return; }
  if (d.must_change_password) { showAuth("change"); return; }
  S.me = d.user; S.idleSecs = d.idle_timeout || 1800;
  boot();
  if (quiet) return;
  const prev = d.previous_login || {}, failed = d.failed_since_last_login || 0;
  if (d.used_recovery_code) toast(`You used a recovery code: ${d.recovery_left} left. Generate new ones from Account if you're running low.`, d.recovery_left < 3);
  if (failed) toast(`Warning: ${plural(failed, "failed attempt", "failed attempts")} on your account since your last sign-in.`, true);
  else if (prev.at) toast(`Previous sign-in: ${dfmt(prev.at)} from ${prev.ip || "an unknown IP"}.`);
}

/* ============================================================ CONSOLE */
async function bootSession() {
  let s;
  try { s = await api("/api/auth/session"); }
  catch (e) { showAuth("login", {msg: e.message}); return; }
  A.user = store("tgp_user") || "";
  if (s.setup_required) { showAuth("setup"); return; }
  if (!s.stage) { $("#luser").value = A.user; showAuth("login"); return; }
  A.user = s.user || A.user;
  if (s.stage === "mfa") { showAuth("mfa"); return; }
  if (s.stage === "enroll") { showAuth("enroll"); return; }
  if (s.must_change_password) { showAuth("change"); return; }
  S.me = s.user; S.idleSecs = s.idle_timeout || 1800;
  boot();
}

async function boot() {
  $("#auth").hidden = true; $("#rain-full").hidden = true; if (fullRain) fullRain.stop();
  $("#app").hidden = false;
  $("#whoName").textContent = S.me || "";
  $("#ver").textContent = "";
  try { const s = await api("/api/auth/session"); $("#ver").textContent = "version " + s.version; } catch (e) { return; }
  idleStart();
  await loadBots().catch(() => {});
  loadPendingBadge();
  connectLive();
  route();
}
async function loadBots() {
  S.bots = await api("/api/bots", {background: true});
  const saved = Number(store("tgp_bot"));
  S.bot = S.bots.some(b => b.id === S.bot) ? S.bot : (S.bots.some(b => b.id === saved) ? saved : (S.bots[0] || {}).id || null);
  $("#bot").innerHTML = S.bots.map(b => `<option value="${b.id}">@${esc(b.username || b.id)}</option>`).join("") || `<option value="">no bots</option>`;
  if (S.bot) $("#bot").value = S.bot;
}
async function loadPendingBadge() {
  try { S.pendingBots = await api("/api/pending-bots", {background: true}); } catch (e) { return; }
  const n = S.pendingBots.length; $("#pendbadge").hidden = !n; $("#pendbadge").textContent = n;
}
$("#bot").addEventListener("change", () => { S.bot = Number($("#bot").value); store("tgp_bot", S.bot); S.chat = null; location.hash = "#/" + S.view; route(); });
$("#logout").addEventListener("click", async () => {
  await api("/api/auth/logout", {method: "POST", raw: true}).catch(() => {});
  S.me = null; showAuth("login", {msg: "You have signed out.", kind: "info"});
});

function connectLive() {
  if (S.es) S.es.close();
  const es = new EventSource("/api/stream");
  S.es = es;
  const set = on => { $("#live").classList.toggle("on", on); $("#live span").textContent = on ? "live" : "reconnecting…"; };
  es.addEventListener("hello", () => { const was = S.wasOn; set(true); S.wasOn = true; if (was === false) route(); });
  es.onerror = async () => {
    set(false); if (S.wasOn) S.wasOn = false;
    // the error may be an expired session: an event stream never sees the 401 itself
    const s = await api("/api/auth/session", {raw: true}).catch(() => null);
    if (s && s.status === 200 && !s.data.authenticated) { es.close(); showAuth("login", {msg: "Your session has expired. Sign in again.", kind: "info"}); }
  };
  es.addEventListener("logout", () => { es.close(); showAuth("login", {msg: "Your session was closed.", kind: "info"}); });
  es.addEventListener("call", e => onCall(JSON.parse(e.data)));
  es.addEventListener("delivered", e => onDelivered(JSON.parse(e.data)));
  es.addEventListener("filter", e => {
    const d = JSON.parse(e.data); if (S.view === "bots") debounce("rb", () => renderBots(true), 300);
    if (d.bot_id === S.bot) { debounce("chats", loadChats, 200); debounce("ov", loadOverview, 300); }
  });
  es.addEventListener("bots", async () => { const had = S.bot; await loadBots().catch(() => {}); if (S.view === "bots") renderBots(true); else if (S.bot !== had) route(); });
  es.addEventListener("pending", () => { loadPendingBadge(); if (S.view === "bots") debounce("rb", () => renderBots(true), 300); });
}
function debounce(key, fn, ms) { clearTimeout(S.timers[key]); S.timers[key] = setTimeout(fn, ms); }

/* ------------------------------------------------------------ inactivity */
const IDLE = {last: Date.now(), lastPing: Date.now(), timer: null, warned: false};
function noteActivity(fromRequest) {
  IDLE.last = Date.now();
  if (fromRequest) IDLE.lastPing = Date.now();
  if (IDLE.warned) { IDLE.warned = false; $("#idle").hidden = true; }
}
["pointerdown", "keydown", "wheel", "touchstart"].forEach(ev => document.addEventListener(ev, () => {
  if ($("#app").hidden || IDLE.warned) return;
  IDLE.last = Date.now();
  // activity on the page keeps the server session alive too: at most one ping every 2 minutes
  if (Date.now() - IDLE.lastPing > 120000) { IDLE.lastPing = Date.now(); api("/api/account").catch(() => {}); }
}, {passive: true}));
function idleStart() {
  idleStop(); IDLE.last = Date.now(); IDLE.lastPing = Date.now();
  IDLE.timer = setInterval(() => {
    const left = S.idleSecs - (Date.now() - IDLE.last) / 1000;
    if (left <= 0) { idleStop(); api("/api/auth/logout", {method: "POST", raw: true}).catch(() => {}); showAuth("login", {msg: "You were signed out after a period of inactivity.", kind: "info"}); return; }
    if (left <= 60) {
      if (!IDLE.warned) { IDLE.warned = true; $("#idle").hidden = false; $("#idleStay").focus(); }
      $("#idleS").textContent = mmss(left);
    }
  }, 1000);
}
function idleStop() { clearInterval(IDLE.timer); IDLE.warned = false; $("#idle").hidden = true; }
$("#idleStay").addEventListener("click", async () => { try { await api("/api/account"); noteActivity(true); } catch (e) { /* handled by api() */ } });
$("#idleOut").addEventListener("click", () => $("#logout").click());

/* ------------------------------------------------------------ navigation */
window.addEventListener("hashchange", route);
function route() {
  if ($("#app").hidden) return;
  const [v, arg] = location.hash.replace(/^#\/?/, "").split("/");
  S.view = VIEWS.includes(v) ? v : "overview";
  if (S.view === "chats") S.chat = arg && /^-?\d+$/.test(arg) ? Number(arg) : null;
  $$(".rail > a").forEach(a => { const on = a.dataset.v === S.view; a.classList.toggle("on", on); if (on) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current"); });
  if (heroRain) { heroRain.destroy(); heroRain = null; }
  if (!S.bot && (S.view === "chats" || S.view === "log")) { location.hash = "#/bots"; return; }
  ({overview: viewOverview, chats: viewChat, log: viewLog, bots: viewBots, account: viewAccount})[S.view]();
}

/* ------------------------------------------------------------ live events */
function onCall(c) {
  if (!S.bot || c.bot_id !== S.bot) return;
  if (S.view === "overview") { pulse(c); debounce("ov", loadOverview, 700); }
  if (S.view === "log" && matchLog(c)) prependLog(c);
  if (c.chat_id != null && S.view === "chats") debounce("chats", loadChats, 400);
  if (c.chat_id != null && S.view === "bots" && (c.kind === "update" || c.kind === "blocked")) debounce("rb", () => renderBots(true), 600);
  if (S.view === "chats" && c.chat_id === S.chat && c.kind !== "deliver" && !S.tl.some(x => x.id === c.id)) {
    S.tl.push(c);
    const box = $("#tl"); if (!box) return;
    const atBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 80;
    box.insertAdjacentHTML("beforeend", tlItem(c, S.tl[S.tl.length - 2]));
    if (atBottom) box.scrollTop = box.scrollHeight;
  }
}
function onDelivered(d) {
  if (d.bot_id !== S.bot) return;
  for (const it of S.tl) if (it.kind === "update" && d.update_ids.includes(it.update_id)) {
    it.delivered_at = d.ts;
    const el = $(`[data-cid="${it.id}"] .dstate`); if (el) el.outerHTML = deliveryState(it);
  }
}

/* ------------------------------------------------------------ route glyph */
function lane(c) {
  const k = KIND[c.kind] || {from: 0, to: 1, col: "muted"};
  const col = c.ok === false ? "mag" : k.col;
  const X = [5, 40, 75], x1 = X[k.from], x2 = X[k.to], dir = x2 > x1 ? 1 : -1;
  const cross = c.kind === "blocked" ? `<path d="M${x2 + 6} 3 L${x2 + 12} 11 M${x2 + 12} 3 L${x2 + 6} 11" />` : "";
  return `<svg class="lane c-${col}" viewBox="0 0 80 14" width="80" height="14" role="img" aria-label="${esc(k.label || c.kind)}">
    <g class="nodes"><circle cx="5" cy="7" r="2.4"/><circle cx="40" cy="7" r="2.4"/><circle cx="75" cy="7" r="2.4"/></g>
    <line x1="${x1}" y1="7" x2="${x2 - dir * 4}" y2="7"/><path d="M${x2 - dir * 7} 3 L${x2 - dir * 2} 7 L${x2 - dir * 7} 11"/>${cross}</svg>`;
}
function pulse(c) {
  if (!FX.on) return;
  const segM = $("#segM"), segT = $("#segT"); if (!segM) return;
  const col = c.ok === false ? "mag" : (KIND[c.kind] || {}).col || "phos";
  const shot = (seg, rev, delay = 0) => setTimeout(() => {
    const p = document.createElement("i"); p.className = `pk c-${col}` + (rev ? " r" : "");
    seg.append(p); p.addEventListener("animationend", () => p.remove());
  }, delay);
  switch (c.kind) {
    case "out": shot(segM, false); shot(segT, false, 700); break;
    case "local": shot(segM, false); break;
    case "update": case "blocked": shot(segT, true); break;
    case "deliver": shot(segM, true); break;
    case "ui": shot(segT, false); break;
  }
}

/* ------------------------------------------------------------ OVERVIEW */
function viewOverview() {
  $("#view").innerHTML = `
    <section class="hero hud" aria-label="Link status">
      <canvas id="heroRain" aria-hidden="true"></canvas>
      <div class="hero-in">
        <div class="hero-title"><b id="hbot">link</b><span id="hmode"></span></div>
        <div class="link">
          <div class="node n-m"><div class="nh"><b>Machine</b><i class="dot" id="dm"></i></div><div class="nd" id="nm">—</div></div>
          <div class="seg m" id="segM"><em>Bot API</em></div>
          <div class="node n-p"><div class="nh"><b>Proxy</b><i class="dot ok"></i></div><div class="nd" id="np">—</div></div>
          <div class="seg t" id="segT"><em>HTTPS</em></div>
          <div class="node n-t"><div class="nh"><b>Telegram</b><i class="dot" id="dt"></i></div><div class="nd" id="nt">—</div></div>
        </div>
      </div>
    </section>
    <div class="grid2">
      <section class="panel hud">
        <h2 class="h">Address for the software</h2>
        <p class="muted m0">In the machine software's settings, replace <b>https://api.telegram.org</b> with:</p>
        <div class="endpoint"><code>${esc(ORIGIN)}</code><button class="btn ghost sm" data-copy="${esc(ORIGIN)}">Copy</button></div>
        <div class="example">Calls become <span class="c-phos">${esc(ORIGIN)}</span>/bot<b>TOKEN</b>/sendMessage, with the same token and parameters. The response is exactly what Telegram returns.</div>
      </section>
      <section class="panel hud" id="filterBox"><h2 class="h">Authorized chats</h2><div class="muted">loading…</div></section>
    </div>
    <section class="panel hud mb">
      <h2 class="h">Traffic in the last 24 hours</h2>
      <div class="legend"><span><i class="lg-m"></i>from the machine</span><span><i class="lg-t"></i>from Telegram</span><span><i class="lg-e"></i>errors</span></div>
      <div class="chart" id="chart" role="img" aria-label="Hourly traffic chart"></div><div class="hours" id="hours" aria-hidden="true"></div>
      <p class="statline" id="statline"></p>
    </section>
    <section class="panel hud"><h2 class="h">Recent errors</h2><div id="errs"></div></section>`;
  heroRain = new Rain($("#heroRain")); heroRain.start();
  if (!S.bot) {
    $("#nm").textContent = "Waiting for the first contact.";
    $("#np").textContent = "No bot configured.";
    $("#filterBox").innerHTML = `<h2 class="h">First step</h2><p class="muted m0">Add your bot by pasting its token, then authorize the chats allowed to send commands to the machine.</p><a class="btn mt" href="#/bots">Add a bot</a>`;
    $("#errs").innerHTML = `<div class="empty">No errors.</div>`;
    return;
  }
  loadOverview(true);
}
async function loadOverview(first) {
  if (S.view !== "overview" || !S.bot) return;
  let o; try { o = await api(`/api/bots/${S.bot}/overview`, {background: !first}); } catch (e) { return; }
  S.ov = o;
  const now = Date.now() / 1000;
  $("#hbot").textContent = "@" + (o.bot.username || o.bot.id);
  $("#hmode").textContent = o.auto_receive ? `receiving: ${o.mode === "webhook" ? "webhook from Telegram" : "long polling to Telegram"}` : "forwarding only (AUTO_RECEIVE=false)";
  const m = o.machine;
  $("#dm").className = "dot " + (!m.last_ts ? "" : now - m.last_ts < 120 ? "ok" : "idle");
  $("#nm").innerHTML = m.last_ts
    ? `last call <strong>${relSpan(m.last_ts)}</strong><br>from <strong>${esc(m.ip)}</strong><br>${plural(o.stats.machine, "call", "calls")} in 24 h`
    : "No calls yet.<br>Set the address in the software.";
  $("#np").innerHTML = `queue for the machine: <strong>${o.pending}</strong> ${o.pending === 1 ? "update" : "updates"}<br>delivery: <strong>${o.client_webhook ? "webhook" : "getUpdates"}</strong>`
    + (o.client_webhook ? `<br><span title="${esc(o.client_webhook)}">${esc(o.client_webhook.replace(/^https?:\/\//, "").slice(0, 34))}</span>` : "")
    + (o.webhook_error ? `<br><span class="bad">${esc(o.webhook_error)}</span>` : "")
    + `<br>${plural(o.stats.deliver, "delivery", "deliveries")} in 24 h`;
  const t = o.telegram, tErr = t.last_error_ts && t.last_error_ts > (t.last_ok || 0);
  $("#dt").className = "dot " + (tErr ? "err" : t.last_ok ? "ok" : "");
  $("#nt").innerHTML = (t.last_ok ? `last contact <strong>${relSpan(t.last_ok)}</strong>` : "no contact yet")
    + (o.stats.avg_ms ? `<br>average response <strong>${o.stats.avg_ms} ms</strong>` : "")
    + (tErr ? `<br><span class="bad">${esc(t.last_error)}</span>` : `<br>${plural(o.stats.telegram, "update", "updates")} in 24 h`);

  const f = o.filter;
  $("#filterBox").innerHTML = `<h2 class="h">Authorized chats</h2>` + (f.active
    ? `<p class="muted m0">Only these chats can send commands to the machine. Others are blocked and logged.</p>
       <div class="chiplist">${f.chats.map(c => `<span class="chip"><a href="#/chats/${c.chat_id}">${esc(c.label || c.title || c.chat_id)}</a><span class="muted">${c.chat_id}</span><button data-revoke="${c.chat_id}" aria-label="Revoke ${esc(c.label || c.title || c.chat_id)}" title="Revoke">✕</button></span>`).join("")}</div>`
    : o.filter_open_default
      ? `<p class="notice bad">No authorized chats: <b>any</b> Telegram user who writes to the bot reaches the machine (CHAT_FILTER_DEFAULT=open).</p>`
      : `<p class="notice">No authorized chats: the machine receives no commands. Open a chat in <a href="#/chats">Chats</a> and choose <b class="c-phos">Authorize</b>.</p>`)
    + (o.stats.blocked ? `<p class="c-mag mt">${plural(o.stats.blocked, "update", "updates")} blocked in the last 24 hours.</p>` : "");

  const max = Math.max(1, ...o.hourly.map(h => h.machine + h.telegram));
  $("#chart").innerHTML = o.hourly.map(h => {
    const d = new Date(h.t * 1000), lbl = `${pad(d.getHours())}:00, ${h.machine} from the machine, ${h.telegram} from Telegram, ${plural(h.errors, "error", "errors")}`;
    return `<div class="bar" title="${esc(lbl)}"><i class="bm"></i><i class="be"></i><i class="bt"></i></div>`;
  }).join("");
  $$("#chart .bar").forEach((el, i) => {
    const h = o.hourly[i], ok = Math.max(0, h.machine - h.errors);
    el.children[0].style.height = (ok / max * 100) + "%";
    el.children[1].style.height = (Math.min(h.errors, h.machine + h.telegram) / max * 100) + "%";
    el.children[2].style.height = (h.telegram / max * 100) + "%";
  });
  $("#hours").innerHTML = o.hourly.map((h, i) => `<span>${i % 6 === 0 ? pad(new Date(h.t * 1000).getHours()) + ":00" : ""}</span>`).join("");
  const s = o.stats;
  const n = (v, one, many, cls) => `<b${cls ? ` class="${cls}"` : ""}>${v}</b> ${v === 1 ? one : many}`;
  $("#statline").innerHTML = `${n(s.machine, "call", "calls", "c-amber")} from the machine, ${n(s.telegram, "update", "updates", "c-cyan")} from Telegram, ${n(s.deliver, "delivery", "deliveries")} to the machine`
    + (s.blocked ? `, ${n(s.blocked, "blocked", "blocked", "c-mag")}` : "") + (s.ui ? `, ${n(s.ui, "message", "messages", "c-phos")} from the console` : "")
    + `. ${s.errors ? `<b class="c-mag">${plural(s.errors, "error", "errors")}</b>.` : "No errors."}`;
  $("#errs").innerHTML = o.recent_errors.length
    ? `<div class="tablewrap"><table class="log"><tbody>${o.recent_errors.map(c => logRow(c)).join("")}</tbody></table></div>`
    : `<div class="empty">No errors logged.</div>`;
  const blk = o.stats.blocked; $("#blkbadge").hidden = !blk; $("#blkbadge").textContent = blk;
}

/* ------------------------------------------------------------ LOG */
function viewLog() {
  const methods = (S.ov && S.ov.methods) || [];
  $("#view").innerHTML = `
    <div class="logbar panel hud">
      <input type="search" id="fq" placeholder="Search text, method, person, chat…" value="${esc(S.f.q)}" aria-label="Search the log" maxlength="200">
      <select id="fk" aria-label="Traffic type">${KIND_FILTERS.map(([v, l]) => `<option value="${v}" ${S.f.kind === v ? "selected" : ""}>${l}</option>`).join("")}</select>
      <select id="fm" aria-label="Method"><option value="">All methods</option>${methods.map(m => `<option ${S.f.method === m ? "selected" : ""}>${esc(m)}</option>`).join("")}</select>
      <input id="fc" placeholder="chat_id" inputmode="numeric" size="14" value="${esc(S.f.chat)}" aria-label="Filter by chat_id">
      <span class="count" id="fcount" role="status"></span>
    </div>
    <div class="panel hud"><div class="tablewrap">
      <table class="log"><caption class="sr">Call log</caption><thead><tr><th scope="col">time</th><th scope="col">route</th><th scope="col">method</th><th scope="col" class="c">chat</th><th scope="col">content</th><th scope="col" class="r">result</th><th scope="col" class="d">ms</th></tr></thead>
      <tbody id="logrows"><tr><td colspan="7" class="empty">loading…</td></tr></tbody></table></div>
      <button class="btn ghost sm more" id="more" hidden>Load older entries</button>
    </div>`;
  const reload = () => { S.f = {q: $("#fq").value.trim(), kind: $("#fk").value, method: $("#fm").value, chat: $("#fc").value.trim()}; loadLog(); };
  $("#fq").addEventListener("input", () => debounce("fq", reload, 250));
  $("#fc").addEventListener("input", () => debounce("fq", reload, 300));
  $("#fk").addEventListener("change", reload); $("#fm").addEventListener("change", reload);
  $("#more").addEventListener("click", () => loadLog(true));
  if (!S.ov) api(`/api/bots/${S.bot}/overview`, {background: true}).then(o => { S.ov = o; if (S.view === "log" && !$("#fm").value) $("#fm").innerHTML = `<option value="">All methods</option>` + o.methods.map(m => `<option>${esc(m)}</option>`).join(""); }).catch(() => {});
  loadLog();
}
function logQuery(before) {
  const p = new URLSearchParams({limit: 150});
  if (S.f.q) p.set("q", S.f.q); if (S.f.kind) p.set("kind", S.f.kind); if (S.f.method) p.set("method", S.f.method);
  if (/^-?\d+$/.test(S.f.chat)) p.set("chat_id", S.f.chat);
  if (before) p.set("before_id", before);
  return p;
}
function countLabel() { return S.log.length + (S.logMore ? "+" : "") + (S.log.length === 1 ? " entry" : " entries"); }
async function loadLog(more) {
  const before = more && S.log.length ? S.log[S.log.length - 1].id : 0;
  let rows; try { rows = await api(`/api/bots/${S.bot}/calls?` + logQuery(before)); } catch (e) { toast(e.message, true); return; }
  S.log = more ? S.log.concat(rows) : rows;
  S.logMore = rows.length === 150;
  const tb = $("#logrows"); if (!tb) return;
  if (more) tb.insertAdjacentHTML("beforeend", rows.map(c => logRow(c)).join(""));
  else tb.innerHTML = rows.length ? rows.map(c => logRow(c)).join("") : `<tr><td colspan="7" class="empty">No entries match these filters.</td></tr>`;
  $("#more").hidden = !S.logMore;
  $("#fcount").textContent = countLabel();
}
function matchLog(c) {
  const f = S.f;
  if (f.method && f.method.toLowerCase() !== c.method.toLowerCase()) return false;
  if (/^-?\d+$/.test(f.chat) && String(c.chat_id) !== f.chat) return false;
  const k = f.kind;
  if (k === "machine" && !["out", "local"].includes(c.kind)) return false;
  if (k === "telegram" && c.kind !== "update") return false;
  if (["deliver", "blocked", "ui"].includes(k) && c.kind !== k) return false;
  if (k === "errors" && c.ok) return false;
  if (f.q) { const h = [c.summary, c.method, c.actor, c.error, c.chat_title, c.source, c.chat_id].join(" ").toLowerCase(); if (!h.includes(f.q.toLowerCase())) return false; }
  return true;
}
function prependLog(c) {
  const tb = $("#logrows"); if (!tb) return;
  if (!S.log.length) tb.innerHTML = "";
  S.log.unshift(c);
  tb.insertAdjacentHTML("afterbegin", logRow(c, true));
  $("#fcount").textContent = countLabel();
}
function statusCell(c) {
  if (c.kind === "blocked") return `<span class="st-err" title="chat not authorized">blocked</span>`;
  if (!c.ok) return `<span class="st-err" title="${esc(c.error)}">${esc(c.status || "error")}</span>`;
  return `<span class="st-ok">${esc(c.status || "ok")}</span>`;
}
function logRow(c, isNew) {
  const chat = c.chat_id != null ? (c.chat_title ? `${esc(c.chat_title)} <span class="muted">${esc(c.chat_id)}</span>` : esc(c.chat_id)) : "";
  const text = c.summary || c.error || "";
  return `<tr class="row${isNew ? " new" : ""}" data-open="${Number(c.id)}" tabindex="0">
    <td class="t">${tfmt(c.ts)}</td><td>${lane(c)}</td><td class="m">${esc(c.method)}</td><td class="c">${chat}</td>
    <td class="s" title="${esc(text)}">${c.actor ? `<span class="c-cyan">${esc(c.actor)}:</span> ` : ""}${esc(text)}${!c.ok && c.error && c.summary ? `  <span class="c-mag">${esc(c.error)}</span>` : ""}</td>
    <td class="r">${statusCell(c)}</td><td class="d">${esc(c.duration_ms || "")}</td></tr>`;
}

/* ------------------------------------------------------------ CHATS */
function viewChat() {
  $("#view").innerHTML = `
    <div class="chatview" data-pane="${S.chat != null ? "conv" : "list"}">
      <aside class="chatlist panel hud" aria-label="Chat list">
        <input type="search" id="chatq" placeholder="Search name or chat_id" value="${esc(S.chatQ)}" aria-label="Search chats">
        <div class="chatitems" id="chatitems"><div class="empty">loading…</div></div>
      </aside>
      <section class="conv panel hud" id="conv" aria-label="Conversation"></section>
    </div>`;
  $("#chatq").addEventListener("input", () => { S.chatQ = $("#chatq").value; renderChats(); });
  renderConvShell();
  loadChats(true);
}
async function loadChats(first) {
  if (!S.bot) return;
  let d; try { d = await api(`/api/bots/${S.bot}/chats`, {background: first !== true}); } catch (e) { return; }
  S.chats = d.chats; S.filterActive = d.filter_active; S.filterOpen = d.filter_open_default;
  if (S.view === "chats") { renderChats(); renderConvHead(); }
}
function renderChats() {
  const box = $("#chatitems"); if (!box) return;
  const q = S.chatQ.trim().toLowerCase();
  const list = S.chats.filter(c => !q || (c.title || "").toLowerCase().includes(q) || (c.label || "").toLowerCase().includes(q) || String(c.chat_id).includes(q) || (c.username || "").toLowerCase().includes(q));
  box.innerHTML = list.length ? list.map(c => `
    <button class="ci${c.chat_id === S.chat ? " on" : ""}" data-chat="${Number(c.chat_id)}">
      <div class="r1"><b>${esc(c.label || c.title || c.chat_id)}</b><span>${c.last_ts ? tfmt(c.last_ts) : ""}</span></div>
      <div class="r2">${c.never ? "hasn't written yet" : (c.last_kind === "out" || c.last_kind === "ui" ? '<span class="c-amber">↪ </span>' : "") + esc(c.last_summary || "—")}</div>
      <div class="r3">${esc(c.chat_id)}${c.type ? " " + esc(c.type) : ""}${c.allowed ? '<span class="tag c-phos">authorized</span>' : ""}${c.blocked ? '<span class="tag c-mag">blocked</span>' : ""}</div>
    </button>`).join("") : `<div class="empty">${S.chats.length ? "No chats found." : "No chats yet. Send the bot a message from Telegram."}</div>`;
}
function renderConvShell() {
  const conv = $("#conv"); if (!conv) return;
  if (S.chat == null) { conv.innerHTML = `<div class="empty">Choose a chat to see the exchange between Telegram and the machine.</div>`; return; }
  conv.innerHTML = `<header class="convh" id="convh"></header><div class="tl" id="tl" aria-live="polite"><div class="empty">loading…</div></div>
    <form class="composer" id="composer"><textarea id="ctext" placeholder="Write to this chat as the bot (Enter to send, Shift+Enter for a new line)" aria-label="Message to send as the bot" maxlength="4096"></textarea><button class="btn" id="csend">Send as bot</button></form>`;
  $("#composer").addEventListener("submit", sendMsg);
  $("#ctext").addEventListener("keydown", e => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); $("#composer").requestSubmit(); } });
  renderConvHead();
  loadTimeline();
}
function renderConvHead() {
  const h = $("#convh"); if (!h || S.chat == null) return;
  const c = S.chats.find(x => x.chat_id === S.chat) || {chat_id: S.chat};
  let auth;
  if (c.allowed) auth = `<span class="tag c-phos">authorized</span><button class="btn warn sm" data-allow="0">Revoke</button>`;
  else if (!S.filterActive && S.filterOpen) auth = `<span class="muted">no filter</span><button class="btn ghost sm" data-allow="1" title="Other chats will be blocked">Allow only chosen chats</button>`;
  else auth = `<span class="tag c-mag">blocked</span><button class="btn sm" data-allow="1">Authorize</button>`;
  h.innerHTML = `<button class="btn ghost sm back" data-back>← Chats</button>
    <span class="ttl">${esc(c.label || c.title || c.chat_id)}</span>${c.label && c.title ? `<span class="muted">${esc(c.title)}</span>` : ""}
    <span class="meta">chat_id <b class="c-text">${esc(c.chat_id)}</b><button class="copy" data-copy="${esc(c.chat_id)}" aria-label="Copy chat_id">copy</button>${c.type ? esc(c.type) : ""}${c.username ? " @" + esc(c.username) : ""}</span>
    <span class="auth">${auth}</span>`;
}
async function loadTimeline(older) {
  const before = older && S.tl.length ? S.tl[0].id : 0;
  const p = new URLSearchParams({chat_id: S.chat, timeline: 1, limit: 200});
  if (before) p.set("before_id", before);
  let rows; try { rows = await api(`/api/bots/${S.bot}/calls?` + p); } catch (e) { return; }
  rows.reverse();
  S.tl = older ? rows.concat(S.tl) : rows;
  S.tlMore = rows.length === 200;
  const box = $("#tl"); if (!box) return;
  const prevH = box.scrollHeight;
  box.innerHTML = (S.tlMore ? `<button class="btn ghost sm loadold" data-older>Load older messages</button>` : "")
    + (S.tl.length ? S.tl.map((c, i) => tlItem(c, S.tl[i - 1])).join("") : `<div class="empty">No exchanges logged in this chat.</div>`);
  box.scrollTop = older ? box.scrollHeight - prevH : box.scrollHeight;
}
const isMsgIn = c => (c.kind === "update" || c.kind === "blocked") && /message|channel_post|callback_query/.test(c.method);
const isMsgOut = c => (c.kind === "out" || c.kind === "ui") && /^(send|edit|forward|copy)/i.test(c.method) && !/^sendchataction$/i.test(c.method);
function deliveryState(c) {
  if (c.kind === "blocked") return `<span class="dstate dbad">✕ blocked: chat not authorized</span>`;
  if (c.delivered_at) return `<span class="dstate dok" title="${tfmt(c.delivered_at, true)}">✓ delivered to the machine after ${Math.max(0, c.delivered_at - c.ts).toFixed(1)} s</span>`;
  return `<span class="dstate dwait">… waiting for the machine</span>`;
}
function tlItem(c, prev) {
  const day = new Date(c.ts * 1000).toDateString();
  const sep = !prev || new Date(prev.ts * 1000).toDateString() !== day
    ? `<div class="daysep">${new Date(c.ts * 1000).toLocaleDateString(LOCALE, {weekday: "long", day: "numeric", month: "long"})}</div>` : "";
  const id = Number(c.id);
  if (isMsgIn(c)) {
    return sep + `<div class="bub in${c.kind === "blocked" ? " blk" : ""}" data-open="${id}" data-cid="${id}" tabindex="0">
      <div class="who">${esc(c.actor || "user")}${c.method !== "message" ? ` <span class="muted">${esc(c.method)}</span>` : ""}</div><div class="txt">${esc(c.summary)}</div>
      <div class="foot"><span>${tfmt(c.ts)}</span>${deliveryState(c)}</div></div>`;
  }
  if (isMsgOut(c)) {
    const who = c.kind === "ui" ? esc(c.source || "console") : (c.source === "webhook reply" ? "machine, webhook reply" : "machine");
    return sep + `<div class="bub out${c.kind === "ui" ? " ui" : ""}${c.ok ? "" : " fail"}" data-open="${id}" tabindex="0">
      <div class="who">${who} <span class="muted">${esc(c.method)}</span></div><div class="txt">${esc(c.summary || "(empty)")}</div>
      <div class="foot"><span>${tfmt(c.ts)}</span>${c.duration_ms ? `<span>${esc(c.duration_ms)} ms</span>` : ""}${c.ok ? `<span class="dok">✓ accepted by Telegram</span>` : `<span class="dbad">✕ ${esc(c.error || "error " + c.status)}</span>`}</div></div>`;
  }
  return sep + `<div class="sys${c.ok ? "" : " fail"}" data-open="${id}" tabindex="0" title="${esc(c.error || "")}">${tfmt(c.ts)}  ${esc(c.method)}${c.summary ? "  " + esc(c.summary) : ""}${c.ok ? "" : "  ✕ " + esc(c.error || c.status)}</div>`;
}
async function sendMsg(e) {
  e.preventDefault();
  const text = $("#ctext").value.trim(); if (!text) { $("#ctext").focus(); return; }
  const btn = $("#csend"); busy(btn, true, "Sending…");
  try {
    const r = await api(`/api/bots/${S.bot}/chats/${S.chat}/send`, {method: "POST", body: {text}});
    if (!r.ok) throw new Error(r.description || "sending failed");
    $("#ctext").value = ""; toast("Message sent");
  } catch (err) { toast("Message not sent: " + err.message, true); }
  busy(btn, false); $("#ctext").focus();
}
async function setAllowed(allowed) {
  try {
    await api(`/api/bots/${S.bot}/chats/${S.chat}/allowed`, {method: "PUT", body: {allowed}});
    toast(allowed ? "Chat authorized: its commands now reach the machine" : "Authorization revoked");
    loadChats(true);
  } catch (err) { toast(err.message, true); }
}

/* ------------------------------------------------------------ BOTS */
function viewBots() {
  $("#view").innerHTML = `
    <section class="panel hud mb">
      <h2 class="h">Add a bot</h2>
      <form class="addbot" id="addbot">
        <div class="pw addbot-in"><input id="newtok" type="password" autocomplete="off" spellcheck="false" placeholder="Bot token, e.g. 123456789:AAH…" aria-label="Bot token" aria-describedby="tokhint">
        <button type="button" class="pw-toggle" data-toggle-pw="newtok" aria-label="Show token" aria-pressed="false">show</button></div>
        <button class="btn" id="addbtn">Add</button>
      </form>
      <p class="hint" id="tokhint">Get the token in Telegram from @BotFather with the /mybots command. The proxy checks it with Telegram, stores it encrypted, and starts receiving the bot's messages.</p>
    </section>
    <section class="panel hud mb" id="pendbox" hidden></section>
    <div id="botcards"><div class="empty">loading…</div></div>`;
  $("#addbot").addEventListener("submit", addBot);
  renderBots();
}
async function addBot(e) {
  e.preventDefault();
  const inp = $("#newtok"), token = inp.value.trim();
  if (!/^\d+:[A-Za-z0-9_-]{30,}$/.test(token)) { fieldErr(inp, true); toast("A token looks like 123456789:AAH… (number, colon, code).", true); inp.focus(); return; }
  fieldErr(inp, false);
  const btn = $("#addbtn"); busy(btn, true, "Checking…");
  try {
    const b = await api("/api/bots", {method: "POST", body: {token}});
    inp.value = "";
    toast(b.already ? `@${b.username} was already configured` : `@${b.username} added. Now authorize its chats.`);
    S.bot = b.id; store("tgp_bot", b.id);
    await loadBots(); await renderBots();
    const card = $(`#bot-${b.id}`); if (card) card.scrollIntoView({behavior: FX.on ? "smooth" : "auto", block: "start"});
  } catch (err) { fieldErr(inp, true); toast(err.message, true); }
  busy(btn, false);
}
async function renderBots(live) {
  if (live) { const a = document.activeElement; if (a && $("#view").contains(a) && a.matches("input")) { debounce("rb", () => renderBots(true), 2500); return; } }
  let bots, pend;
  try { [bots, pend] = await Promise.all([api("/api/bots", {background: !!live}), api("/api/pending-bots", {background: !!live})]); } catch (e) { return; }
  S.pendingBots = pend; $("#pendbadge").hidden = !pend.length; $("#pendbadge").textContent = pend.length;
  const pb = $("#pendbox"); if (!pb || S.view !== "bots") return;
  pb.hidden = !pend.length;
  pb.innerHTML = `<h2 class="h">Awaiting approval</h2>
    <p class="hint m0">Some software called the proxy with the token of a bot that isn't configured yet. Approve it only if you recognize the machine and its IP address.</p>`
    + pend.map(p => `<div class="pend"><b class="c-amber">bot ${esc(p.bot_id)}</b><span class="muted">from ${esc(p.ip)}, ${plural(p.count, "call", "calls")}, last one ${relSpan(p.last)}</span>
      <span class="acts"><button class="btn sm" data-approve="${Number(p.bot_id)}">Approve</button><button class="btn ghost sm" data-dismiss="${Number(p.bot_id)}">Dismiss</button></span></div>`).join("");
  const box = $("#botcards");
  if (!bots.length) {
    box.innerHTML = `<section class="panel hud"><div class="empty">No bots configured.<br>Paste a token above, or start the machine software pointed at the proxy and approve it when it shows up.</div></section>`;
    return;
  }
  const chatsBy = await Promise.all(bots.map(b => api(`/api/bots/${b.id}/chats`, {background: true}).catch(() => ({chats: []}))));
  box.innerHTML = bots.map((b, i) => botCard(b, chatsBy[i].chats)).join("");
}
function botCard(b, chats) {
  const now = Date.now() / 1000, id = Number(b.id);
  const writers = chats.filter(c => !c.allowed);
  const mDot = b.machine.last_ts ? (now - b.machine.last_ts < 120 ? "ok" : "idle") : "";
  const tErr = b.telegram.last_error_ts && b.telegram.last_error_ts > (b.telegram.last_ok || 0);
  const allowedRows = b.allowed_chats.map(a => {
    const c = chats.find(x => x.chat_id === a.chat_id) || {}, cid = Number(a.chat_id);
    return `<tr><td class="idc">${cid}</td>
      <td><input class="inline-input" data-label="${id}:${cid}" value="${esc(a.label)}" placeholder="add a name" maxlength="80" aria-label="Name for chat ${cid}"></td>
      <td class="muted">${a.title ? esc(a.title) : (c.last_ts ? "" : "hasn't written yet")}</td>
      <td class="r"><button class="btn warn sm" data-unallow="${id}:${cid}">Revoke</button></td></tr>`;
  }).join("");
  const filterNote = b.filter_active
    ? "Only these chat_ids reach the machine. Messages from other chats are blocked and stay visible in the log."
    : b.filter_open_default
      ? 'No authorized chats: for now <b class="c-mag">any chat</b> that writes to the bot reaches the machine. Authorize at least one to turn the filter on.'
      : 'No authorized chats: <b class="c-amber">the machine receives no commands</b>. Authorize the operators\' chats below.';
  return `<section class="panel hud botcard" id="bot-${id}" aria-label="Bot @${esc(b.username)}">
    <div class="bc-head"><span class="nm">@${esc(b.username)}</span><span class="muted">${esc(b.first_name)}, id ${id}</span>
      <span class="st"><span><i class="dot ${mDot}"></i>machine: ${b.machine.last_ts ? relSpan(b.machine.last_ts) + " from " + esc(b.machine.ip) : "never connected"}</span>
      <span><i class="dot ${tErr ? "err" : b.telegram.last_ok ? "ok" : ""}"></i>telegram: ${tErr ? `<span class="c-mag">${esc(b.telegram.last_error)}</span>` : b.telegram.last_ok ? relSpan(b.telegram.last_ok) : "never"}</span></span></div>
    <dl class="kv">
      <dt>Token</dt><dd><code class="tok">${esc(b.token_masked)}</code><button class="btn ghost sm" data-retoken="${id}">Replace token</button>
        <form class="rowform" data-tokform="${id}" hidden><input type="password" autocomplete="off" placeholder="New token for the same bot" size="38" aria-label="New token for @${esc(b.username)}"><button class="btn sm">Save</button></form></dd>
      <dt>Address in the software</dt><dd><code class="tok">${esc(ORIGIN)}</code><button class="btn ghost sm" data-copy="${esc(ORIGIN)}">Copy</button></dd>
      <dt>Receiving</dt><dd>${b.receiving ? (b.client_webhook ? "delivering to webhook " + esc(b.client_webhook) : "on, the software reads commands with getUpdates") : '<span class="c-mag">stopped: check the token</span>'}${b.pending ? `, <b>${esc(b.pending)}</b> queued` : ""}</dd>
    </dl>
    <h3 class="h">Chats allowed to send commands to the machine</h3>
    <p class="hint m0">${filterNote}</p>
    ${b.allowed_chats.length ? `<div class="tablewrap"><table class="plain"><thead><tr><th scope="col">chat_id</th><th scope="col">name</th><th scope="col">on Telegram</th><th></th></tr></thead><tbody>${allowedRows}</tbody></table></div>` : ""}
    <form class="rowform mt" data-addchat="${id}">
      <input name="cid" placeholder="chat_id, e.g. 123456789 or -1001234567890" size="36" aria-label="chat_id to authorize" inputmode="numeric">
      <input name="lbl" placeholder="name, e.g. Luca shift A" size="24" maxlength="80" aria-label="Chat name">
      <button class="btn sm">Authorize chat_id</button></form>
    <h3 class="h">Chats that wrote to the bot</h3>
    ${writers.length ? `<div class="tablewrap"><table class="plain"><tbody>${writers.map(c => `<tr><td class="idc">${Number(c.chat_id)}</td>
        <td>${esc(c.title || "")}${c.type ? ` <span class="muted">${esc(c.type)}</span>` : ""}${c.blocked ? ' <span class="tag c-mag">blocked</span>' : ""}</td>
        <td class="muted ell" title="${esc(c.last_summary || "")}">${esc(c.last_summary || "")}</td><td class="muted">${tfmt(c.last_ts)}</td>
        <td class="r"><button class="btn sm" data-allowchat="${id}:${Number(c.chat_id)}">Authorize</button></td></tr>`).join("")}</tbody></table></div>`
      : `<p class="hint m0">To find a chat_id, send any message to the bot from Telegram. For a group, add the bot to the group and write there. The chat then shows up here with its chat_id.</p>`}
    <div class="danger"><button class="btn warn sm" data-remove="${id}">Remove bot from the proxy</button>
      <span class="muted" data-removeconfirm="${id}" hidden>The proxy will stop accepting calls for this bot. Its log is kept.
        <button class="btn warn sm" data-removeyes="${id}">Confirm removal</button> <button class="btn ghost sm" data-removeno="${id}">Cancel</button></span></div>
  </section>`;
}
const setChat = (botId, chatId, allowed, label) => api(`/api/bots/${botId}/chats/${chatId}/allowed`,
  {method: "PUT", body: label === undefined ? {allowed} : {allowed, label}});
async function botClicks(e) {
  const t = e.target.closest("[data-approve],[data-dismiss],[data-retoken],[data-unallow],[data-allowchat],[data-remove],[data-removeyes],[data-removeno]");
  if (!t) return;
  const d = t.dataset;
  try {
    if (d.retoken) { const f = $(`[data-tokform="${d.retoken}"]`); f.hidden = !f.hidden; if (!f.hidden) $("input", f).focus(); return; }
    if (d.remove) { $(`[data-removeconfirm="${d.remove}"]`).hidden = false; t.hidden = true; $(`[data-removeyes="${d.remove}"]`).focus(); return; }
    if (d.removeno) { $(`[data-removeconfirm="${d.removeno}"]`).hidden = true; const r = $(`[data-remove="${d.removeno}"]`); r.hidden = false; r.focus(); return; }
    busy(t, true);
    if (d.approve) { const b = await api(`/api/pending-bots/${d.approve}/approve`, {method: "POST"}); toast(`@${b.username} added. Now authorize its chats.`); await loadBots(); }
    else if (d.dismiss) { await api(`/api/pending-bots/${d.dismiss}`, {method: "DELETE"}); }
    else if (d.unallow) { const [b, c] = d.unallow.split(":"); await setChat(b, c, false); toast("Authorization revoked"); }
    else if (d.allowchat) { const [b, c] = d.allowchat.split(":"); await setChat(b, c, true); toast("Chat authorized"); }
    else if (d.removeyes) { await api(`/api/bots/${d.removeyes}`, {method: "DELETE"}); toast("Bot removed"); if (S.bot === Number(d.removeyes)) S.bot = null; await loadBots(); }
    renderBots();
  } catch (err) { busy(t, false); toast(err.message, true); }
}
$("#view").addEventListener("click", botClicks);
$("#view").addEventListener("submit", async e => {
  const f = e.target, d = f.dataset || {};
  if (d.tokform) {
    e.preventDefault();
    const token = $("input", f).value.trim(); if (!token) return;
    try { await api(`/api/bots/${d.tokform}/token`, {method: "PUT", body: {token}}); toast("Token replaced"); renderBots(); }
    catch (err) { toast(err.message, true); }
  } else if (d.addchat) {
    e.preventDefault();
    const cid = f.cid.value.trim();
    if (!/^-?\d+$/.test(cid)) { fieldErr(f.cid, true); toast("A chat_id is a number. Group IDs start with -100.", true); f.cid.focus(); return; }
    fieldErr(f.cid, false);
    try { await setChat(d.addchat, cid, true, f.lbl.value.trim()); toast("Chat authorized"); renderBots(); }
    catch (err) { toast(err.message, true); }
  }
});
$("#view").addEventListener("change", async e => {
  const el = e.target; if (!el.dataset || !el.dataset.label) return;
  const [b, c] = el.dataset.label.split(":");
  try { await setChat(b, c, true, el.value.trim()); toast("Name saved"); } catch (err) { toast(err.message, true); }
});

/* ------------------------------------------------------------ ACCOUNT */
async function viewAccount() {
  $("#view").innerHTML = `<div class="acct">
    <section class="panel hud"><h2 class="h">Your account</h2><dl class="facts" id="afacts"><dt>loading…</dt><dd></dd></dl></section>
    <section class="panel hud"><h2 class="h">Change password</h2><form id="apw" novalidate><div data-pwform="acct"></div></form></section>
    <section class="panel hud"><h2 class="h">Recovery codes</h2>
      <p class="hint m0" id="arecinfo"></p>
      <form id="arec" class="mt" novalidate>
        <div class="field"><label for="arp">Current password</label><input id="arp" type="password" autocomplete="current-password" required></div>
        <div class="field"><label for="arc">Authenticator code</label><input id="arc" class="otp" inputmode="numeric" autocomplete="one-time-code" maxlength="6" required></div>
        <button class="btn" id="arb">Generate new codes</button>
        <p class="hint">Your old codes will stop working.</p>
      </form>
      <div id="anew" hidden><ol class="codes" id="anlist"></ol><div class="row"><button type="button" class="btn ghost sm" id="ancopy">Copy</button><button type="button" class="btn ghost sm" id="andl">Download .txt</button></div></div>
    </section>
    <section class="panel hud"><h2 class="h">Open sessions</h2><div id="asess"><div class="empty">loading…</div></div>
      <button class="btn warn sm mt" id="aothers" hidden>Sign out all other sessions</button></section>
  </div>`;
  mountPwForm($("[data-pwform=acct]"), false);
  digitsOnly($("#arc"), null);
  let acc;
  try { acc = await api("/api/account"); } catch (e) { return; }
  $("#afacts").innerHTML = `<dt>Username</dt><dd>${esc(acc.username)}</dd>
    <dt>Created</dt><dd>${dfmt(acc.created_at)}</dd>
    <dt>Password changed</dt><dd>${dfmt(acc.password_changed_at)}</dd>
    <dt>Last sign-in</dt><dd>${dfmt(acc.last_login_at)}${acc.last_login_ip ? " from " + esc(acc.last_login_ip) : ""}</dd>
    <dt>Second factor</dt><dd class="c-phos">authenticator app on</dd>`;
  $("#arecinfo").innerHTML = acc.recovery_left > 2
    ? `You have <b>${acc.recovery_left}</b> recovery codes left.`
    : `<span class="c-mag">You have only <b>${acc.recovery_left}</b> recovery ${acc.recovery_left === 1 ? "code" : "codes"} left.</span> Generate new ones and keep them away from your phone.`;
  $("#arec").addEventListener("submit", async e => {
    e.preventDefault();
    const btn = $("#arb"), p = $("#arp"), c = $("#arc");
    if (!p.value || !/^\d{6}$/.test(c.value)) { fieldErr(p, !p.value); fieldErr(c, !/^\d{6}$/.test(c.value)); toast("Enter your password and the 6-digit code.", true); return; }
    busy(btn, true, "Generating…");
    try {
      const r = await api("/api/account/recovery-codes", {method: "POST", body: {password: p.value, code: c.value}});
      p.value = ""; c.value = ""; A.codes = r.recovery_codes;
      $("#anlist").innerHTML = r.recovery_codes.map(x => `<li>${esc(x)}</li>`).join(""); $("#anew").hidden = false; $("#arec").hidden = true;
      $("#arecinfo").textContent = "New codes generated. Save them now: they won't be shown again.";
    } catch (err) { toast(err.message, true); if (err.data.code === "invalid_password") fieldErr(p, true); if (err.data.code === "invalid_code") fieldErr(c, true); }
    busy(btn, false);
  });
  $("#ancopy").addEventListener("click", () => copyText(codesText(A.codes || []), "Codes"));
  $("#andl").addEventListener("click", () => downloadCodes(A.codes || []));
  loadSessions();
}
function shortUA(ua) {
  if (!ua) return "unknown device";
  const b = /Edg\//.test(ua) ? "Edge" : /Firefox\//.test(ua) ? "Firefox" : /Chrome\//.test(ua) ? "Chrome" : /Safari\//.test(ua) ? "Safari" : "browser";
  const o = /Windows/.test(ua) ? "Windows" : /Android/.test(ua) ? "Android" : /iPhone|iPad/.test(ua) ? "iOS" : /Mac OS X/.test(ua) ? "macOS" : /Linux/.test(ua) ? "Linux" : "";
  return b + (o ? " on " + o : "");
}
async function loadSessions() {
  let list; try { list = await api("/api/account/sessions", {background: true}); } catch (e) { return; }
  const box = $("#asess"); if (!box) return;
  box.innerHTML = list.map(s => `<div class="sess"><span><b>${esc(shortUA(s.ua))}</b>${s.current ? ' <span class="tag c-phos">this one</span>' : ""}</span>
    <span class="ua" title="${esc(s.ua)}">${esc(s.ip)}, active ${relSpan(s.last_seen)}, opened ${dfmt(s.created)}</span>
    ${s.current ? "" : `<button class="btn warn sm" data-revsess="${esc(s.id)}">Sign out</button>`}</div>`).join("") || `<div class="empty">No sessions.</div>`;
  $("#aothers").hidden = list.length < 2;
}
document.addEventListener("click", async e => {
  const t = e.target.closest("[data-revsess],#aothers"); if (!t) return;
  try {
    if (t.id === "aothers") { const r = await api("/api/account/sessions/revoke-others", {method: "POST"}); toast(`${plural(r.closed, "session", "sessions")} signed out`); }
    else { await api(`/api/account/sessions/${encodeURIComponent(t.dataset.revsess)}`, {method: "DELETE"}); toast("Session signed out"); }
    loadSessions();
  } catch (err) { toast(err.message, true); }
});

/* ------------------------------------------------------------ shared clicks */
function viewClicks(e) {
  const t = e.target.closest("[data-copy],[data-open],[data-chat],[data-allow],[data-back],[data-older],[data-revoke]");
  if (!t) return;
  if (t.dataset.copy !== undefined) return copyText(t.dataset.copy);
  if (t.dataset.chat !== undefined) { location.hash = "#/chats/" + t.dataset.chat; return; }
  if (t.dataset.allow !== undefined) return setAllowed(t.dataset.allow === "1");
  if (t.dataset.back !== undefined) { location.hash = "#/chats"; return; }
  if (t.dataset.older !== undefined) return loadTimeline(true);
  if (t.dataset.revoke !== undefined) {
    return api(`/api/bots/${S.bot}/chats/${t.dataset.revoke}/allowed`, {method: "PUT", body: {allowed: false}})
      .then(() => { toast("Authorization revoked"); loadOverview(true); }).catch(err => toast(err.message, true));
  }
  if (t.dataset.open !== undefined) openCall(Number(t.dataset.open));
}
document.addEventListener("keydown", e => {
  if (e.key === "Escape" && !$("#drawer").hidden) closeDrawer();
  if (e.key === "Enter" && e.target.matches && e.target.matches("[data-open]")) openCall(Number(e.target.dataset.open));
  if (e.key === "Tab" && !$("#drawer").hidden) trapFocus(e, $("#drawer"));
});
function trapFocus(e, box) {
  const f = $$("button,[href],input,select,textarea,[tabindex]:not([tabindex='-1'])", box).filter(x => !x.disabled && x.offsetParent);
  if (!f.length) return;
  const first = f[0], last = f[f.length - 1];
  if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
  else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
}

/* ------------------------------------------------------------ detail drawer */
function hl(v) {
  let s; try { s = JSON.stringify(v, null, 2); } catch (e) { s = String(v); }
  if (s === undefined) s = "—";
  s = s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  return s.replace(/("(\\u[a-fA-F0-9]{4}|\\[^u]|[^\\"])*"(\s*:)?|\b(true|false|null)\b|-?\d+(?:\.\d*)?(?:[eE][+\-]?\d+)?)/g, m => {
    let cls = "j-num";
    if (m[0] === '"') cls = /:$/.test(m) ? "j-key" : "j-str"; else if (/true|false|null/.test(m)) cls = "j-lit";
    return `<span class="${cls}">${m}</span>`;
  });
}
let lastFocus = null;
async function openCall(id) {
  let c; try { c = await api(`/api/calls/${id}`); } catch (err) { toast(err.message, true); return; }
  lastFocus = document.activeElement;
  const k = KIND[c.kind] || {label: c.kind};
  const reqLabel = c.kind === "update" || c.kind === "blocked" ? "Update from Telegram" : "Request";
  const hasResp = c.response != null;
  const dl = [
    ["time", tfmt(c.ts, true)], ["route", `${lane(c)} ${esc(k.label)}`],
    ["chat", c.chat_id != null ? `${esc(c.chat_title || "")} <span class="muted">${esc(c.chat_id)}</span>` : "—"],
    ["source", esc(c.source || "—")], ["from", c.actor ? esc(c.actor) : null],
    ["result", c.kind === "blocked" ? `<span class="st-err">blocked: chat not authorized</span>` : c.ok ? `<span class="st-ok">${esc(c.status || "ok")} ok</span>` : `<span class="st-err">${esc(c.status || "")} ${esc(c.error)}</span>`],
    ["duration", c.duration_ms ? esc(c.duration_ms) + " ms" : null], ["update_id", c.update_id != null ? esc(c.update_id) : null],
    ["delivered", c.delivered_at ? tfmt(c.delivered_at, true) : (c.kind === "update" ? "not yet" : null)],
    ["content", c.summary ? esc(c.summary) : null],
  ].filter(r => r[1] !== null);
  const d = $("#drawer");
  d.innerHTML = `<div class="dh"><b id="dtitle">${esc(c.method)}</b><span class="muted">#${Number(c.id)}</span><button class="btn ghost sm x" id="dclose">Close</button></div>
    <dl class="dmeta">${dl.map(([a, b]) => `<dt>${a}</dt><dd>${b}</dd>`).join("")}</dl>
    <div class="tabs" role="tablist"><button role="tab" data-tab="req" aria-selected="true">${reqLabel}</button>${hasResp ? `<button role="tab" data-tab="resp" aria-selected="false">Response</button>` : ""}<button class="copy" id="dcopy">copy JSON</button></div>
    <pre class="json" id="djson" role="tabpanel" tabindex="0"></pre>`;
  let cur = "req";
  const show = tab => { cur = tab; $$(".tabs [data-tab]", d).forEach(b => b.setAttribute("aria-selected", String(b.dataset.tab === tab))); $("#djson").innerHTML = c.request == null && c.response == null ? "Contents not stored (LOG_STORE_BODIES=false)." : hl(tab === "req" ? c.request : c.response); };
  show(c.request != null ? "req" : (hasResp ? "resp" : "req"));
  $$(".tabs [data-tab]", d).forEach(b => b.addEventListener("click", () => show(b.dataset.tab)));
  $("#dcopy").addEventListener("click", () => copyText(JSON.stringify(cur === "req" ? c.request : c.response, null, 2), "JSON"));
  $("#dclose").addEventListener("click", () => closeDrawer());
  d.hidden = false; $("#scrim").hidden = false; $("#dclose").focus();
}
function closeDrawer(silent) { $("#drawer").hidden = true; $("#scrim").hidden = true; if (!silent && lastFocus) lastFocus.focus(); }
$("#scrim").addEventListener("click", () => closeDrawer());
$("#view").addEventListener("click", viewClicks);

/* ------------------------------------------------------------ start */
applyFx();
bootSession();
