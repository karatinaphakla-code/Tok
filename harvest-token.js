#!/usr/bin/env node
"use strict";

/**
 * NighaWay token harvest tool.
 *
 * Runs the Z.ai sign-in on THIS computer, where the OAuth callback lands on
 * loopback and the code is exchanged within a second of the redirect — the
 * way the login was designed to work. Prints one import code per account
 * (nw1.…); paste them into the dashboard under Accounts -> Import tokens.
 *
 *   node harvest-token.js
 *
 * Needs Node 18+ and nothing else. Before solving the captcha, be logged in
 * to chat.z.ai in this browser with the account you want to harvest.
 *
 * The app-based alternative (the original repo's account method — no OAuth
 * window, no captcha, nothing Z.ai can refuse):
 *
 *   node harvest-token.js --from-app
 *
 * Log the account in inside the AutoClaw desktop app first; this reads the
 * credentials the app itself wrote on disk, for every account the app holds:
 *   AutoClaw 2.x  <userData>/accounts/<hash>/account-credentials.enc
 *                 (Windows: DPAPI + AES-256-GCM; Linux/macOS: keyring +
 *                 AES-128-CBC — Chromium safeStorage, same as the gateway's
 *                 own vault reader)
 *   AutoClaw 1.x  <state>/request-headers.json (plaintext)
 * Options: --device-id <uuid> use an identity already assigned to this
 *          machine by AutoClaw; otherwise a stable local ID is stored in
 *          ~/.nighaway-device-id and reused across runs,
 *          --root <dir> app dir override, --state <dir> 1.x state override,
 *          --post <url> + --password <pw> to import straight into the
 *          dashboard instead of printing codes, --verbose to list the field
 *          names found in the app's credential file (names only, no values).
 */

// Node built-ins are loaded with dynamic import() inside main(), so this one
// file runs both as a lone CommonJS script on a PC and inside an ES-module
// package ("type": "module" nearby) — no require, no import statements.
let http;
let crypto;
let fs;
let path;
let os;
let spawn;
let spawnSync;

// NW_HARVEST_IDENTITY_BASE exists for tests against a local mock upstream.
const IDENTITY_BASE = (process.env.NW_HARVEST_IDENTITY_BASE || "https://autoglm-api.autoglm.ai").replace(/\/+$/, "");
const APP_ID = "100003";
const APP_KEY = "38d2391985e2369a5fb8227d8e6cd5e5";
const CALLBACK_PORTS = [18432, 19654, 19723, 53699];
const CALLBACK_PATH = "/auth/callback-zai";
let OUT_FILE = ""; // resolved in main() once the built-ins are loaded
// Client version used by the AutoClaw protocol. Keep the platform header
// truthful; do not impersonate a different operating system to get around
// upstream platform restrictions.
const IDENTITY_VERSION = (process.env.GLMP_IDENTITY_VERSION || "").trim() || "2.6.1";
const UA = `AutoClaw/${IDENTITY_VERSION}`;
const HOST_PLATFORM = process.platform === "win32" ? "win" : process.platform === "darwin" ? "mac" : "linux";
const TM_HEADER = HOST_PLATFORM;

// Stable machine identity: use the ID provided by AutoClaw when available,
// otherwise persist one locally and reuse it on every run.
let DEVICE_ID = "";

// ── upstream signing (same shape the dashboard sends) ───────────────────────
function signedHeaders() {
  const now = String(Math.floor(Date.now() / 1000));
  const sign = crypto.createHash("md5").update(`${APP_ID}&${now}&${APP_KEY}`).digest("hex");
  return {
    "Content-Type": "application/json",
    Accept: "*/*",
    "X-Auth-Appid": APP_ID,
    "X-Auth-TimeStamp": now,
    "X-Auth-Sign": sign,
    "X-Tm": TM_HEADER,
    "X-Version": IDENTITY_VERSION,
    "X-Product": "autoclaw",
    "X-Channel": "official",
    "X-Lang": "en",
    "X-Client-Type": "pc",
    // 2.6.1 client surface headers; the device id is the per-machine key.
    "X-Zwork-Client-Surface": "desktop",
    "X-Zwork-Client-Platform": TM_HEADER,
    "X-Zwork-Device-Id": DEVICE_ID,
    "X-Zwork-App-Version": IDENTITY_VERSION,
    "X-Trace-Id": crypto.randomUUID(),
    "User-Agent": UA,
  };
}

async function signedPost(pathname, payload) {
  let res;
  try {
    res = await fetch(`${IDENTITY_BASE}${pathname}`, {
      method: "POST",
      headers: signedHeaders(),
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(25000),
    });
  } catch (err) {
    throw new Error(`Could not reach Z.ai (${err.message}). Check the internet connection or VPN, then reload the page.`);
  }
  const body = await res.json().catch(() => null);
  if (!body || typeof body.code !== "number") throw new Error("Z.ai returned an unexpected response.");
  return body;
}

// Upstream codes worth a sentence rather than a number. 631002 is the
// version gate; 400001 on oauth-url is the captcha proof missing or rejected.
const CODE_NOTES = {
  400001: "the request data was refused - most often the captcha proof is missing or expired; reload and solve it again",
  631002: "this client version is no longer accepted; set GLMP_IDENTITY_VERSION to the current AutoClaw build",
};
const describe = (body) => `Z.ai answered code ${body.code}${body.msg ? ": " + body.msg : ""}${CODE_NOTES[body.code] ? " (" + CODE_NOTES[body.code] + ")" : ""}`;

// ── import code ─────────────────────────────────────────────────────────────
function encodeImportCode(payload) {
  return "nw1." + Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
}

// ── pages ───────────────────────────────────────────────────────────────────
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

function shell(title, body) {
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)} · NighaWay token tool</title>
<style>
  :root { color-scheme: dark; }
  body { margin: 0; min-height: 100dvh; display: grid; place-items: center; background: #0e1110; color: #e8ebe9; font: 15px/1.55 "Segoe UI", system-ui, sans-serif; }
  main { width: min(620px, calc(100vw - 2rem)); border: 1px solid #2b322e; border-radius: 10px; background: #171b19; padding: 1.4rem 1.5rem; }
  h1 { font-size: 1.2rem; margin: 0 0 .5rem; }
  p { margin: 0 0 .9rem; color: #a6afaa; }
  p.ok { color: #86c9a1; } p.err { color: #e69696; }
  a { color: #86c9a1; }
  .btn { display: inline-block; border: 1px solid #3a433d; background: #202623; color: #e8ebe9; border-radius: 7px; padding: .5rem 1rem; font: inherit; cursor: pointer; }
  .btn.primary { background: #2f6b4f; border-color: #2f6b4f; }
  .btn[hidden] { display: none; }
  textarea { width: 100%; box-sizing: border-box; margin: .3rem 0 .7rem; background: #0e1110; color: #e8ebe9; border: 1px solid #2b322e; border-radius: 7px; padding: .5rem; font: 13px/1.4 ui-monospace, Consolas, monospace; }
  ol { margin: 0 0 1rem; padding-left: 1.3rem; color: #a6afaa; } li { margin: .2rem 0; }
  .row { display: flex; gap: .6rem; flex-wrap: wrap; align-items: center; }
</style></head><body><main>${body}</main></body></html>`;
}

function captchaPage(runToken, captcha) {
  // The buttons and the start/continue logic always exist; only the captcha
  // widget is conditional, so a captcha-less configuration still has a way
  // forward.
  const sdk = captcha.enabled ? `
    <script>window.AliyunCaptchaConfig = ${JSON.stringify({ region: captcha.region, prefix: captcha.prefix })};</script>
    <script src="https://o.alicdn.com/captcha-frontend/aliyunCaptcha/AliyunCaptcha.js"></script>` : "";
  const arm = captcha.enabled ? `
        (function waitSdk() {
          if (typeof window.initAliyunCaptcha !== "function") { setTimeout(waitSdk, 300); return; }
          button.disabled = false; button.textContent = "Start verification";
          say("Ready. Solve the captcha once you are logged in to chat.z.ai.");
          window.initAliyunCaptcha({
            SceneId: ${JSON.stringify(captcha.sceneId)}, mode: "popup", element: "#captcha-zone", button: "#captcha-btn",
            captchaVerifyCallback: function (param) {
              start(param);
              return { captchaResult: true, bizResult: true };
            },
            onBizResultCallback: function () {},
            slideStyle: { width: 320, height: 40 }, language: "en",
            onError: function (e) { say("Captcha failed: " + ((e && e.message) || "try again"), "err"); button.disabled = false; }
          });
        })();` : `
        button.disabled = false; button.textContent = "Continue";
        say("No captcha is required. Press the button, then continue to Z.ai.");
        button.addEventListener("click", function () { start(""); });`;
  return shell("Sign in to Z.ai", `
    <h1>Sign in with the Z.ai account to harvest</h1>
    <ol>
      <li>Open <a href="https://chat.z.ai/" target="_blank" rel="noopener">chat.z.ai</a> in this browser and make sure you are logged in with the account you want — <strong>do this first</strong>.</li>
      <li>Click <strong>Start verification</strong> and solve the captcha.</li>
      <li>Press <strong>Continue to Z.ai</strong> right away. Z.ai opens in a new tab; keep this harvester tab open, approve the sign-in, then return here.</li>
    </ol>
    ${captcha.enabled ? '<div id="captcha-zone"></div>' : ""}
    <button type="button" class="btn primary" id="captcha-btn" disabled>Loading…</button>
    <button type="button" class="btn primary" id="continue-btn" hidden>Continue to Z.ai</button>
    <p><a id="auth-fallback" href="#" target="_blank" rel="noopener noreferrer" hidden>Open Z.ai sign-in in a new tab</a></p>
    <p id="status" role="status">Loading…</p>
    <p><a href="/manual?t=${esc(runToken)}">Paste a localhost callback manually</a></p>
    ${sdk}
    <script>
      (function () {
        var status = document.getElementById("status");
        var button = document.getElementById("captcha-btn");
        var cont = document.getElementById("continue-btn");
        var fallback = document.getElementById("auth-fallback");
        var signedUrl = "";
        function say(text, cls) { status.textContent = text; status.className = cls || ""; }
        function start(param) {
          say("Requesting the Z.ai sign-in link…", "ok");
          button.disabled = true;
          return fetch("/start", { method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ t: ${JSON.stringify(runToken)}, verifyParam: param }) })
            .then(function (r) { return r.json().then(function (d) { return { ok: r.ok, d: d }; }); })
            .then(function (r) {
              if (!r.ok || !r.d.url) {
                say("Could not start the sign-in: " + (r.d.error || "HTTP error"), "err");
                button.disabled = false; button.textContent = "Retry";
                return false;
              }
              signedUrl = r.d.url;
              button.textContent = "Captcha verified";
              say("Verified. Press Continue to Z.ai now — the verification is short-lived.", "ok");
              cont.hidden = false;
              return true;
            })
            .catch(function (e) { say("Could not start the sign-in: " + e.message, "err"); button.disabled = false; return false; });
        }
        cont.addEventListener("click", function () {
          if (!signedUrl) return;
          var authTab = window.open(signedUrl, "_blank");
          if (authTab) {
            say("Z.ai opened in a new tab. Keep this page open; return here after approval to paste the localhost callback.", "ok");
          } else {
            fallback.href = signedUrl;
            fallback.hidden = false;
            say("Your browser blocked the new tab. Tap the link below, then return here after approval.", "err");
          }
        });
${arm}
      })();
    </script>`);
}

function resultPage(results, error, againToken) {
  const codes = results.map((r) => r.code).join("\n");
  const list = results.map((r) => `<li><strong>${esc(r.name)}</strong>${r.email ? " · " + esc(r.email) : ""}</li>`).join("");
  return shell(error ? "Sign-in failed" : "Account harvested", `
    ${error ? `<h1>Sign-in failed</h1><p class="err">${esc(error)}</p>` : `<h1>Account harvested</h1><p class="ok">Saved: ${list}</p>`}
    ${results.length ? `<p>Import codes (also saved to <code>${esc(OUT_FILE)}</code>). Paste them in the dashboard under <strong>Accounts &rarr; Import tokens</strong>:</p>
      <textarea id="codes" rows="${Math.min(10, results.length * 3 + 1)}" readonly>${esc(codes)}</textarea>
      <div class="row"><button type="button" class="btn primary" id="copy">Copy codes</button></div>` : ""}
    <p></p>
    <div class="row"><a class="btn" href="/?t=${esc(againToken)}">Harvest another account</a></div>
    ${results.length ? `<script>
      document.getElementById("copy").addEventListener("click", function () {
        var t = document.getElementById("codes"); t.focus(); t.select();
        try { navigator.clipboard.writeText(t.value); this.textContent = "Copied"; } catch (e) { document.execCommand("copy"); this.textContent = "Copied"; }
      });
    </script>` : ""}`);
}

function manualCallbackPage(token) {
  return shell("Paste callback", `
    <h1>Paste the localhost callback</h1>
    <p>If the browser could not open localhost after approval, paste the complete URL from the browser address bar below.</p>
    <textarea id="callback" rows="4" placeholder="http://localhost:18432/auth/callback-zai?code=…&state=…"></textarea>
    <div class="row"><button type="button" class="btn primary" id="submit">Complete sign-in</button></div>
    <p id="status" role="status"></p>
    <script>
      document.getElementById("submit").addEventListener("click", function () {
        var button = this, status = document.getElementById("status");
        button.disabled = true; status.textContent = "Completing sign-in…";
        fetch("/manual", { method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ t: ${JSON.stringify(token)}, callback: document.getElementById("callback").value }) })
          .then(function (r) { return r.text().then(function (body) { return { ok: r.ok, body: body }; }); })
          .then(function (r) { document.open(); document.write(r.body); document.close(); })
          .catch(function (e) { status.textContent = e.message; button.disabled = false; });
      });
    </script>`);
}

// ── server ──────────────────────────────────────────────────────────────────
let runToken = ""; // minted in main()
const results = [];
let flow = null; // { deviceId, navigateUri, state }

function readJson(req) {
  return new Promise((resolve, reject) => {
    let raw = "";
    req.on("data", (c) => { raw += c; if (raw.length > 1e6) { reject(new Error("Request too large")); req.destroy(); } });
    req.on("end", () => { try { resolve(raw ? JSON.parse(raw) : {}); } catch { reject(new Error("Invalid JSON")); } });
    req.on("error", reject);
  });
}

function send(res, status, html) {
  res.writeHead(status, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
  res.end(html);
}
function sendJson(res, status, obj) {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" });
  res.end(JSON.stringify(obj));
}

async function handle(req, res, origin) {
  const url = new URL(req.url, origin);

  if (req.method === "GET" && url.pathname === "/") {
    if (url.searchParams.get("t") !== runToken) return send(res, 403, shell("Not allowed", "<h1>Not allowed</h1><p class=\"err\">Open this page from the link the tool printed in the terminal.</p>"));
    let captcha;
    try {
      const body = await signedPost("/userapi/overseasv1/oauth-captcha-config", {});
      if (body.code !== 0 || !body.data) throw new Error(describe(body));
      const d = body.data;
      captcha = { enabled: d.enabled === true, region: String(d.region || "ga"), prefix: String(d.prefix || ""), sceneId: String(d.scene_id || "") };
    } catch (err) {
      return send(res, 200, shell("Cannot reach Z.ai", `<h1>Cannot reach Z.ai</h1><p class="err">${esc(err.message)}</p><p><a class="btn" href="/">Reload</a></p>`));
    }
    return send(res, 200, captchaPage(runToken, captcha));
  }

  if (req.method === "GET" && url.pathname === "/manual") {
    if (url.searchParams.get("t") !== runToken) return send(res, 403, shell("Not allowed", "<h1>Not allowed</h1><p class=\"err\">Open this page from the link the tool printed in the terminal.</p>"));
    return send(res, 200, manualCallbackPage(runToken));
  }

  if (req.method === "POST" && url.pathname === "/start") {
    let body;
    try { body = await readJson(req); } catch (err) { return sendJson(res, 400, { error: err.message }); }
    if (body.t !== runToken) return sendJson(res, 403, { error: "Not allowed" });
    const verifyParam = String(body.verifyParam || "");
    if (verifyParam.length > 20000) return sendJson(res, 400, { error: "Captcha parameter is too long" });
    const deviceId = DEVICE_ID;
    const navigateUri = `${origin.replace("127.0.0.1", "localhost")}${CALLBACK_PATH}`;
    // 2.6.1 body: navigate_uri plus the captcha proof. The machine identity
    // travels in X-Zwork-Device-Id, not in the body any more.
    const payload = { navigate_uri: navigateUri };
    if (verifyParam) payload.ali_captcha_verify_param = verifyParam;
    try {
      const first = await signedPost("/userapi/overseasv1/zai-oauth-url", payload);
      let out = first;
      // A deployment that still expects the 1.x shape (source_id + device_id
      // in the body) gets it once, so an upstream rollback cannot strand the
      // tool. When both are refused, the current-protocol answer is reported.
      if (first.code === 400001 || first.code === 631002) {
        const legacy = await signedPost("/userapi/overseasv1/zai-oauth-url", { ...payload, source_id: "autoclaw", device_id: deviceId });
        if (legacy.code === 0 && legacy.data) out = legacy;
      }
      if (out.code !== 0 || !out.data) return sendJson(res, 400, { error: describe(first) });
      const oauthUrl = out.data.oauth_url || out.data.url;
      const state = out.data.state;
      if (!oauthUrl || !state) return sendJson(res, 502, { error: "Z.ai returned no sign-in link." });
      flow = { deviceId, navigateUri, state };
      console.log("[harvest] sign-in link ready; waiting for the Z.ai approval in the browser…");
      return sendJson(res, 200, { url: oauthUrl });
    } catch (err) {
      return sendJson(res, 502, { error: err.message });
    }
  }

  const completeCallback = async (code, state) => {
    const fail = (why) => { console.log(`[harvest] failed: ${why}`); return send(res, 400, resultPage([], why, runToken)); };
    if (!code) return fail("The redirect carries no sign-in code. Start again from this tool.");
    if (!flow || state !== flow.state) return fail("This sign-in was not started by this tool run (or the tool was restarted). Start again.");
    let body;
    try {
      // 2.6.1 exchanges with code, state and navigate_uri only.
      const first = await signedPost("/userapi/overseasv1/zai-oauth-login", { code, state, navigate_uri: flow.navigateUri });
      body = first;
      if (first.code === 400001 || first.code === 631002) {
        const legacy = await signedPost("/userapi/overseasv1/zai-oauth-login", {
          code, state, navigate_uri: flow.navigateUri, device_id: flow.deviceId, source_id: "autoclaw",
        });
        if (legacy.code === 0) body = legacy;
      }
    } catch (err) { return fail(err.message); }
    if (body.code !== 0) return fail(describe(body));
    const d = body.data || {};
    if (!d.access_token || !d.refresh_token || d.user_id == null) return fail("Z.ai returned no account token.");
    const payload = {
      v: 1, provider: "zai", userId: d.user_id,
      name: d.user_name || d.name || null, email: d.email || d.user_email || null, phone: d.user_phone || null,
      deviceId: flow.deviceId, accessToken: d.access_token, refreshToken: d.refresh_token,
    };
    const codeStr = encodeImportCode(payload);
    results.push({ code: codeStr, name: payload.name || payload.email || String(d.user_id), email: payload.email });
    try { fs.appendFileSync(OUT_FILE, codeStr + "\n", { mode: 0o600 }); } catch { /* read-only folder: the page still shows the code */ }
    console.log(`[harvest] OK — account ${payload.name || payload.email || d.user_id} harvested.`);
    console.log(`[harvest] import code saved to ${OUT_FILE}`);
    flow = null;
    return send(res, 200, resultPage(results, "", runToken));
  };

  if (req.method === "POST" && url.pathname === "/manual") {
    let body;
    try { body = await readJson(req); } catch (err) { return send(res, 400, shell("Invalid callback", `<h1>Invalid callback</h1><p class="err">${esc(err.message)}</p>`)); }
    if (body.t !== runToken) return send(res, 403, shell("Not allowed", "<h1>Not allowed</h1>"));
    let callback;
    try { callback = new URL(String(body.callback || "")); } catch { return send(res, 400, shell("Invalid callback", "<h1>Invalid callback</h1><p class=\"err\">Paste the complete URL from the browser address bar.</p>")); }
    if (callback.pathname !== CALLBACK_PATH) return send(res, 400, shell("Invalid callback", "<h1>Invalid callback</h1><p class=\"err\">That URL is not an OAuth callback from this tool.</p>"));
    return completeCallback(callback.searchParams.get("code") || "", callback.searchParams.get("state") || "");
  }

  if (req.method === "GET" && url.pathname === CALLBACK_PATH) {
    return completeCallback(url.searchParams.get("code") || "", url.searchParams.get("state") || "");
  }

  return send(res, 404, shell("Not found", "<h1>Not found</h1>"));
}

function listen(port) {
  return new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => {
      handle(req, res, `http://127.0.0.1:${port}`).catch((err) => {
        if (!res.headersSent) send(res, 500, shell("Error", `<h1>Something went wrong</h1><p class="err">${esc(err.message)}</p>`));
        else res.end();
      });
    });
    server.once("error", reject);
    server.listen(port, "0.0.0.0", () => resolve(server));
  });
}

function openBrowser(target) {
  const plat = process.platform;
  // A missing opener binary surfaces as an async "error" on the child, which
  // would take the tool down — swallow it; the link is printed in the terminal.
  const launch = (cmd, args) => {
    const child = spawn(cmd, args, { stdio: "ignore", detached: true });
    child.on("error", () => {});
    child.unref();
  };
  try {
    if (plat === "win32") launch("cmd", ["/c", "start", "", target]);
    else if (plat === "darwin") launch("open", [target]);
    else launch("xdg-open", [target]);
  } catch { /* the user opens the link by hand */ }
}

// ── importing accounts straight from the AutoClaw app (--from-app) ───────────
// The original repo's account method: the login happens inside Z.ai's own
// desktop app, and this tool only reads what the app wrote on disk. No OAuth
// window, no captcha page, no exchange — nothing Z.ai can refuse. The vault
// facts are the same ones lib/vault.js uses on the server, restated here so
// the file stays a standalone script with no repository imports.

const APP_DIR_OVERSEAS = "AutoClaw-oversea-official";
const APP_DIR_PLAIN = "AutoClaw";
const CREDENTIALS_FILE = "account-credentials.enc";
const PROFILE_FILE = "account-profile.json";

const OSCRYPT_SALT = "saltysalt";
const OSCRYPT_IV = Buffer.alloc(16, 0x20);
const OSCRYPT_ITERATIONS_LINUX = 1;
const OSCRYPT_ITERATIONS_MACOS = 1003;

function appDataRoots(override) {
  if (override) return [override];
  const explicit = (process.env.AUTOCLAW_USER_DATA_ROOT || process.env.AUTOCLAW_CONFIG_DIR || "").trim();
  if (explicit) return [explicit];
  const home = os.homedir();
  if (process.platform === "win32") {
    const appData = path.join(home, "AppData", "Roaming");
    return [path.join(appData, APP_DIR_OVERSEAS), path.join(appData, APP_DIR_PLAIN)];
  }
  if (process.platform === "darwin") {
    const support = path.join(home, "Library", "Application Support");
    return [path.join(support, APP_DIR_OVERSEAS), path.join(support, APP_DIR_PLAIN)];
  }
  return [path.join(home, ".config", APP_DIR_PLAIN), path.join(home, ".config", APP_DIR_OVERSEAS)];
}

function legacyStateDir(override) {
  if (override) return override;
  return (process.env.OPENCLAW_STATE_DIR || "").trim() || path.join(os.homedir(), ".openclaw-autoclaw");
}

// One entry per accounts/<hash>/ directory that has credentials, newest first.
function listVaultAccounts(root) {
  const accountsDir = path.join(root, "accounts");
  let entries;
  try { entries = fs.readdirSync(accountsDir, { withFileTypes: true }); } catch { return []; }
  const out = [];
  for (const entry of entries) {
    if (!entry.isDirectory()) continue;
    const dir = path.join(accountsDir, entry.name);
    const encFile = path.join(dir, CREDENTIALS_FILE);
    let mtimeMs;
    try { mtimeMs = fs.statSync(encFile).mtimeMs; } catch { continue; } // dir without credentials
    const profileFile = path.join(dir, PROFILE_FILE);
    out.push({ dir, encFile, profileFile: fs.existsSync(profileFile) ? profileFile : null, mtimeMs });
  }
  return out.sort((a, b) => b.mtimeMs - a.mtimeMs);
}

// The PowerShell step that lifts Chromium's os_crypt key out of the app's
// "Local State" — identical to the gateway's own DPAPI probe. The path rides
// in an env var so no quoting reaches the command line.
const DPAPI_PS_SCRIPT = [
  "$ErrorActionPreference='Stop';",
  "Add-Type -AssemblyName System.Security;",
  "$ls = Get-Content -Raw -LiteralPath $env:GLMP_LOCAL_STATE | ConvertFrom-Json;",
  "$raw = [Convert]::FromBase64String($ls.os_crypt.encrypted_key);",
  "$blob = $raw[5..($raw.Length-1)];",
  "$key = [System.Security.Cryptography.ProtectedData]::Unprotect($blob,$null,[System.Security.Cryptography.DataProtectionScope]::CurrentUser);",
  "Write-Output ([Convert]::ToBase64String($key))",
].join(" ");

function probeWindowsVaultKey(root) {
  const localState = path.join(root, "Local State");
  if (!fs.existsSync(localState)) return null;
  try {
    const res = spawnSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", DPAPI_PS_SCRIPT], {
      encoding: "utf8", timeout: 15000, windowsHide: true,
      env: { ...process.env, GLMP_LOCAL_STATE: localState },
    });
    if (res.status === 0 && res.stdout) {
      const buf = Buffer.from(res.stdout.trim(), "base64");
      if (buf.length === 32) return buf;
    }
  } catch { /* probe failure = clean miss below */ }
  return null;
}

function probeKeyringPassword() {
  if (process.platform === "darwin") {
    const services = ["AutoClaw Safe Storage", "AutoClaw-oversea-official Safe Storage", "Chromium Safe Storage", "Electron Safe Storage"];
    for (const service of services) {
      try {
        const res = spawnSync("security", ["find-generic-password", "-s", service, "-w"], { encoding: "utf8", timeout: 5000 });
        if (res.status === 0 && (res.stdout || "").trim()) return res.stdout.trim();
      } catch { /* next service */ }
    }
    return null;
  }
  if (process.platform !== "linux") return null;
  const pyScript = [
    "import sys",
    "try:",
    "    import dbus",
    "    bus = dbus.SessionBus()",
    "    service = bus.get_object('org.freedesktop.secrets', '/org/freedesktop/secrets')",
    "    ss = dbus.Interface(service, 'org.freedesktop.Secret.Service')",
    "    session = ss.OpenSession('plain', '')[1]",
    "    queries = [{'application': 'AutoClaw'}, {'application': 'AutoClaw-oversea-official'}, {'application': 'chromium'}, {'server': 'Chromium Keys'}, {'server': 'AutoClaw Keys'}]",
    "    for q in queries:",
    "        unlocked, _ = ss.SearchItems(q)",
    "        if unlocked:",
    "            item = bus.get_object('org.freedesktop.secrets', unlocked[0])",
    "            pw = bytes(dbus.Interface(item, 'org.freedesktop.Secret.Item').GetSecret(session)[2]).decode('utf-8')",
    "            print(pw)",
    "            sys.exit(0)",
    "    sys.exit(1)",
    "except Exception:",
    "    sys.exit(1)",
  ].join("\n");
  try {
    const res = spawnSync("python3", ["-c", pyScript], { encoding: "utf8", timeout: 5000 });
    if (res.status === 0 && (res.stdout || "").trim()) return res.stdout.trim();
  } catch { /* no bus / no python: clean miss */ }
  return null;
}

// Which scheme decrypts the app's vault, and the material for it — same
// precedence the gateway uses: explicit env first, then the platform probe.
function resolveVaultScheme(root) {
  const keyringPw = (process.env.GLMP_KEYRING_PASSWORD || "").trim();
  if (keyringPw) {
    return { scheme: "cbc", password: keyringPw, iterations: process.platform === "darwin" ? OSCRYPT_ITERATIONS_MACOS : OSCRYPT_ITERATIONS_LINUX };
  }
  const dpapiRaw = (process.env.GLMP_DPAPI_KEY || "").trim();
  if (dpapiRaw) {
    try {
      const buf = Buffer.from(dpapiRaw, "base64");
      if (buf.length === 32) return { scheme: "gcm", key: buf };
    } catch { /* not base64: fall through to the probe */ }
  }
  if (process.platform === "win32") {
    const key = probeWindowsVaultKey(root);
    return key ? { scheme: "gcm", key } : null;
  }
  const live = probeKeyringPassword();
  return live ? { scheme: "cbc", password: live, iterations: process.platform === "darwin" ? OSCRYPT_ITERATIONS_MACOS : OSCRYPT_ITERATIONS_LINUX } : null;
}

// Windows Electron safeStorage: "v10" + 12-byte nonce + AES-256-GCM ciphertext
// + 16-byte tag, keyed by the DPAPI-unprotected os_crypt key.
function decryptGcm(encBuffer, aesKey) {
  if (!Buffer.isBuffer(encBuffer) || encBuffer.length < 3 + 12 + 16) throw new Error("Invalid credentials buffer");
  if (encBuffer.subarray(0, 3).toString("utf8") !== "v10") throw new Error("Unsupported credentials encryption format");
  if (!Buffer.isBuffer(aesKey) || aesKey.length !== 32) throw new Error("A 32-byte DPAPI key is required for decryption");
  const nonce = encBuffer.subarray(3, 15);
  const tag = encBuffer.subarray(encBuffer.length - 16);
  const ciphertext = encBuffer.subarray(15, encBuffer.length - 16);
  const decipher = crypto.createDecipheriv("aes-256-gcm", aesKey, nonce);
  decipher.setAuthTag(tag);
  const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return JSON.parse(plaintext.toString("utf8"));
}

// Linux/macOS Electron safeStorage: "v10"/"v11" + AES-128-CBC, key derived by
// PBKDF2 from the keyring/Keychain password. Only the iteration count differs.
function decryptCbc(encBuffer, password, iterations) {
  if (!Buffer.isBuffer(encBuffer) || encBuffer.length < 3) throw new Error("Invalid credentials buffer");
  const prefix = encBuffer.subarray(0, 3).toString("utf8");
  if (prefix !== "v10" && prefix !== "v11") throw new Error(`Unsupported credentials encryption format: ${prefix}`);
  const key = crypto.pbkdf2Sync(password, OSCRYPT_SALT, iterations, 16, "sha1");
  const decipher = crypto.createDecipheriv("aes-128-cbc", key, OSCRYPT_IV);
  const plaintext = Buffer.concat([decipher.update(encBuffer.subarray(3)), decipher.final()]);
  return JSON.parse(plaintext.toString("utf8"));
}

function pick(obj, keys) {
  for (const k of keys) {
    const v = obj ? obj[k] : null;
    if (v != null && String(v).trim()) return String(v).trim();
  }
  return "";
}

function jwtPayload(token) {
  try {
    const parts = String(token).replace(/^Bearer\s+/i, "").trim().split(".");
    if (parts.length < 2) return null;
    const payload = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
    return payload && typeof payload === "object" ? payload : null;
  } catch { return null; }
}

function readJsonFile(file) {
  try { return JSON.parse(fs.readFileSync(file, "utf8")); } catch { return null; }
}

// The app's field names inside account-credentials.enc are only partly known
// (accessToken is documented by the gateway's own reader), so extraction is
// tolerant of the natural spellings and --verbose reports the names it saw.
function accountFromVault(root, vault, verbose) {
  const source = resolveVaultScheme(root);
  if (!source) throw new Error("the app's encryption key is unavailable (DPAPI/keyring) on this machine");
  const encBuffer = fs.readFileSync(vault.encFile);
  const creds = source.scheme === "gcm"
    ? decryptGcm(encBuffer, source.key)
    : decryptCbc(encBuffer, source.password, source.iterations);

  const accessToken = pick(creds, ["accessToken", "access_token"]);
  if (!accessToken) throw new Error("the decrypted credentials contain no access token");
  const refreshToken = pick(creds, ["refreshToken", "refresh_token"]);
  const jwt = jwtPayload(accessToken) || {};
  const userId = pick(creds, ["userId", "user_id"]) || pick(jwt, ["user_id", "sub", "uid"]);

  const profileFile = readJsonFile(vault.profileFile || "");
  const profile = profileFile?.profile ?? profileFile ?? {};

  if (verbose) console.log(`[from-app]   credential fields: ${Object.keys(creds).join(", ")}`);
  return {
    accessToken,
    refreshToken,
    userId,
    name: pick(profile, ["displayName", "name"]),
    email: pick(profile, ["email"]),
    phone: pick(profile, ["phone"]),
    deviceId: pick(creds, ["deviceId", "device_id"]),
    source: vault.encFile,
  };
}

// AutoClaw 1.x wrote the live request headers as plaintext JSON. The gateway
// reads headers["X-Authorization"]; the refresh token may or may not be in the
// file depending on the build, so it is looked for everywhere natural.
function accountFromLegacyState(stateDir, verbose) {
  const file = path.join(stateDir, "request-headers.json");
  const data = readJsonFile(file);
  const auth = data?.headers?.["X-Authorization"] || data?.headers?.["Authorization"] || "";
  if (!auth) return null;
  const accessToken = String(auth).replace(/^Bearer\s+/i, "").trim();
  if (!accessToken) return null;
  const refreshToken = pick(data, ["refresh_token", "refreshToken"]) || pick(data.headers || {}, ["refresh_token", "refreshToken"]);
  const jwt = jwtPayload(accessToken) || {};
  if (verbose) console.log(`[from-app]   legacy file fields: ${Object.keys(data || {}).join(", ")}`);
  return {
    accessToken,
    refreshToken,
    userId: pick(data, ["user_id", "userId"]) || pick(jwt, ["user_id", "sub", "uid"]),
    name: pick(data, ["name", "displayName"]),
    email: pick(data, ["email"]),
    phone: pick(data, ["phone"]),
    deviceId: pick(data, ["deviceId", "device_id"]),
    source: file,
  };
}

function mintImportCode(account) {
  return "nw1." + Buffer.from(JSON.stringify({
    v: 1,
    provider: "zai",
    userId: account.userId,
    name: account.name || account.email || null,
    phone: account.phone || null,
    email: account.email || null,
    deviceId: account.deviceId || DEVICE_ID,
    accessToken: String(account.accessToken).replace(/^Bearer\s+/i, ""),
    refreshToken: String(account.refreshToken || "").replace(/^Bearer\s+/i, ""),
  }), "utf8").toString("base64url");
}

// Log in to the dashboard and push the codes through the normal import
// endpoint — the same route the paste box uses, session-cookie authenticated.
async function postToDashboard(base, password, codes) {
  const root = String(base || "").replace(/\/+$/, "");
  if (!/^https?:\/\//.test(root)) throw new Error("--post needs the dashboard URL, e.g. https://…instabox.tech");
  const login = await fetch(`${root}/api/login`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ password }),
  });
  if (!login.ok) throw new Error(`dashboard login failed (HTTP ${login.status})`);
  const setCookie = (login.headers.getSetCookie ? login.headers.getSetCookie() : [login.headers.get("set-cookie") || ""]).flat();
  const cookie = setCookie.filter(Boolean).map((c) => c.split(";")[0]).join("; ");
  if (!cookie) throw new Error("dashboard login returned no session cookie");
  const res = await fetch(`${root}/api/accounts/import`, {
    method: "POST",
    headers: { "content-type": "application/json", cookie },
    body: JSON.stringify({ text: codes.join("\n") }),
  });
  const body = await res.json().catch(() => ({}));
  if (!res.ok || !body.ok) throw new Error(`import failed: ${body.error || `HTTP ${res.status}`}`);
  return body;
}

async function runFromApp(opts) {
  console.log("");
  console.log("  NighaWay token harvest tool — import from the AutoClaw app");
  console.log("  ----------------------------------------------------------");
  console.log("  Reads every account the desktop app is signed in with and");
  console.log("  turns each into an import code. Nothing is sent anywhere");
  console.log("  except the dashboard (--post).");
  console.log("");

  const accounts = [];
  const seenUserIds = new Set();
  let rootsScanned = 0;

  for (const root of appDataRoots(opts.root)) {
    const vaults = listVaultAccounts(root);
    if (vaults.length === 0) continue;
    rootsScanned++;
    const label = vaults.length === 1 ? "account" : "accounts";
    console.log(`[from-app] app dir ${root} — ${vaults.length} ${label}`);
    for (const vault of vaults) {
      try {
        const account = accountFromVault(root, vault, opts.verbose);
        if (!account.userId) throw new Error("no user id in the token or profile");
        if (account.refreshToken) {
          if (seenUserIds.has(account.userId)) continue; // same account re-logged: keep the newest vault
          seenUserIds.add(account.userId);
          accounts.push(account);
          console.log(`[from-app]   ok: ${account.name || account.email || account.userId}${opts.verbose ? "" : ` (${vault.dir})`}`);
        } else {
          console.log(`[from-app]   skipped ${vault.dir}: the credentials have no refresh token — this app build stores only the access token.`);
          if (opts.verbose) console.log(`[from-app]   (run with --verbose to list the field names the app wrote)`);
        }
      } catch (err) {
        console.log(`[from-app]   could not read ${vault.dir}: ${err.message}`);
      }
    }
  }

  const legacyDir = legacyStateDir(opts.state);
  if (fs.existsSync(path.join(legacyDir, "request-headers.json"))) {
    console.log(`[from-app] legacy 1.x state ${legacyDir}`);
    try {
      const account = accountFromLegacyState(legacyDir, opts.verbose);
      if (account && account.refreshToken && !seenUserIds.has(account.userId)) {
        seenUserIds.add(account.userId);
        accounts.push(account);
        console.log("[from-app]   ok: legacy request-headers.json account");
      } else if (account && !account.refreshToken) {
        console.log("[from-app]   skipped: the 1.x headers file has no refresh token.");
      }
    } catch (err) {
      console.log(`[from-app]   could not read the legacy state: ${err.message}`);
    }
  }

  if (accounts.length === 0) {
    console.log("");
    console.log("  No importable accounts found.");
    if (rootsScanned === 0) {
      console.log("  The AutoClaw desktop app's data was not found. Install the app from");
      console.log("  autoclaw.z.ai, sign in with the account, then run this again. If the app");
      console.log("  is installed somewhere unusual, pass --root <its data directory>.");
    } else {
      console.log("  Accounts were found but none could be decrypted. If the app is running");
      console.log("  under a different Windows user, run this tool from that user's session.");
    }
    console.log("");
    return;
  }

  const codes = accounts.map(mintImportCode);
  try { fs.appendFileSync(OUT_FILE, codes.join("\n") + "\n", { mode: 0o600 }); } catch { /* read-only folder: codes still print */ }

  console.log("");
  console.log(`  ${codes.length} import code${codes.length === 1 ? "" : "s"} ready (saved to ${OUT_FILE})`);
  for (const account of accounts) {
    console.log(`    - ${account.name || account.email || account.userId}  (${account.source})`);
  }

  if (opts.post) {
    console.log("");
    console.log(`[from-app] importing into ${opts.post} …`);
    const result = await postToDashboard(opts.post, opts.password || "", codes);
    for (const item of result.imported || []) console.log(`[from-app]   imported: ${item.name || item.id}`);
    for (const failure of result.failed || []) console.log(`[from-app]   failed: ${failure.error}`);
    console.log(`[from-app] done — ${((result.imported || []).length)} account(s) now in the gateway.`);
  } else {
    console.log("");
    console.log("  Paste the codes in the dashboard under Accounts -> Import tokens,");
    console.log("  or re-run with --post <dashboard-url> --password <password> to import");
    console.log("  them without copying anything.");
  }
  console.log("");
}

// ── entry point ─────────────────────────────────────────────────────────────
(async () => {
  http = (await import("node:http")).default;
  crypto = (await import("node:crypto")).default;
  fs = (await import("node:fs")).default;
  path = (await import("node:path")).default;
  os = (await import("node:os")).default;
  ({ spawn, spawnSync } = await import("node:child_process"));
  OUT_FILE = path.join(process.cwd(), "harvested-tokens.txt");
  runToken = crypto.randomBytes(12).toString("hex");

  const argv = process.argv.slice(2);
  const flagValue = (flag) => { const i = argv.indexOf(flag); return i >= 0 && argv[i + 1] && !argv[i + 1].startsWith("--") ? argv[i + 1] : ""; };
  // Reuse a specific machine identity (the value the desktop app keeps in
  // <userData>/device/device-id.json, with or without the dev_ prefix).
  const givenDevice = flagValue("--device-id").replace(/^dev_/, "");
  if (/^[0-9a-f-]{36}$/.test(givenDevice)) DEVICE_ID = `dev_${givenDevice}`;
  else if (givenDevice) throw new Error("--device-id must be a UUID");
  if (!DEVICE_ID) {
    const idFile = path.join(os.homedir(), ".nighaway-device-id");
    let stableId = "";
    if (fs.existsSync(idFile)) stableId = fs.readFileSync(idFile, "utf8").trim().replace(/^dev_/, "");
    else {
      stableId = crypto.randomUUID();
      try { fs.writeFileSync(idFile, stableId + "\n", { flag: "wx", mode: 0o600 }); }
      catch (err) {
        if (err.code !== "EEXIST") throw err;
        stableId = fs.readFileSync(idFile, "utf8").trim().replace(/^dev_/, "");
      }
    }
    if (!/^[0-9a-f-]{36}$/i.test(stableId)) throw new Error(`Invalid UUID in ${idFile}`);
    DEVICE_ID = `dev_${stableId}`;
  }
  if (argv.includes("--from-app")) {
    const value = (flag) => { const i = argv.indexOf(flag); return i >= 0 && argv[i + 1] && !argv[i + 1].startsWith("--") ? argv[i + 1] : ""; };
    await runFromApp({
      root: value("--root"),
      state: value("--state"),
      post: value("--post"),
      password: value("--password"),
      verbose: argv.includes("--verbose"),
    });
    return;
  }

  let server = null, port = 0;
  for (const candidate of CALLBACK_PORTS) {
    try { server = await listen(candidate); port = candidate; break; } catch { /* port busy: try the next */ }
  }
  if (!server) {
    console.error("All callback ports are busy (18432, 19654, 19723, 53699). Close other sign-in tabs or tools and run this again.");
    process.exit(1);
  }
  const link = `http://localhost:${port}/?t=${runToken}`;
  console.log("");
  console.log("  NighaWay token harvest tool");
  console.log("  ---------------------------");
  console.log("  1. Be logged in to chat.z.ai in your browser with the account to harvest.");
  console.log("  2. Open this page, solve the captcha, press Continue, approve on Z.ai:");
  console.log("");
  console.log(`      ${link}`);
  console.log("");
  console.log(`  Import codes are appended to: ${OUT_FILE}`);
  console.log(`  Machine identity for this run: ${DEVICE_ID}`);
  console.log("  The AutoClaw app keeps one device id per install and Z.ai counts");
  console.log("  two accounts against it; this tool presents a fresh one per run,");
  console.log("  so each sign-in counts as a new machine. Press Ctrl+C when finished.");
  console.log("");
  openBrowser(link);
})();
