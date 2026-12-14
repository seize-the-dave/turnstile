const panels = [
  { id: "auth", title: "Authorization code", html: authPanel },
  { id: "token", title: "Tokens", html: tokenPanel },
  { id: "userinfo", title: "UserInfo & logout", html: userinfoPanel },
  { id: "cc", title: "Client credentials", html: ccPanel },
  { id: "device", title: "Device flow", html: devicePanel },
  { id: "ciba", title: "CIBA", html: cibaPanel },
  { id: "exchange", title: "Token exchange", html: exchangePanel },
  { id: "introspect", title: "Introspect & revoke", html: introspectPanel },
  { id: "dcr", title: "Dynamic registration", html: dcrPanel },
  { id: "discovery", title: "Discovery & JWKS", html: discoveryPanel },
  { id: "rs", title: "Resource server", html: rsPanel },
  { id: "advanced", title: "mTLS / SAML", html: advancedPanel },
];

function authPanel() {
  return `
    <p class="hint">Confidential client with optional PKCE (S256), PAR, resource indicator, and step-up parameters.</p>
    <div class="row">
      <div><label>scope</label><input id="auth-scope" value="openid profile" /></div>
    </div>
    <div class="row">
      <div><label>acr_values</label><input id="auth-acr" placeholder="urn:mace:incommon:iap:gold" /></div>
      <div><label>max_age</label><input id="auth-maxage" placeholder="300" /></div>
    </div>
    <div class="row">
      <label><input type="checkbox" id="auth-par" /> Use PAR (push authorize params)</label>
    </div>
    <div class="row">
      <button class="primary" id="btn-login">Sign in (redirect)</button>
    </div>
  `;
}

function tokenPanel() {
  return `
    <div class="row">
      <button class="secondary" id="btn-refresh">Refresh access token</button>
    </div>
  `;
}

function userinfoPanel() {
  return `
    <div class="row">
      <button class="secondary" id="btn-userinfo">GET /userinfo</button>
      <button class="secondary" id="btn-logout">Build logout URL</button>
    </div>
    <pre id="logout-url" class="hint"></pre>
  `;
}

function ccPanel() {
  return `<div class="row"><button class="primary" id="btn-cc">client_credentials</button></div>`;
}

function devicePanel() {
  return `
    <p class="hint">Uses public client <code>tv-device</code>. Approve at AS <code>/device</code>.</p>
    <div class="row">
      <button class="primary" id="btn-device-start">Start device authorization</button>
      <button class="secondary" id="btn-device-poll">Poll token</button>
    </div>
    <pre id="device-out" class="hint"></pre>
  `;
}

function cibaPanel() {
  return `
    <p class="hint">Uses <code>ciba-client</code>. Approve at AS <code>/ciba</code>.</p>
    <div class="row">
      <label>login_hint</label><input id="ciba-login" value="demo-user" />
    </div>
    <div class="row">
      <button class="primary" id="btn-ciba-start">bc_authorize</button>
      <button class="secondary" id="btn-ciba-poll">Poll CIBA token</button>
    </div>
    <pre id="ciba-out" class="hint"></pre>
  `;
}

function exchangePanel() {
  return `
    <p class="hint">Exchanges the current session access token (requires token-exchange grant on demo-client).</p>
    <div class="row"><button class="primary" id="btn-exchange">Token exchange</button></div>
  `;
}

function introspectPanel() {
  return `
    <div class="row">
      <button class="secondary" id="btn-introspect">Introspect (JSON)</button>
      <button class="secondary" id="btn-introspect-jwt">Introspect (JWT)</button>
      <button class="secondary" id="btn-revoke">Revoke access token</button>
    </div>
  `;
}

function dcrPanel() {
  return `
    <p class="hint">POST /register with a minimal web client JSON body.</p>
    <textarea id="dcr-body" rows="8">{
  "client_name": "playground-dcr",
  "redirect_uris": ["http://localhost:9000/callback"],
  "grant_types": ["authorization_code", "refresh_token"],
  "response_types": ["code"],
  "token_endpoint_auth_method": "client_secret_basic"
}</textarea>
    <div class="row"><button class="primary" id="btn-dcr">Register client</button></div>
    <pre id="dcr-out" class="hint"></pre>
  `;
}

function discoveryPanel() {
  return `
    <div class="row">
      <button class="secondary" id="btn-discovery">Fetch discovery</button>
      <button class="secondary" id="btn-jwks">Fetch JWKS</button>
    </div>
    <pre id="discovery-out" class="hint"></pre>
  `;
}

function rsPanel() {
  return `
    <p class="hint">Calls this process as resource server (<code>/api/me</code>, <code>/api/step-up</code>).</p>
    <div class="row">
      <button class="primary" id="btn-api-me">GET /api/me</button>
      <button class="secondary" id="btn-api-step">GET /api/step-up</button>
    </div>
    <pre id="rs-out" class="hint"></pre>
  `;
}

function advancedPanel() {
  return `
    <p class="hint"><strong>mTLS</strong>: certificate-bound tokens and <code>tls_client_auth</code> require a TLS listener and client certificates; not exercised in this browser playground.</p>
    <p class="hint"><strong>SAML2 bearer</strong> and <strong>JAR</strong> signed <code>request</code> objects are implemented on the AS — extend <code>internal/demo/oauth</code> with assertion/JAR signing to try them here.</p>
    <p class="hint"><strong>JWT bearer grant</strong>: configure a trusted issuer JWKS on the AS, then POST assertion to <code>/token</code> from a server panel.</p>
  `;
}

async function api(path, opts = {}) {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    credentials: "same-origin",
    ...opts,
  });
  const trace = res.headers.get("X-Demo-Trace");
  if (trace) {
    try {
      document.getElementById("trace").textContent = JSON.stringify(JSON.parse(trace), null, 2);
    } catch {
      document.getElementById("trace").textContent = trace;
    }
  }
  const body = await res.text();
  let json;
  try {
    json = JSON.parse(body);
  } catch {
    json = { raw: body };
  }
  if (!res.ok) {
    throw Object.assign(new Error(json.error || res.statusText), { json, status: res.status });
  }
  return json;
}

async function refreshSession() {
  try {
    const s = await api("/api/session");
    const box = document.getElementById("session-box");
    if (!s.access_token) {
      box.textContent = "No active session tokens.";
      return;
    }
    box.innerHTML = `<span class="status-ok">access_token</span> (${s.token_type || "Bearer"}) scope=${s.scope || ""}<br/>
      refresh: ${s.refresh_token ? "yes" : "no"} | id_token: ${s.id_token ? "yes" : "no"}`;
  } catch (e) {
    document.getElementById("session-box").textContent = e.message;
  }
}

function mountPanels() {
  const nav = document.getElementById("tabs");
  const host = document.getElementById("panels");
  panels.forEach((p, i) => {
    const btn = document.createElement("button");
    btn.textContent = p.title;
    btn.dataset.id = p.id;
    if (i === 0) btn.classList.add("active");
    btn.onclick = () => {
      nav.querySelectorAll("button").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      host.querySelectorAll(".panel").forEach((el) => el.classList.remove("active"));
      document.getElementById("panel-" + p.id).classList.add("active");
      document.getElementById("panel-title").textContent = p.title;
    };
    nav.appendChild(btn);

    const div = document.createElement("div");
    div.id = "panel-" + p.id;
    div.className = "panel" + (i === 0 ? " active" : "");
    div.innerHTML = p.html();
    host.appendChild(div);
  });
  document.getElementById("panel-title").textContent = panels[0].title;
}

function wireActions() {
  document.getElementById("btn-login").onclick = async () => {
    const body = {
      scope: document.getElementById("auth-scope").value,
      acr_values: document.getElementById("auth-acr").value,
      max_age: document.getElementById("auth-maxage").value,
      use_par: document.getElementById("auth-par").checked,
    };
    const r = await api("/api/auth/start", { method: "POST", body: JSON.stringify(body) });
    window.location.href = r.authorize_url;
  };

  document.getElementById("btn-refresh").onclick = async () => {
    await api("/api/token/refresh", { method: "POST", body: "{}" });
    await refreshSession();
  };

  document.getElementById("btn-userinfo").onclick = async () => {
    const r = await api("/api/userinfo", { method: "POST", body: "{}" });
    document.getElementById("trace").textContent = JSON.stringify(r, null, 2);
  };

  document.getElementById("btn-logout").onclick = async () => {
    const r = await api("/api/logout-url", { method: "GET" });
    document.getElementById("logout-url").textContent = r.url || "(no url)";
    if (r.url) window.open(r.url, "_blank");
  };

  document.getElementById("btn-cc").onclick = async () => {
    await api("/api/client-credentials", { method: "POST", body: "{}" });
    await refreshSession();
  };

  document.getElementById("btn-device-start").onclick = async () => {
    const r = await api("/api/device/start", { method: "POST", body: "{}" });
    document.getElementById("device-out").textContent = JSON.stringify(r, null, 2);
  };
  document.getElementById("btn-device-poll").onclick = async () => {
    const r = await api("/api/device/poll", { method: "POST", body: "{}" });
    document.getElementById("device-out").textContent = JSON.stringify(r, null, 2);
    await refreshSession();
  };

  document.getElementById("btn-ciba-start").onclick = async () => {
    const r = await api("/api/ciba/start", {
      method: "POST",
      body: JSON.stringify({ login_hint: document.getElementById("ciba-login").value }),
    });
    document.getElementById("ciba-out").textContent = JSON.stringify(r, null, 2);
  };
  document.getElementById("btn-ciba-poll").onclick = async () => {
    const r = await api("/api/ciba/poll", { method: "POST", body: "{}" });
    document.getElementById("ciba-out").textContent = JSON.stringify(r, null, 2);
    await refreshSession();
  };

  document.getElementById("btn-exchange").onclick = async () => {
    await api("/api/token-exchange", { method: "POST", body: "{}" });
    await refreshSession();
  };

  document.getElementById("btn-introspect").onclick = async () => {
    const r = await api("/api/introspect", { method: "POST", body: JSON.stringify({ jwt: false }) });
    document.getElementById("trace").textContent = JSON.stringify(r, null, 2);
  };
  document.getElementById("btn-introspect-jwt").onclick = async () => {
    const r = await api("/api/introspect", { method: "POST", body: JSON.stringify({ jwt: true }) });
    document.getElementById("trace").textContent = JSON.stringify(r, null, 2);
  };
  document.getElementById("btn-revoke").onclick = async () => {
    await api("/api/token/revoke", { method: "POST", body: "{}" });
    await refreshSession();
  };

  document.getElementById("btn-dcr").onclick = async () => {
    const raw = document.getElementById("dcr-body").value;
    const r = await api("/api/dcr", { method: "POST", body: raw });
    document.getElementById("dcr-out").textContent = JSON.stringify(r, null, 2);
  };

  document.getElementById("btn-discovery").onclick = async () => {
    const r = await api("/api/discovery", { method: "GET" });
    document.getElementById("discovery-out").textContent = JSON.stringify(r, null, 2);
  };
  document.getElementById("btn-jwks").onclick = async () => {
    const r = await api("/api/jwks", { method: "GET" });
    document.getElementById("discovery-out").textContent = JSON.stringify(r, null, 2);
  };

  document.getElementById("btn-api-me").onclick = async () => {
    const r = await api("/api/proxy/me", { method: "POST", body: "{}" });
    document.getElementById("rs-out").textContent = JSON.stringify(r, null, 2);
  };
  document.getElementById("btn-api-step").onclick = async () => {
    try {
      const r = await api("/api/proxy/step-up", { method: "POST", body: "{}" });
      document.getElementById("rs-out").textContent = JSON.stringify(r, null, 2);
    } catch (e) {
      document.getElementById("rs-out").textContent = JSON.stringify(e.json || e.message, null, 2);
    }
  };
}

(async function init() {
  mountPanels();
  wireActions();
  try {
    const cfg = await api("/api/config");
    document.getElementById("issuer-meta").textContent =
      `issuer ${cfg.issuer} · client ${cfg.client_id} · resource ${cfg.resource}`;
  } catch (_) {}
  await refreshSession();
})();