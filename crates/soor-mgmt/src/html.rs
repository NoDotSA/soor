//! Minimal server-rendered views (no scripts): clusters, one cluster.

use serde_json::Value;

fn esc(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '<' => "&lt;".to_owned(),
            '>' => "&gt;".to_owned(),
            '&' => "&amp;".to_owned(),
            '"' => "&quot;".to_owned(),
            '\'' => "&#39;".to_owned(),
            c => c.to_string(),
        })
        .collect()
}

/// `%xx` and `+` decoding for a form field.
pub fn url_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b.get(i) {
            Some(b'+') => out.push(b' '),
            Some(b'%') => {
                let v = b
                    .get(i + 1..i + 3)
                    .and_then(|h| std::str::from_utf8(h).ok())
                    .and_then(|h| u8::from_str_radix(h, 16).ok());
                if let Some(v) = v {
                    out.push(v);
                    i += 2;
                } else {
                    out.push(b'%');
                }
            }
            Some(c) => out.push(*c),
            None => {}
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn page(title: &str, body: &str) -> String {
    format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\"><title>{}</title>\
<style>body{{font:14px system-ui,sans-serif;margin:16px;max-width:1100px}}table{{border-collapse:collapse;width:100%;margin:8px 0 20px}}\
td,th{{border-bottom:1px solid #ddd;padding:4px 6px;text-align:left}}code{{font-size:12px}}.bad{{color:#b00}}nav{{margin-bottom:12px}}nav a,nav form{{margin-right:12px;display:inline}}</style>\
<script src=\"/static/soor.js\" defer></script></head>\
<body><nav><a href=\"/\">Clusters</a><form method=\"post\" action=\"/signout\"><button>Sign out</button></form></nav><h1>{}</h1>{body}</body></html>",
        esc(title),
        esc(title)
    )
}

pub fn login(problem: &str) -> String {
    let p = if problem.is_empty() {
        String::new()
    } else {
        format!("<p class=\"bad\">{}</p>", esc(problem))
    };
    page(
        "SOOR management",
        &format!(
            "{p}<form method=\"post\" action=\"/login\"><label>API token <input name=\"token\" type=\"password\" size=\"70\"></label> <button>Sign in</button></form>"
        ),
    )
}

pub fn error(msg: &str) -> String {
    page(
        "SOOR management",
        &format!("<p class=\"bad\">{}</p>", esc(msg)),
    )
}

fn s(v: &Value, k: &str) -> String {
    match v.get(k) {
        Some(Value::String(x)) => x.clone(),
        Some(x) => x.to_string(),
        None => String::new(),
    }
}

fn short(id: &str) -> String {
    id.get(..12).unwrap_or(id).to_owned()
}

pub fn clusters(v: &Value) -> String {
    let rows: String = v
        .as_array()
        .map(|a| {
            a.iter()
                .map(|c| {
                    let name = s(c, "name");
                    format!(
                        "<tr><td><a href=\"/clusters/{0}\">{0}</a></td><td>{1}</td></tr>",
                        esc(&name),
                        if c.get("reachable").and_then(Value::as_bool) == Some(true) {
                            "reachable"
                        } else {
                            "<span class=\"bad\">no DR reachable</span>"
                        }
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    page(
        "SOOR clusters",
        &format!("<table><tr><th>Cluster</th><th>State</th></tr>{rows}</table>"),
    )
}

fn table(v: &Value, key: &str, cols: &[(&str, &str)]) -> String {
    let head: String = cols
        .iter()
        .map(|(_, h)| format!("<th>{}</th>", esc(h)))
        .collect();
    let rows: String = v
        .get(key)
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .map(|r| {
                    let cells: String = cols
                        .iter()
                        .map(|(k, _)| {
                            let x = s(r, k);
                            let x = if x.len() == 64 { short(&x) } else { x };
                            format!("<td>{}</td>", esc(&x))
                        })
                        .collect();
                    format!("<tr>{cells}</tr>")
                })
                .collect()
        })
        .unwrap_or_default();
    format!("<table><tr>{head}</tr>{rows}</table>")
}

pub fn cluster(v: &Value, role: &str) -> String {
    let l = v.get("licence").cloned().unwrap_or_default();
    let mut b = format!(
        "<p>Cluster <code>{}</code>, software {}, key {}, pushed update {}</p><p>Licence: {} — {} agents in use, {} allowed</p>",
        esc(&s(v, "cluster_id")),
        esc(&s(v, "software")),
        esc(&s(v, "key_id")),
        esc(&if s(v, "update_version").is_empty() {
            "none".into()
        } else {
            s(v, "update_version")
        }),
        esc(&s(&l, "standing")),
        esc(&s(&l, "agents_in_use")),
        esc(&s(&l, "agent_limit")),
    );
    b.push_str("<h2>DRs</h2>");
    b.push_str(&table(
        v,
        "drs",
        &[
            ("node", "Node"),
            ("address", "Address"),
            ("removed", "Removed"),
            ("immutable", "Immutable"),
            ("log_seq", "Log"),
        ],
    ));
    b.push_str("<h2>Agents</h2>");
    b.push_str(&table(
        v,
        "agents",
        &[
            ("node", "Node"),
            ("hostname", "Host"),
            ("revoked", "Revoked"),
            ("retired", "Retired"),
        ],
    ));
    b.push_str("<h2>Versions</h2>");
    b.push_str(&table(
        v,
        "versions",
        &[
            ("node", "Node"),
            ("software", "Release"),
            ("agent", "Agent"),
        ],
    ));
    b.push_str("<h2>Restore tests</h2>");
    b.push_str(&table(
        v,
        "verified",
        &[
            ("agent", "Agent"),
            ("level", "Level"),
            ("ok", "OK"),
            ("problem", "Problem"),
        ],
    ));
    let name = s(v, "cluster");
    if role == "auditor" || role == "admin" {
        b.push_str(&format!(
            "<p><a href=\"/clusters/{0}/requests\">Requests</a> · <a href=\"/clusters/{0}/audit\">Audit log</a></p>",
            esc(&name)
        ));
    }
    b.push_str("<h2>Restores</h2>");
    b.push_str(&table(
        v,
        "restores",
        &[
            ("request_id", "Request"),
            ("agent", "Machine"),
            ("snapshot_id", "Snapshot"),
            ("target", "Into"),
            ("state", "State"),
            ("progress", "Progress"),
            ("restored", "Restored"),
            ("failed", "Failed"),
        ],
    ));
    if role == "admin" {
        b.push_str(&format!(
            "<form id=\"restore\" data-cluster=\"{}\"><input name=\"agent\" placeholder=\"machine ID (hex)\" size=\"40\"> <input name=\"snapshot\" placeholder=\"snapshot ID (hex)\" size=\"34\"> <input name=\"target\" placeholder=\"absolute directory on that machine\" size=\"30\"> <select name=\"existing\"><option>skip</option><option>keep-both</option><option>overwrite</option><option>overwrite-if-newer</option></select><br><textarea name=\"paths\" rows=\"2\" cols=\"80\" placeholder=\"paths to restore, one per line (empty: all)\"></textarea><br><button>Request restore (sign with passkey)</button></form><p id=\"status\"></p>",
            esc(&s(v, "cluster"))
        ));
    }
    if role == "admin" {
        b.push_str(&actions(&name));
    }
    b.push_str("<h2>Alerts</h2>");
    b.push_str(&table(
        v,
        "alerts",
        &[
            ("time_ms", "Time"),
            ("severity", "Severity"),
            ("source", "Source"),
            ("summary", "Summary"),
        ],
    ));
    b.push_str("<h2>Users</h2>");
    b.push_str(&table(
        v,
        "users",
        &[("name", "Name"), ("role", "Role"), ("id", "ID")],
    ));
    b.push_str("<h2>Snapshots</h2>");
    b.push_str(&table(
        v,
        "snapshots",
        &[
            ("snapshot_id", "Snapshot"),
            ("agent", "Agent"),
            ("priority", "Priority"),
            ("committed_ms", "Committed"),
            ("partial", "Partial"),
        ],
    ));
    page(&format!("Cluster {}", s(v, "cluster")), &b)
}

pub fn sign_in(clusters: &[String]) -> String {
    let opts: String = clusters
        .iter()
        .map(|c| format!("<option>{}</option>", esc(c)))
        .collect();
    let body = format!(
        "<p><label>Cluster <select id=\"cluster\">{opts}</select></label> <button id=\"signin\">Sign in with a passkey</button></p>\
<p id=\"status\"></p><hr><form method=\"post\" action=\"/login\"><label>Or an API token <input name=\"token\" type=\"password\" size=\"70\"></label> <button>Use token</button></form>\
<p><a href=\"/register\">Register a passkey</a></p>"
    );
    page("Sign in", &body).replace("<nav>", "<nav hidden>")
}

pub fn register() -> String {
    page(
        "Register a passkey",
        "<p>Creates a passkey for this management on your device and shows the line an admin adds to the cluster (<code>soor-dr admin user-add --passkey ...</code> or <code>admin add --passkey ...</code>). Nothing is stored here.</p>\
<p><label>Your name <input id=\"username\"></label> <button id=\"register\">Create passkey</button></p><pre id=\"passkey\"></pre><p id=\"status\"></p>",
    )
    .replace("<nav>", "<nav hidden>")
}

pub fn requests(cluster: &str, v: &Value, admin: bool) -> String {
    let rows: String = v
        .as_array()
        .map(|a| {
            a.iter()
                .map(|r| {
                    let id = s(r, "request_id");
                    let pending = s(r, "state") == "pending";
                    let buttons = if admin && pending {
                        format!(
                            "<button class=\"act\" data-action=\"approve\" data-id=\"{0}\">Approve</button> <button class=\"act\" data-action=\"cancel\" data-id=\"{0}\">Cancel</button>",
                            esc(&id)
                        )
                    } else {
                        String::new()
                    };
                    format!(
                        "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{}/{}</td><td>{}</td><td>{buttons}</td></tr>",
                        esc(&short(&id)),
                        esc(&s(r, "entry_type")),
                        esc(&s(r, "reason")),
                        esc(&s(r, "state")),
                        esc(&s(r, "approvals")),
                        esc(&s(r, "required")),
                        esc(&s(r, "deadline_ms")),
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    page(
        &format!("Requests of {cluster}"),
        &format!(
            "<p id=\"status\" data-cluster=\"{}\"></p><table><tr><th>Request</th><th>Action</th><th>Reason</th><th>State</th><th>Approvals</th><th>Deadline</th><th></th></tr>{rows}</table>",
            esc(cluster)
        ),
    )
}

pub fn audit(cluster: &str, v: &Value) -> String {
    let wrapped = serde_json::json!({ "entries": v });
    let t = table(
        &wrapped,
        "entries",
        &[
            ("time_ms", "Time"),
            ("kind", "Entry"),
            ("summary", "What"),
            ("who", "Who read"),
            ("agent", "Machine"),
        ],
    );
    page(
        &format!("Audit log of {cluster}"),
        &format!(
            "<form method=\"get\"><input name=\"kind\" placeholder=\"entry type\"> <input name=\"who\" placeholder=\"user or admin ID (hex)\"> <input name=\"agent\" placeholder=\"machine ID (hex)\"> <button>Filter</button></form>\
<p>Export: <a href=\"/api/v1/clusters/{0}/audit\">JSON</a> · <a href=\"/api/v1/clusters/{0}/audit?format=csv\">CSV</a> (each export is logged)</p>{t}",
            esc(cluster)
        ),
    )
}

/// The dashboard's only script: passkey sign-in, registration and action
/// signing (WebAuthn needs a script; it is served from this origin only).
pub const SCRIPT: &str = r#"'use strict';
const b64u = {
  enc: (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''),
  dec: (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0)),
};
async function post(url, body) {
  const r = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body), credentials: 'same-origin' });
  const v = await r.json();
  if (!r.ok) throw new Error(v.error || r.statusText);
  return v;
}
function say(t) { const s = document.getElementById('status'); if (s) s.textContent = t; }
function assertionBody(cred) {
  return {
    credential_id: b64u.enc(cred.rawId),
    authenticator_data: b64u.enc(cred.response.authenticatorData),
    client_data_json: b64u.enc(cred.response.clientDataJSON),
    signature: b64u.enc(cred.response.signature),
  };
}
async function signIn() {
  const cluster = document.getElementById('cluster').value;
  const s = await post('/api/v1/signin/start', { cluster });
  const cred = await navigator.credentials.get({ publicKey: { challenge: b64u.dec(s.challenge), rpId: s.rp_id, userVerification: 'required' } });
  await post('/api/v1/signin/finish', Object.assign({ nonce: s.nonce }, assertionBody(cred)));
  location.href = '/clusters/' + encodeURIComponent(cluster);
}
async function register() {
  const name = document.getElementById('username').value || 'soor user';
  const cred = await navigator.credentials.create({ publicKey: {
    rp: { id: location.hostname, name: 'SOOR' },
    user: { id: crypto.getRandomValues(new Uint8Array(16)), name, displayName: name },
    challenge: crypto.getRandomValues(new Uint8Array(32)),
    pubKeyCredParams: [{ type: 'public-key', alg: -8 }, { type: 'public-key', alg: -7 }],
    authenticatorSelection: { userVerification: 'required', residentKey: 'preferred' },
    attestation: 'none',
  } });
  const v = await post('/api/v1/passkey', { attestation_object: b64u.enc(cred.response.attestationObject), client_data_json: b64u.enc(cred.response.clientDataJSON) });
  document.getElementById('passkey').textContent = v.passkey;
}
async function act(button) {
  const cluster = document.getElementById('status').dataset.cluster;
  const base = '/api/v1/clusters/' + encodeURIComponent(cluster) + '/action/';
  const reason = button.dataset.action === 'cancel' ? (prompt('Reason') || '') : '';
  const p = await post(base + 'prepare', { action: button.dataset.action, request_id: button.dataset.id, reason });
  if (!confirm('Sign: ' + p.summary + '?')) return;
  const cred = await navigator.credentials.get({ publicKey: {
    challenge: b64u.dec(p.challenge), rpId: p.rp_id, userVerification: 'required',
    allowCredentials: p.allow.map((id) => ({ type: 'public-key', id: b64u.dec(id) })),
  } });
  await post(base + 'finish', Object.assign({ action: p.action }, assertionBody(cred)));
  location.reload();
}
async function requestRestore(form) {
  const cluster = form.dataset.cluster;
  const base = '/api/v1/clusters/' + encodeURIComponent(cluster) + '/action/';
  const f = Object.fromEntries(new FormData(form).entries());
  const p = await post(base + 'prepare', Object.assign({ action: 'restore' }, f));
  if (!confirm('Sign: ' + p.summary + '?')) return;
  const cred = await navigator.credentials.get({ publicKey: {
    challenge: b64u.dec(p.challenge), rpId: p.rp_id, userVerification: 'required',
    allowCredentials: p.allow.map((id) => ({ type: 'public-key', id: b64u.dec(id) })),
  } });
  await post(base + 'finish', Object.assign({ action: p.action }, assertionBody(cred)));
  location.reload();
}
async function signForm(form) {
  const cluster = form.dataset.cluster;
  const base = '/api/v1/clusters/' + encodeURIComponent(cluster) + '/action/';
  const body = { action: form.dataset.action };
  for (const el of form.elements) {
    if (!el.name) continue;
    if (el.type === 'checkbox') { if (el.checked) body[el.name] = 'on'; continue; }
    if (el.type === 'file') {
      const f = el.files[0];
      if (!f) throw new Error('choose a file');
      const buf = new Uint8Array(await f.arrayBuffer());
      body[el.name] = btoa(String.fromCharCode(...buf));
      continue;
    }
    body[el.name] = el.value;
  }
  const p = await post(base + 'prepare', body);
  if (!confirm('Sign: ' + p.summary + '?')) return;
  const cred = await navigator.credentials.get({ publicKey: {
    challenge: b64u.dec(p.challenge), rpId: p.rp_id, userVerification: 'required',
    allowCredentials: p.allow.map((id) => ({ type: 'public-key', id: b64u.dec(id) })),
  } });
  const done = await post(base + 'finish', Object.assign({ action: p.action }, assertionBody(cred)));
  if (done.grant) {
    let out = form.querySelector('pre');
    if (!out) { out = document.createElement('pre'); form.appendChild(out); }
    out.textContent = done.grant + ' (' + done.note + ')';
    return;
  }
  location.reload();
}
document.addEventListener('DOMContentLoaded', () => {
  document.querySelectorAll('form.act-form').forEach((f) => f.addEventListener('submit', (e) => {
    e.preventDefault();
    signForm(f).catch((err) => alert(String(err.message || err)));
  }));
  const rf = document.getElementById('restore');
  if (rf) rf.addEventListener('submit', (e) => { e.preventDefault(); requestRestore(rf).catch((err) => say(String(err.message || err))); });
  const wrap = (f) => (e) => f(e.target).catch((err) => say(String(err.message || err)));
  const si = document.getElementById('signin'); if (si) si.addEventListener('click', wrap(signIn));
  const rg = document.getElementById('register'); if (rg) rg.addEventListener('click', wrap(register));
  document.querySelectorAll('button.act').forEach((b) => b.addEventListener('click', wrap(act)));
});
"#;

/// One action form: `fields` are (name, placeholder or "checkbox:label").
fn form(cluster: &str, action: &str, title: &str, fields: &[(&str, &str)]) -> String {
    let inputs: String = fields
        .iter()
        .map(|(n, p)| match p.strip_prefix("checkbox:") {
            Some(label) => format!(
                "<label><input type=\"checkbox\" name=\"{n}\" value=\"on\"> {}</label> ",
                esc(label)
            ),
            None if *n == "role" => {
                "<select name=\"role\"><option>viewer</option><option>auditor</option></select> "
                    .to_owned()
            }
            None if *n == "file" => "<input type=\"file\" name=\"file\"> ".to_owned(),
            None => format!("<input name=\"{n}\" placeholder=\"{}\"> ", esc(p)),
        })
        .collect();
    format!(
        "<form class=\"act-form\" data-cluster=\"{}\" data-action=\"{action}\"><b>{}</b> {inputs}<label><input type=\"checkbox\" name=\"as_request\" value=\"on\"> as a request</label> <button>Sign</button></form>",
        esc(cluster),
        esc(title)
    )
}

/// Admin actions, each signed with the admin's passkey.
fn actions(cluster: &str) -> String {
    let forms = [
        form(
            cluster,
            "agent-approve",
            "Approve a machine",
            &[("code", "code it shows")],
        ),
        form(
            cluster,
            "agent-succeed",
            "Approve as successor",
            &[
                ("code", "new machine's code"),
                ("old", "old machine ID"),
                ("reason", "reason"),
            ],
        ),
        form(
            cluster,
            "grant",
            "Read grant for soor ui",
            &[("agent", "machine ID")],
        ),
        form(
            cluster,
            "agent-revoke",
            "Revoke a machine",
            &[("agent", "machine ID"), ("reason", "reason")],
        ),
        form(
            cluster,
            "agent-retire",
            "Retire a machine",
            &[
                ("agent", "machine ID"),
                ("reason", "reason"),
                ("keep", "checkbox:keep its snapshots"),
            ],
        ),
        form(
            cluster,
            "dr-approve",
            "Admit a DR",
            &[("code", "join code"), ("immutable", "checkbox:immutable")],
        ),
        form(
            cluster,
            "dr-remove",
            "Remove a DR",
            &[("node", "DR node ID"), ("reason", "reason")],
        ),
        form(
            cluster,
            "token-revoke",
            "Revoke an enrollment token",
            &[("token", "token ID"), ("reason", "reason")],
        ),
        form(
            cluster,
            "user-add",
            "Add a user",
            &[
                ("name", "name"),
                ("role", ""),
                ("passkey", "passkey line from /register"),
            ],
        ),
        form(
            cluster,
            "user-role",
            "Change a user's role",
            &[("user", "user ID"), ("role", "")],
        ),
        form(
            cluster,
            "user-remove",
            "Remove a user",
            &[("user", "user ID"), ("reason", "reason")],
        ),
        form(
            cluster,
            "licence-install",
            "Install a licence",
            &[("file", "")],
        ),
        form(
            cluster,
            "licence-release",
            "Release the licence",
            &[("reason", "reason")],
        ),
        form(
            cluster,
            "alert-target-remove",
            "Remove an alert target",
            &[("target", "target ID")],
        ),
        form(
            cluster,
            "setting",
            "Change a setting",
            &[("key", "e.g. update.version"), ("value", "value")],
        ),
        form(
            cluster,
            "quorum",
            "Quorum mode",
            &[
                ("enabled", "checkbox:on"),
                ("days", "slow track days (7-30)"),
                ("reason", "reason"),
            ],
        ),
    ];
    format!(
        "<h2>Actions</h2><p>Each is signed with your passkey; DRs check the signature. Enrollment tokens, alert targets, key rotation and updates stay on the command line (they need secrets or files this page must not see).</p>{}",
        forms.concat()
    )
}
