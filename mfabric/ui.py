"""Minimalist zero-dependency single-page Mesh Console (`http://127.0.0.1:8788`)."""

from __future__ import annotations

DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>MFabric v0.3 · Local OpenAI Mesh</title>
<style>
  :root {
    --bg: #0b0d12; --card: #121620; --border: #232a3b; --text: #eef1f7;
    --muted: #8b95a7; --amber: #f3ae4b; --green: #5ad09b; --red: #eb6f65; --blue: #6fb2f7;
    --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { background: var(--bg); color: var(--text); font-family: var(--sans); line-height: 1.5; padding: 28px; max-width: 1120px; margin: 0 auto; }
  header { display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid var(--border); padding-bottom: 18px; margin-bottom: 24px; flex-wrap: wrap; gap: 12px; }
  h1 { font-size: 22px; font-weight: 700; letter-spacing: -0.02em; }
  h1 span { color: var(--amber); font-family: var(--mono); font-size: 13px; margin-left: 8px; }
  .endpoint { font-family: var(--mono); font-size: 13px; background: var(--card); border: 1px solid var(--border); padding: 8px 12px; border-radius: 8px; color: var(--green); }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 16px; margin-bottom: 24px; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 18px; }
  h2 { font-size: 14px; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); margin-bottom: 12px; font-family: var(--mono); }
  .sas { font-family: var(--mono); font-size: 16px; color: var(--amber); background: rgba(243,174,75,0.1); padding: 8px 10px; border-radius: 6px; margin: 8px 0; display: inline-block; }
  button { background: var(--amber); color: #151006; border: none; border-radius: 7px; padding: 7px 14px; font-weight: 600; cursor: pointer; font-size: 13px; margin-right: 8px; }
  button.danger { background: transparent; border: 1px solid var(--red); color: var(--red); }
  .badge { font-family: var(--mono); font-size: 11px; padding: 2px 7px; border-radius: 99px; border: 1px solid var(--border); }
  .ok { color: var(--green); border-color: rgba(90,208,155,0.35); }
  .warn { color: var(--amber); border-color: rgba(243,174,75,0.35); }
  .off { color: var(--red); border-color: rgba(235,111,101,0.35); }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { text-align: left; padding: 9px 8px; border-bottom: 1px solid var(--border); font-family: var(--mono); }
  th { color: var(--muted); font-weight: 500; font-size: 11px; text-transform: uppercase; }
  .muted { color: var(--muted); font-size: 13px; }
</style>
</head>
<body>
<header>
  <div>
    <h1>MFabric <span>v0.3 · mTLS 1.3 Mesh</span></h1>
    <div class="muted" id="fabric-meta">Loading fabric state...</div>
  </div>
  <div class="endpoint" id="openai-url">OPENAI_BASE_URL=http://127.0.0.1:8788/v1</div>
</header>

<div id="auth-box" class="card" style="display:none;margin-bottom:20px;border-color:var(--amber)">
  <h2>Bearer API Key Required</h2>
  <p class="muted" style="margin-bottom:10px">This host requires <code>MFABRIC_API_KEY</code> for <code>/v1/*</code> and <code>/api/*</code> requests.</p>
  <form id="auth-form" style="display:flex;gap:8px;flex-wrap:wrap">
    <input id="api-key-input" type="password" placeholder="Enter MFABRIC_API_KEY" style="background:var(--bg);color:var(--text);border:1px solid var(--border);border-radius:7px;padding:7px 10px;font-family:var(--mono);min-width:260px">
    <button type="submit">Unlock Console</button>
  </form>
</div>

<div id="pending-box" class="card" style="display:none;margin-bottom:20px;border-color:var(--amber)">
  <h2>Pending Device Approvals</h2>
  <div id="pending-list"></div>
</div>

<div class="card" style="margin-bottom:20px">
  <h2>Mesh Compute Nodes</h2>
  <table>
    <thead><tr><th>Node</th><th>Security</th><th>Hardware / State</th><th>Models</th><th>Speed</th><th>Action</th></tr></thead>
    <tbody id="nodes-body"></tbody>
  </table>
</div>

<div class="card">
  <h2>Recent Dual-Signed Execution Receipts</h2>
  <table>
    <thead><tr><th>Receipt</th><th>Node</th><th>Model</th><th>Tokens</th><th>Speed</th><th>Transport &amp; Signatures</th></tr></thead>
    <tbody id="receipts-body"></tbody>
  </table>
</div>

<script>
function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}
function authHeaders() {
  const k = sessionStorage.getItem('mfabric_api_key') || '';
  return k ? {'Authorization': 'Bearer ' + k} : {};
}
async function postJson(url, body) {
  const r = await fetch(url, {
    method: 'POST',
    headers: {'Content-Type': 'application/json', ...authHeaders()},
    body: JSON.stringify(body),
  });
  if (r.status === 401) {
    document.getElementById('auth-box').style.display = 'block';
    return;
  }
  await refresh();
}
async function refresh() {
  try {
    const r = await fetch('/api/status', {headers: authHeaders()});
    if (r.status === 401) {
      document.getElementById('auth-box').style.display = 'block';
      document.getElementById('fabric-meta').textContent = 'Locked · Enter MFABRIC_API_KEY below';
      return;
    }
    document.getElementById('auth-box').style.display = 'none';
    const s = await r.json();
    document.getElementById('fabric-meta').textContent = `Fabric ${s.fabric_id} · Join URL: ${s.join_url} (or run 'mfab join' on any LAN machine)`;
    document.getElementById('openai-url').textContent = `OPENAI_BASE_URL=${s.openai_base_url}`;

    const pbox = document.getElementById('pending-box');
    const plist = document.getElementById('pending-list');
    if (s.pending_requests && s.pending_requests.length) {
      pbox.style.display = 'block';
      plist.innerHTML = s.pending_requests.map(p => `
        <div style="padding:8px 0;border-top:1px solid var(--border)">
          <div><b>${esc(p.peer_label)}</b> (${esc(p.peer_id)}) @ ${esc(p.host)}:${esc(p.port)}</div>
          <div class="sas">${esc(p.sas_phrase)}</div>
          <div>
            <button data-approve="${esc(p.request_id)}">Approve &amp; Issue mTLS Cert</button>
            <button class="danger" data-reject="${esc(p.request_id)}">Reject</button>
          </div>
        </div>
      `).join('');
    } else {
      pbox.style.display = 'none';
    }

    document.getElementById('nodes-body').innerHTML = (s.nodes || []).map(n => {
      const t = n.telemetry || {};
      const statusBadge = n.revoked ? '<span class="badge off">revoked</span>' : (n.healthy ? '<span class="badge ok">online</span>' : '<span class="badge off">offline</span>');
      const sec = n.is_local ? 'loopback' : `mTLS 1.3 (${esc(n.mtls_pinned_cert_sha256)}…)`;
      const pwr = t.on_battery ? ` · <span class="badge warn">battery ${esc(t.battery_percent ?? '?')}%</span>` : '';
      const hw = `${esc(t.gpu_name || t.gpu_backend || 'CPU')} ${t.vram_total_mb ? '(' + Math.round(t.vram_total_mb/1024*10)/10 + ' GB)' : ''} · ${esc(t.state || 'idle')}${pwr}`;
      const models = (n.models || []).map(m => esc(m.id)).join(', ') || '<span class="muted">none detected</span>';
      const btn = (!n.is_local && !n.revoked) ? `<button class="danger" data-revoke="${esc(n.peer_id)}">Revoke</button>` : '';
      return `<tr><td>${esc(n.peer_id)} ${statusBadge}</td><td>${sec}</td><td>${hw}</td><td>${models}</td><td>${n.ewma_tok_per_s || 0} tok/s</td><td>${btn}</td></tr>`;
    }).join('');

    document.getElementById('receipts-body').innerHTML = (s.recent_receipts || []).map(rc => {
      const sig = rc.dual_signed ? '<span class="badge ok">Helper + Host Ed25519</span>' : '<span class="badge warn">Host Ed25519</span>';
      const tls = rc.transport && rc.transport.tls_version ? esc(rc.transport.tls_version) : 'loopback';
      return `<tr><td>${esc(rc.receipt_id.slice(0,14))}…</td><td>${esc(rc.peer_id)}</td><td>${esc(rc.model_label)}</td><td>${rc.prompt_tokens}+${rc.completion_tokens}</td><td>${rc.tok_per_s} tok/s</td><td>${tls} · ${sig}</td></tr>`;
    }).join('') || '<tr><td colspan="6" class="muted">No requests routed yet. Point Cursor, Continue, OMP, or OpenAI SDK at /v1.</td></tr>';
  } catch (_e) {}
}
document.addEventListener('click', e => {
  const t = e.target;
  if (t.dataset.approve) postJson('/api/approve', {identifier: t.dataset.approve});
  if (t.dataset.reject) postJson('/api/reject', {identifier: t.dataset.reject});
  if (t.dataset.revoke) postJson('/api/revoke', {peer_id: t.dataset.revoke});
});
document.getElementById('auth-form').addEventListener('submit', e => {
  e.preventDefault();
  sessionStorage.setItem('mfabric_api_key', document.getElementById('api-key-input').value.trim());
  refresh();
});
refresh();
setInterval(refresh, 3000);
</script>
</body>
</html>
"""
