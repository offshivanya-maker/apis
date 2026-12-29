const SIGNATURE_TEXT = "Api by @Xenopias";

const UPSTREAM_MAP = {
  mobile: "/xenox/mobile",
  id: "/xenox/id",
  email: "/xenox/email",
  name: "/xenox/name"
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8" }
  });
}

function randomHex(bytes = 8) {
  const arr = new Uint8Array(bytes);
  crypto.getRandomValues(arr);
  return [...arr].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function hmacSha256Hex(secret, message) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(message));
  return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function buildShiftingSignedPayload(secret, dataObj) {
  const nonce = randomHex(8);
  const digest = await hmacSha256Hex(secret, JSON.stringify(dataObj) + nonce);

  const entries = [
    ["meta", dataObj],
    ["sig_slot", { tag: SIGNATURE_TEXT, nonce, pos: parseInt(nonce.slice(0, 2), 16) % 5 }]
  ];

  const ordered = digest.charCodeAt(0) % 2 === 0 ? entries : [...entries].reverse();
  const body = Object.fromEntries(ordered);

  const canonical = JSON.stringify({
    sign: SIGNATURE_TEXT,
    nonce,
    order: ordered.map(([k]) => k),
    data: dataObj
  });
  const mac = await hmacSha256Hex(secret, canonical);

  return {
    ...body,
    _guard: { nonce, order: ordered.map(([k]) => k), mac }
  };
}

function isAdmin(req, env) {
  const url = new URL(req.url);
  const token = req.headers.get("x-admin-key") || url.searchParams.get("admin_key") || "";
  return Boolean(env.ADMIN_SECRET && token === env.ADMIN_SECRET);
}

function adminHtml() {
  return `<!doctype html><html><head><meta charset="utf-8"><title>@Xenopias Admin</title>
<style>body{font-family:sans-serif;max-width:900px;margin:30px auto;padding:12px}input,select,button{padding:8px;margin:4px}table{width:100%;border-collapse:collapse;margin-top:16px}th,td{border:1px solid #ccc;padding:8px;text-align:left}</style>
</head><body>
<h2>@Xenopias Worker Admin</h2>
<div><input id="ak" type="password" placeholder="ADMIN_SECRET"><button onclick="loadApis()">Load</button></div>
<form onsubmit="createApi(event)">
  <select id="type"><option>mobile</option><option>id</option><option>email</option><option>name</option></select>
  <input id="slug" placeholder="slug (optional)">
  <input id="limit" type="number" value="100">
  <input id="days" type="number" value="30">
  <button type="submit">Create</button>
</form>
<pre id="msg"></pre>
<table><thead><tr><th>Endpoint</th><th>Key</th><th>Usage</th><th>Expiry</th><th>Action</th></tr></thead><tbody id="rows"></tbody></table>
<script>
const h = () => ({ "content-type": "application/json", "x-admin-key": document.getElementById("ak").value });
async function loadApis(){
  const r = await fetch("/admin/keys", { headers: h() });
  const d = await r.json();
  if(!r.ok) return msg.textContent = d.error || "Auth failed";
  rows.innerHTML = (d.apis||[]).map(a => \`<tr>
    <td>/v1/\${a.slug} (\${a.type})</td>
    <td><code>\${a.key}</code></td>
    <td>\${a.used} / \${a.limit}</td>
    <td>\${new Date(a.expiresAt).toLocaleDateString()}</td>
    <td>
      <button onclick="patchApi('\${a.slug}',{addLimit:100})">+100</button>
      <button onclick="patchApi('\${a.slug}',{validDays:30})">+30d</button>
      <button onclick="patchApi('\${a.slug}',{resetUsage:true})">Reset</button>
      <button onclick="patchApi('\${a.slug}',{active:\${!a.active}})">\${a.active?"Disable":"Enable"}</button>
    </td></tr>\`).join("");
}
async function createApi(e){
  e.preventDefault();
  const r = await fetch("/admin/keys", { method:"POST", headers:h(), body:JSON.stringify({
    type: type.value, slug: slug.value, limit: Number(limit.value), validDays: Number(days.value)
  })});
  const d = await r.json();
  msg.textContent = r.ok ? "Created: /v1/" + d.api.slug + " | key=" + d.api.key : (d.error || "Error");
  if(r.ok) loadApis();
}
async function patchApi(slug, body){
  await fetch("/admin/keys", { method:"PATCH", headers:h(), body:JSON.stringify({ slug, ...body }) });
  loadApis();
}
</script></body></html>`;
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const path = url.pathname;

    if (path === "/" || path === "/admin") {
      return new Response(adminHtml(), { headers: { "content-type": "text/html; charset=utf-8" } });
    }

    if (path === "/admin/keys") {
      if (!isAdmin(req, env)) return json({ error: "Unauthorized" }, 401);

      if (req.method === "GET") {
        const slugs = (await env.XENOPIAS_KV.get("slugs", "json")) || [];
        const apis = [];
        for (const slug of slugs) {
          const cfg = await env.XENOPIAS_KV.get(`api:${slug}`, "json");
          if (cfg) {
            const used = Number((await env.XENOPIAS_KV.get(`used:${cfg.key}`)) || 0);
            apis.push({ ...cfg, used });
          }
        }
        return json({ apis });
      }

      if (req.method === "POST") {
        const body = await req.json();
        const type = String(body.type || "").toLowerCase();
        if (!UPSTREAM_MAP[type]) return json({ error: "Invalid type" }, 400);

        const slug = (body.slug || `api_${randomHex(4)}`).replace(/[^a-zA-Z0-9_-]/g, "");
        const key = body.key || `xnp_${randomHex(10)}`;
        const limit = Math.max(1, Number(body.limit || 100));
        const validDays = Math.max(1, Number(body.validDays || 30));
        const cfg = {
          slug,
          type,
          key,
          limit,
          expiresAt: Date.now() + validDays * 86400 * 1000,
          active: true
        };

        const slugs = new Set((await env.XENOPIAS_KV.get("slugs", "json")) || []);
        slugs.add(slug);
        await env.XENOPIAS_KV.put("slugs", JSON.stringify([...slugs]));
        await env.XENOPIAS_KV.put(`api:${slug}`, JSON.stringify(cfg));
        const existingUsed = await env.XENOPIAS_KV.get(`used:${key}`);
        if (existingUsed === null) await env.XENOPIAS_KV.put(`used:${key}`, "0");

        return json({ ok: true, api: cfg });
      }

      if (req.method === "PATCH") {
        const body = await req.json();
        const cfg = await env.XENOPIAS_KV.get(`api:${body.slug}`, "json");
        if (!cfg) return json({ error: "Not found" }, 404);

        if (typeof body.addLimit === "number") cfg.limit += body.addLimit;
        if (typeof body.limit === "number") cfg.limit = Math.max(1, body.limit);
        if (typeof body.validDays === "number") cfg.expiresAt = Date.now() + body.validDays * 86400 * 1000;
        if (typeof body.active === "boolean") cfg.active = body.active;
        if (body.resetUsage) await env.XENOPIAS_KV.put(`used:${cfg.key}`, "0");

        await env.XENOPIAS_KV.put(`api:${cfg.slug}`, JSON.stringify(cfg));
        return json({ ok: true, api: cfg });
      }
    }

    const match = path.match(/^\/v1\/([a-zA-Z0-9_-]+)$/);
    if (match) {
      const slug = match[1];
      const key = url.searchParams.get("key") || "";
      const q = url.searchParams.get("q") || "";

      const cfg = await env.XENOPIAS_KV.get(`api:${slug}`, "json");
      if (!cfg) return json({ error: "API not found", sign: SIGNATURE_TEXT }, 404);
      if (!cfg.active || cfg.key !== key) return json({ error: "Invalid or inactive key", sign: SIGNATURE_TEXT }, 401);
      if (Date.now() > cfg.expiresAt) return json({ error: "Key expired", sign: SIGNATURE_TEXT }, 403);

      const used = Number((await env.XENOPIAS_KV.get(`used:${key}`)) || 0) + 1;
      if (used > cfg.limit) return json({ error: "Request limit exceeded", used, limit: cfg.limit, sign: SIGNATURE_TEXT }, 429);
      await env.XENOPIAS_KV.put(`used:${key}`, String(used));

      const upstreamBase = env.UPSTREAM_BASE || "https://xenopia.up.railway.app";
      const upstreamKey = env.RAILWAY_XENOX_KEY || "xenox";
      const upstreamUrl = `${upstreamBase}${UPSTREAM_MAP[cfg.type]}?q=${encodeURIComponent(q)}&key=${encodeURIComponent(upstreamKey)}`;

      const upstreamRes = await fetch(upstreamUrl);
      const upstreamData = await upstreamRes.json().catch(() => ({ raw: "non-json response" }));

      const payload = await buildShiftingSignedPayload(env.SIGN_SECRET || "change-sign-secret", {
        api: slug,
        type: cfg.type,
        usage: { used, remaining: Math.max(0, cfg.limit - used), limit: cfg.limit },
        expires_at: cfg.expiresAt,
        result: upstreamData
      });

      return json(payload, upstreamRes.status);
    }

    return json({ error: "Not found", sign: SIGNATURE_TEXT }, 404);
  }
};
