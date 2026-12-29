const SIGNATURE_TEXT = "Api by @Xenopias";
const CHANNEL_HANDLE = "@xenopias";
const NOT_FOUND_MESSAGE =
  "Sabhi ki details nhi milti agar apko full details chahiye to @xenopias_owner se contact karke paid details nikalwa sakte hai";
const REDIRECT_URL = "https://www.xenopias.com";
const TAG_KEYS = ["tag", "_tag", "credit", "x_tag", "mark"];

const UPSTREAM_MAP = {
  mobile: "/xenox/mobile",
  id: "/xenox/id",
  email: "/xenox/email",
  name: "/xenox/name"
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: { "content-type": "application/json; charset=utf-8" }
  });
}

function randomHex(bytes = 8) {
  const arr = new Uint8Array(bytes);
  crypto.getRandomValues(arr);
  return [...arr].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function isAdmin(req, env) {
  const url = new URL(req.url);
  const token =
    req.headers.get("x-admin-key") ||
    url.searchParams.get("admin_key") ||
    "";
  return Boolean(env.ADMIN_SECRET && token === env.ADMIN_SECRET);
}

function hashInt(str) {
  let h = 2166136261;
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}

function injectShiftingWatermark(item, seed) {
  const entries = [];
  for (const [k, v] of Object.entries(item || {})) {
    if (
      k === "file_no" ||
      k === "rn" ||
      k === "api" ||
      k === "key" ||
      TAG_KEYS.includes(k)
    ) {
      continue;
    }
    entries.push([k, typeof v === "string" ? v.trim() : v]);
  }

  const h = hashInt(seed);
  const tagKey = TAG_KEYS[h % TAG_KEYS.length];

  const anchors = ["name", "mobile", "address"];
  const preferredAnchor = anchors[h % anchors.length];

  let insertAt = entries.findIndex(([k]) => k === preferredAnchor);
  if (insertAt !== -1) {
    insertAt += 1;
  } else {
    insertAt = entries.length ? h % (entries.length + 1) : 0;
  }

  entries.splice(insertAt, 0, [tagKey, SIGNATURE_TEXT]);
  return Object.fromEntries(entries);
}

function sanitizeResults(upstreamData, nonce) {
  const rawList = Array.isArray(upstreamData?.results)
    ? upstreamData.results
    : Array.isArray(upstreamData)
      ? upstreamData
      : [];

  return rawList.map((item, idx) =>
    injectShiftingWatermark(
      item,
      `${nonce}:${idx}:${item?.mobile || item?.name || ""}`
    )
  );
}

async function safeKvPut(kv, key, value) {
  try {
    await kv.put(key, value);
    return true;
  } catch {
    return false;
  }
}

function adminHtml() {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>@Xenopias Gateway Admin</title>
  <style>
    :root{--bg:#0b0f17;--card:#121826;--line:#232d42;--text:#e6edf7;--muted:#8fa0bc;--acc:#3b82f6;--ok:#10b981;--warn:#f59e0b;--bad:#ef4444}
    *{box-sizing:border-box}
    body{margin:0;background:var(--bg);color:var(--text);font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
    .wrap{max-width:1100px;margin:32px auto;padding:0 16px}
    .card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:20px;margin-bottom:16px}
    .lock{max-width:420px;margin:90px auto}
    h1,h2{margin:0 0 12px;font-size:20px}
    p{margin:0 0 14px;color:var(--muted);font-size:14px}
    .row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
    input,select,button{background:#0c111b;color:var(--text);border:1px solid var(--line);border-radius:10px;padding:10px 12px;font-size:14px}
    input:focus,select:focus{outline:none;border-color:var(--acc)}
    button{background:var(--acc);border:none;font-weight:600;cursor:pointer}
    button.ghost{background:#1a2336;border:1px solid var(--line)}
    button.sm{padding:6px 10px;font-size:12px;border-radius:8px}
    button.warn{background:#2a1f0d;color:var(--warn);border:1px solid #6b4e16}
    button.bad{background:#2b1117;color:#fda4af;border:1px solid #7f1d1d}
    .stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin-bottom:16px}
    .stat{background:#0d1320;border:1px solid var(--line);border-radius:12px;padding:14px}
    .stat .k{font-size:12px;color:var(--muted)}
    .stat .v{font-size:22px;font-weight:700;margin-top:4px}
    table{width:100%;border-collapse:collapse;font-size:13px}
    th,td{padding:11px 10px;border-bottom:1px solid var(--line);text-align:left;vertical-align:middle}
    th{color:var(--muted);font-weight:600;background:#0e1422}
    code{background:#0b101a;padding:3px 7px;border-radius:6px;border:1px solid var(--line);font-size:12px}
    .badge{padding:3px 8px;border-radius:999px;font-size:11px;font-weight:600}
    .ok{background:#062e22;color:#34d399}
    .off{background:#331118;color:#fb7185}
    .bar{height:6px;background:#1e293b;border-radius:99px;overflow:hidden;margin-top:6px;width:110px}
    .bar>i{display:block;height:100%;background:var(--ok)}
    .msg{margin-top:10px;font-size:13px;color:#93c5fd;white-space:pre-wrap}
    .hidden{display:none}
  </style>
</head>
<body>
  <div id="loginBox" class="wrap lock">
    <div class="card">
      <h1>@Xenopias Admin Login</h1>
      <p>Dashboard kholne ke liye apna <b>ADMIN_SECRET</b> enter karo.</p>
      <form id="loginForm" class="row">
        <input id="secretInput" type="password" placeholder="Enter ADMIN_SECRET" style="flex:1" required />
        <button type="submit">Unlock</button>
      </form>
      <div id="loginMsg" class="msg" style="color:#fda4af"></div>
    </div>
  </div>

  <div id="dashBox" class="wrap hidden">
    <div class="card row" style="justify-content:space-between">
      <div>
        <h1 style="margin:0">@Xenopias API Dashboard</h1>
        <p style="margin:4px 0 0">Active keys, limits, aur expiry management</p>
      </div>
      <div class="row">
        <button class="ghost sm" onclick="loadApis()">Refresh</button>
        <button class="bad sm" onclick="logout()">Lock</button>
      </div>
    </div>

    <div class="stats">
      <div class="stat"><div class="k">Total APIs</div><div id="stTotal" class="v">0</div></div>
      <div class="stat"><div class="k">Active APIs</div><div id="stActive" class="v">0</div></div>
      <div class="stat"><div class="k">Total Requests Used</div><div id="stUsed" class="v">0</div></div>
    </div>

    <div class="card">
      <h2>Create New API</h2>
      <form id="createForm" class="row">
        <select id="type">
          <option value="mobile">mobile</option>
          <option value="id">id</option>
          <option value="email">email</option>
          <option value="name">name</option>
        </select>
        <input id="slug" placeholder="slug (optional)" style="width:170px" />
        <input id="limit" type="number" value="100" min="1" style="width:110px" />
        <input id="days" type="number" value="30" min="1" style="width:110px" />
        <button type="submit">Create API</button>
      </form>
      <div id="msg" class="msg"></div>
    </div>

    <div class="card" style="overflow-x:auto">
      <h2>All APIs</h2>
      <table>
        <thead>
          <tr>
            <th>Endpoint</th>
            <th>API Key</th>
            <th>Usage</th>
            <th>Expiry</th>
            <th>Status</th>
            <th>Actions</th>
          </tr>
        </thead>
        <tbody id="rows"></tbody>
      </table>
    </div>
  </div>

  <script>
    let ADMIN_KEY = sessionStorage.getItem("xnp_admin_secret") || "";

    function headers() {
      return { "content-type": "application/json", "x-admin-key": ADMIN_KEY };
    }

    async function unlock(secret) {
      ADMIN_KEY = secret.trim();
      const res = await fetch("/admin/keys", { headers: headers() });
      if (!res.ok) {
        sessionStorage.removeItem("xnp_admin_secret");
        document.getElementById("loginMsg").textContent = "Invalid ADMIN_SECRET";
        return false;
      }
      sessionStorage.setItem("xnp_admin_secret", ADMIN_KEY);
      document.getElementById("loginBox").classList.add("hidden");
      document.getElementById("dashBox").classList.remove("hidden");
      const data = await res.json();
      renderApis(data.apis || []);
      return true;
    }

    function logout() {
      sessionStorage.removeItem("xnp_admin_secret");
      ADMIN_KEY = "";
      document.getElementById("secretInput").value = "";
      document.getElementById("dashBox").classList.add("hidden");
      document.getElementById("loginBox").classList.remove("hidden");
    }

    async function loadApis() {
      const res = await fetch("/admin/keys", { headers: headers() });
      if (res.status === 401) return logout();
      const data = await res.json();
      renderApis(data.apis || []);
    }

    function renderApis(apis) {
      const activeCount = apis.filter(a => a.active && Date.now() <= a.expiresAt).length;
      const totalUsed = apis.reduce((s, a) => s + (a.used || 0), 0);
      document.getElementById("stTotal").textContent = apis.length;
      document.getElementById("stActive").textContent = activeCount;
      document.getElementById("stUsed").textContent = totalUsed;

      const tbody = document.getElementById("rows");
      if (!apis.length) {
        tbody.innerHTML = '<tr><td colspan="6" style="color:#8fa0bc">No APIs created yet.</td></tr>';
        return;
      }

      tbody.innerHTML = apis.map(a => {
        const pct = Math.min(100, Math.round(((a.used || 0) / Math.max(1, a.limit)) * 100));
        const expired = Date.now() > a.expiresAt;
        const isOk = a.active && !expired;
        const expText = new Date(a.expiresAt).toLocaleString();
        const sampleUrl = location.origin + "/v1/" + a.slug + "?q=QUERY&key=" + a.key;

        return \`<tr>
          <td><b>/v1/\${a.slug}</b><div style="color:#8fa0bc;font-size:11px">\${a.type}</div></td>
          <td>
            <code>\${a.key}</code>
            <button class="ghost sm" onclick="copyText('\${sampleUrl}')">Copy URL</button>
          </td>
          <td>
            <div>\${a.used || 0} / \${a.limit}</div>
            <div class="bar"><i style="width:\${pct}%"></i></div>
          </td>
          <td>\${expText}\${expired ? ' <span class="badge off">Expired</span>' : ''}</td>
          <td><span class="badge \${isOk ? 'ok' : 'off'}">\${isOk ? 'Active' : 'Disabled'}</span></td>
          <td class="row">
            <button class="ghost sm" onclick="patchApi('\${a.slug}',{addLimit:100})">+100</button>
            <button class="ghost sm" onclick="patchApi('\${a.slug}',{validDays:30})">+30d</button>
            <button class="warn sm" onclick="patchApi('\${a.slug}',{resetUsage:true})">Reset</button>
            <button class="ghost sm" onclick="patchApi('\${a.slug}',{active:\${!a.active}})">\${a.active ? 'Disable' : 'Enable'}</button>
          </td>
        </tr>\`;
      }).join("");
    }

    function copyText(t) {
      navigator.clipboard?.writeText(t);
      document.getElementById("msg").textContent = "Copied: " + t;
    }

    document.getElementById("loginForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      await unlock(document.getElementById("secretInput").value);
    });

    document.getElementById("createForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const body = {
        type: document.getElementById("type").value,
        slug: document.getElementById("slug").value.trim(),
        limit: Number(document.getElementById("limit").value),
        validDays: Number(document.getElementById("days").value)
      };
      const res = await fetch("/admin/keys", { method: "POST", headers: headers(), body: JSON.stringify(body) });
      const data = await res.json();
      if (!res.ok) {
        document.getElementById("msg").textContent = data.error || "Failed to create API";
        return;
      }
      document.getElementById("slug").value = "";
      document.getElementById("msg").textContent =
        "Created /v1/" + data.api.slug + " | key: " + data.api.key;
      await loadApis();
    });

    async function patchApi(slug, patch) {
      await fetch("/admin/keys", {
        method: "PATCH",
        headers: headers(),
        body: JSON.stringify({ slug, ...patch })
      });
      await loadApis();
    }

    if (ADMIN_KEY) unlock(ADMIN_KEY);
  </script>
</body>
</html>`;
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const path = url.pathname;

    if (path === "/") {
      return Response.redirect(REDIRECT_URL, 302);
    }

    if (path === "/admin") {
      return new Response(adminHtml(), {
        headers: { "content-type": "text/html; charset=utf-8" }
      });
    }

    if (path === "/admin/keys") {
      if (!isAdmin(req, env)) return json({ error: "Unauthorized" }, 401);

      if (req.method === "GET") {
        const apis = [];
        let cursor = undefined;

        do {
          const listRes = await env.XENOPIAS_KV.list({
            prefix: "api:",
            cursor
          });
          for (const entry of listRes.keys) {
            const cfg = await env.XENOPIAS_KV.get(entry.name, "json");
            if (cfg) {
              const used = Number(
                (await env.XENOPIAS_KV.get(`used:${cfg.key}`)) || 0
              );
              apis.push({ ...cfg, used });
            }
          }
          cursor = listRes.list_complete ? undefined : listRes.cursor;
        } while (cursor);

        return json({ apis });
      }

      if (req.method === "POST") {
        const body = await req.json();
        const type = String(body.type || "").toLowerCase();
        if (!UPSTREAM_MAP[type]) return json({ error: "Invalid type" }, 400);

        const slug = (body.slug || `api_${randomHex(4)}`).replace(
          /[^a-zA-Z0-9_-]/g,
          ""
        );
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

        const saved = await safeKvPut(
          env.XENOPIAS_KV,
          `api:${slug}`,
          JSON.stringify(cfg)
        );
        if (!saved) {
          return json({ error: "KV storage full or write limit reached" }, 507);
        }

        const existingUsed = await env.XENOPIAS_KV.get(`used:${key}`);
        if (existingUsed === null) {
          await safeKvPut(env.XENOPIAS_KV, `used:${key}`, "0");
        }

        return json({ ok: true, api: cfg });
      }

      if (req.method === "PATCH") {
        const body = await req.json();
        const cfg = await env.XENOPIAS_KV.get(`api:${body.slug}`, "json");
        if (!cfg) return json({ error: "Not found" }, 404);

        if (typeof body.addLimit === "number") cfg.limit += body.addLimit;
        if (typeof body.limit === "number") {
          cfg.limit = Math.max(1, body.limit);
        }
        if (typeof body.validDays === "number") {
          cfg.expiresAt = Date.now() + validDays * 86400 * 1000;
        }
        if (typeof body.active === "boolean") cfg.active = body.active;
        if (body.resetUsage) {
          await safeKvPut(env.XENOPIAS_KV, `used:${cfg.key}`, "0");
        }

        const saved = await safeKvPut(
          env.XENOPIAS_KV,
          `api:${cfg.slug}`,
          JSON.stringify(cfg)
        );
        if (!saved) {
          return json({ error: "KV storage full or write limit reached" }, 507);
        }

        return json({ ok: true, api: cfg });
      }
    }

    const match = path.match(/^\/v1\/([a-zA-Z0-9_-]+)$/);
    if (match) {
      const slug = match[1];
      const key = url.searchParams.get("key") || "";
      const q = url.searchParams.get("q") || "";

      const cfg = await env.XENOPIAS_KV.get(`api:${slug}`, "json");
      if (!cfg) return json({ error: "API not found" }, 404);
      if (!cfg.active || cfg.key !== key) {
        return json({ error: "Invalid or inactive key" }, 401);
      }
      if (Date.now() > cfg.expiresAt) {
        return json(
          {
            type: cfg.type,
            query: q,
            expiry: new Date(cfg.expiresAt).toISOString(),
            error: "Key expired"
          },
          403
        );
      }

      const used = Number((await env.XENOPIAS_KV.get(`used:${key}`)) || 0) + 1;
      if (used > cfg.limit) {
        return json(
          {
            type: cfg.type,
            query: q,
            expiry: new Date(cfg.expiresAt).toISOString(),
            error: "Request limit exceeded"
          },
          429
        );
      }
      await safeKvPut(env.XENOPIAS_KV, `used:${key}`, String(used));

      const upstreamBase =
        env.UPSTREAM_BASE || "https://xenopia.up.railway.app";
      const upstreamKey = env.RAILWAY_XENOX_KEY || "xenox";
      const upstreamUrl = `${upstreamBase}${UPSTREAM_MAP[cfg.type]}?q=${encodeURIComponent(q)}&key=${encodeURIComponent(upstreamKey)}`;

      const upstreamRes = await fetch(upstreamUrl);
      const upstreamData = await upstreamRes.json().catch(() => ({}));
      const nonce = randomHex(6);
      const results = sanitizeResults(upstreamData, nonce);

      const isNotFound =
        upstreamData?.ok === false ||
        String(upstreamData?.error || "")
          .toLowerCase()
          .includes("not found") ||
        results.length === 0;

      if (isNotFound) {
        return json(
          {
            type: cfg.type,
            query: q,
            expiry: new Date(cfg.expiresAt).toISOString(),
            tag: SIGNATURE_TEXT,
            channel: CHANNEL_HANDLE,
            message: NOT_FOUND_MESSAGE
          },
          404
        );
      }

      return json(
        {
          type: cfg.type,
          query: q,
          expiry: new Date(cfg.expiresAt).toISOString(),
          results
        },
        upstreamRes.status
      );
    }

    return json({ error: "Not found" }, 404);
  }
};
