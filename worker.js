// Cloudflare Worker - Wang Vector VIP keys
// Needs: KV namespace binding "KEYS", secret "ADMIN_PASS"
const ALPHA = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const rnd6 = () => {
  const a = new Uint8Array(6);
  crypto.getRandomValues(a);
  return [...a].map((x) => ALPHA[x % ALPHA.length]).join("");
};

export default {
  async fetch(req, env) {
    const cors = {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Headers": "x-admin-pass",
      "Content-Type": "application/json",
    };
    const send = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: cors });
    if (req.method === "OPTIONS") return new Response(null, { headers: cors });

    const u = new URL(req.url);

    // Admin: generate key
    if (u.searchParams.get("action") === "gen") {
      if (!env.ADMIN_PASS || req.headers.get("x-admin-pass") !== env.ADMIN_PASS)
        return send({ ok: false, err: "auth" }, 401);
      const days = Math.min(Math.max(parseInt(u.searchParams.get("days")) || 30, 1), 3650);
      const devs = Math.min(Math.max(parseInt(u.searchParams.get("devs")) || 1, 1), 10);
      const key = `KEY-${days}-${devs}U-${rnd6()}-${rnd6()}`;
      await env.KEYS.put(key, JSON.stringify({ days, devs, start: 0, dev: [] }));
      return send({ ok: true, key });
    }

    // Verify key (starts the timer on first use)
    const key = (u.searchParams.get("key") || "").trim();
    const dev = u.searchParams.get("dev") || "";
    if (!key || !dev) return send({ ok: false });
    const raw = await env.KEYS.get(key);
    if (!raw) return send({ ok: false });
    const rec = JSON.parse(raw);
    const now = Date.now();
    let dirty = false;
    if (!rec.start) { rec.start = now; dirty = true; }
    const exp = rec.start + rec.days * 864e5;
    if (now > exp) return send({ ok: false, err: "expired" });
    if (!rec.dev.includes(dev)) {
      if (rec.dev.length >= rec.devs) return send({ ok: false, err: "device_limit" });
      rec.dev.push(dev);
      dirty = true;
    }
    if (dirty) await env.KEYS.put(key, JSON.stringify(rec));
    return send({ ok: true, exp: new Date(exp).toISOString() });
  },
};
