// KIROKU stream-proxy — Cloudflare Worker edition (fixes Supabase 5 GB egress limit!)
// Zero dependencies, paste directly into: Cloudflare Dashboard -> Workers & Pages -> Create Worker.
//
// Env vars (Worker -> Settings -> Variables and Secrets):
//   PROXY_SECRET       (Secret) — MUST match PROXY_SECRET in Supabase Edge Functions
//   AKSOR_MEDIA_HOSTS  (optional) comma-separated extra host suffixes for Aksor
//   CVH_MEDIA_HOSTS    (optional) comma-separated extra host suffixes for CVH
//
// Then in Supabase -> Edge Functions -> Secrets add:
//   STREAM_PROXY_URL = https://<your-worker-name>.<your-subdomain>.workers.dev
//
// After that, ALL proxied video segments flow through Cloudflare Workers instead of Supabase egress!

const enc = new TextEncoder();
const hex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");

async function hmacKey(secret) {
  return crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
}
async function sign(secret, url, ref, extra) {
  return hex(await crypto.subtle.sign("HMAC", await hmacKey(secret), enc.encode(url + "\n" + ref + "\n" + extra)));
}
async function verify(secret, url, ref, extra, sig) {
  const good = await sign(secret, url, ref, extra);
  if (good.length !== sig.length) return false;
  let d = 0;
  for (let i = 0; i < good.length; i++) d |= good.charCodeAt(i) ^ sig.charCodeAt(i);
  return d === 0;
}
async function proxyUrl(base, secret, url, ref, extra) {
  const q = new URLSearchParams({ u: url, r: ref });
  if (extra) q.set("h", extra);
  q.set("s", await sign(secret, url, ref, extra));
  return `${base}?${q}`;
}

const ALLOWED_EXTRA_HEADERS = new Set(["authorization"]);
function parseExtraHeaders(raw) {
  if (!raw) return {};
  try {
    const obj = JSON.parse(raw);
    if (!obj || typeof obj !== "object") return {};
    const out = {};
    for (const [k, v] of Object.entries(obj)) {
      if (ALLOWED_EXTRA_HEADERS.has(k.toLowerCase()) && typeof v === "string" && v.length < 2048) out[k] = v;
    }
    return out;
  } catch {
    return {};
  }
}

async function rewriteM3u8(text, baseUrl, wrap) {
  const abs = (u) => { try { return new URL(u, baseUrl).toString(); } catch { return ""; } };
  const out = [];
  for (const line of text.split(/\r?\n/)) {
    const t = line.trim();
    if (!t) { out.push(line); continue; }
    if (t.startsWith("#")) {
      const m = [...t.matchAll(/URI="([^"]+)"/g)];
      let res = line;
      for (const x of m) {
        const u = abs(x[1]);
        const wrapped = u ? await wrap(u) : null;
        if (wrapped) res = res.replace(x[0], `URI="${wrapped}"`);
      }
      out.push(res);
    } else {
      const u = abs(t);
      const wrapped = u ? await wrap(u) : null;
      if (wrapped) out.push(wrapped);
    }
  }
  return out.join("\n");
}

function encodeDashTemplate(url) {
  return url.split(/(\$[^$]*\$)/g).map((part) =>
    /^\$[^$]*\$$/.test(part) ? part : part.replace(/[&#+?=%\s]/g, (c) => encodeURIComponent(c))
  ).join("");
}
function xmlAttr(s) {
  return s.replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}
function xmlDecode(s) {
  return s.replace(/&(#x[0-9a-f]+|#\d+|amp|lt|gt|quot|apos);/gi, (m, e) => {
    const k = e.toLowerCase();
    if (k === "amp") return "&";
    if (k === "lt") return "<";
    if (k === "gt") return ">";
    if (k === "quot") return "\"";
    if (k === "apos") return "'";
    const n = k.startsWith("#x") ? parseInt(k.slice(2), 16) : parseInt(k.slice(1), 10);
    try { return Number.isFinite(n) ? String.fromCodePoint(n) : m; } catch { return m; }
  });
}
function dashDir(abs) {
  const u = new URL(abs);
  u.pathname = u.pathname.slice(0, u.pathname.lastIndexOf("/") + 1);
  u.search = "";
  u.hash = "";
  return u.toString();
}
function isWithinBase(target, base) {
  try {
    const t = new URL(target), b = new URL(base);
    if (t.protocol !== "https:" || b.protocol !== "https:") return false;
    if (t.origin !== b.origin) return false;
    const prefix = b.pathname.endsWith("/") ? b.pathname : b.pathname + "/";
    if (!t.pathname.startsWith(prefix)) return false;
    let decoded = t.pathname;
    try { decoded = decodeURIComponent(t.pathname); } catch { return false; }
    return !decoded.split("/").some((seg) => seg === ".." || seg === ".");
  } catch { return false; }
}
async function rewriteMpd(text, manifestUrl, wrap) {
  let base = manifestUrl;
  const baseMatch = /<BaseURL>([\s\S]*?)<\/BaseURL>/i.exec(text);
  if (baseMatch) {
    const raw = baseMatch[1].trim();
    if (raw) { try { base = new URL(xmlDecode(raw), manifestUrl).toString(); } catch {} }
  }
  const out = text.replace(/<BaseURL>[\s\S]*?<\/BaseURL>/gi, "");
  const resolve = (v) => { try { return new URL(v, base).toString(); } catch { return null; } };
  const tagRe = /<(SegmentTemplate|SegmentURL|Representation|Initialization|SegmentList)\b([^>]*)>/gi;
  let res = "", last = 0, m;
  while ((m = tagRe.exec(out))) {
    res += out.slice(last, m.index);
    const attrs = m[2];
    const attrRe = /\b(initialization|media|index|sourceURL)="([^"]*)"/gi;
    let newAttrs = "", aLast = 0, am;
    while ((am = attrRe.exec(attrs))) {
      newAttrs += attrs.slice(aLast, am.index);
      const abs = resolve(xmlDecode(am[2]));
      const wrapped = abs ? await wrap(abs) : null;
      newAttrs += wrapped ? `${am[1]}="${xmlAttr(wrapped)}"` : am[0];
      aLast = am.index + am[0].length;
    }
    newAttrs += attrs.slice(aLast);
    res += `<${m[1]}${newAttrs}>`;
    last = m.index + m[0].length;
  }
  return res + out.slice(last);
}

const AKSOR_BASE_HOSTS = ["tut-video.net", "aksor.tv", "yani.tv"];
const CVH_BASE_HOSTS = ["okcdn.ru", "mycdn.me", "vkuser.net", "cdnvideohub.com"];
function envHostList(val) {
  return String(val || "").split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
}
function hostMatches(host, allow) {
  const h = host.toLowerCase();
  return allow.some((s) => h === s || h.endsWith("." + s));
}
function isAllowedForReferer(target, ref, env) {
  if (!ref) return true;
  let tu, ru;
  try { tu = new URL(target); ru = new URL(ref); } catch { return false; }
  const rHost = ru.hostname.toLowerCase();
  if (rHost === "player.aksor.tv" || rHost.endsWith(".aksor.tv")) {
    return tu.protocol === "https:" && hostMatches(tu.hostname, [...AKSOR_BASE_HOSTS, ...envHostList(env.AKSOR_MEDIA_HOSTS)]);
  }
  if (rHost === "ru.yummyani.me" || rHost === "animego.org" || rHost.endsWith(".cdnvideohub.com") || rHost === "cdnvideohub.com") {
    return tu.protocol === "https:" && hostMatches(tu.hostname, [...CVH_BASE_HOSTS, ...envHostList(env.CVH_MEDIA_HOSTS)]);
  }
  return true;
}
function isSafeTarget(raw) {
  let u;
  try { u = new URL(raw); } catch { return false; }
  if (u.protocol !== "https:" && u.protocol !== "http:") return false;
  const h = u.hostname.toLowerCase();
  if (h === "localhost" || h.endsWith(".local") || h.endsWith(".internal") || h === "0.0.0.0") return false;
  if (h.includes(":")) return !(h === "[::1]" || /^\[(fc|fd|fe80)/.test(h));
  const m = h.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  if (m) {
    const [a, b] = [Number(m[1]), Number(m[2])];
    if (a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)) return false;
  }
  return true;
}

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "range, content-type, if-none-match, if-modified-since",
  "Access-Control-Allow-Methods": "GET, OPTIONS",
  "Access-Control-Expose-Headers": "content-length, content-range, accept-ranges, content-type, etag, last-modified",
};
const UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36";

export default {
  async fetch(req, env) {
    if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS });
    if (req.method !== "GET") return new Response("GET only", { status: 405, headers: CORS });

    const secret = env?.PROXY_SECRET;
    if (!secret) return new Response("Forbidden", { status: 403, headers: CORS });

    const reqUrl = new URL(req.url);
    const self = reqUrl.origin + reqUrl.pathname.replace(/\/+$/, "");
    const p = reqUrl.searchParams;
    const target = p.get("u") ?? "", ref = p.get("r") ?? "", sig = p.get("s") ?? "", extraRaw = p.get("h") ?? "";
    const baseParam = p.get("b") ?? "", baseSig = p.get("bs") ?? "";

    let allowed = false;
    if (target) {
      if (sig && await verify(secret, target, ref, extraRaw, sig)) allowed = true;
      else if (baseParam && baseSig && await verify(secret, baseParam, ref, extraRaw, baseSig)
        && isSafeTarget(baseParam) && isWithinBase(target, baseParam)) allowed = true;
    }
    if (!allowed) return new Response("Forbidden", { status: 403, headers: CORS });
    if (!isSafeTarget(target) || !isAllowedForReferer(target, ref, env)) {
      return new Response("Blocked target", { status: 400, headers: CORS });
    }

    const headers = { "User-Agent": UA, Accept: "*/*", ...parseExtraHeaders(extraRaw) };
    if (ref) { headers.Referer = ref; try { headers.Origin = new URL(ref).origin; } catch {} }
    const range = req.headers.get("range");
    if (range) headers.Range = range;

    let url = target, up = null;
    for (let i = 0; i < 4; i++) {
      try { up = await fetch(url, { headers, redirect: "manual" }); }
      catch { return new Response("Upstream unreachable", { status: 502, headers: CORS }); }
      const loc = up.headers.get("location");
      if (up.status >= 300 && up.status < 400 && loc) {
        url = new URL(loc, url).toString();
        if (!isSafeTarget(url) || !isAllowedForReferer(url, ref, env)) {
          return new Response("Blocked target", { status: 400, headers: CORS });
        }
        continue;
      }
      break;
    }
    if (!up) return new Response("Upstream error", { status: 502, headers: CORS });

    const ct = up.headers.get("content-type") ?? "";
    const parsedUrl = new URL(url);
    const isDash = /dash\+xml/i.test(ct) || /\.mpd(\?|$)/i.test(parsedUrl.pathname + parsedUrl.search);
    if (isDash && up.ok) {
      const text = await up.text();
      if (!text.trimStart().startsWith("<?xml") && !text.trimStart().startsWith("<MPD")) {
        return new Response("Upstream manifest is not DASH", { status: 502, headers: CORS });
      }
      const sigCache = new Map();
      const wrap = async (abs) => {
        if (!isSafeTarget(abs) || !isAllowedForReferer(abs, ref, env)) return null;
        const dir = dashDir(abs);
        if (!dir || new URL(dir).pathname === "/") return null;
        let bs = sigCache.get(dir);
        if (!bs) { bs = await sign(secret, dir, ref, extraRaw); sigCache.set(dir, bs); }
        const q = `u=${encodeDashTemplate(abs)}&r=${encodeURIComponent(ref)}&b=${encodeURIComponent(dir)}&bs=${bs}` +
          (extraRaw ? `&h=${encodeURIComponent(extraRaw)}` : "");
        return `${self}?${q}`;
      };
      const body = await rewriteMpd(text, url, wrap);
      return new Response(body, {
        status: 200,
        headers: { ...CORS, "Content-Type": "application/dash+xml", "Cache-Control": "no-store" },
      });
    }

    const isPlaylist = /mpegurl/i.test(ct) || /\.m3u8(\?|$)/i.test(parsedUrl.pathname + parsedUrl.search);
    if (isPlaylist && up.ok) {
      const text = await up.text();
      if (!text.trimStart().startsWith("#EXTM3U")) {
        return new Response("Upstream manifest is not HLS", { status: 502, headers: CORS });
      }
      const body = await rewriteM3u8(text, url, async (abs) => {
        if (!isSafeTarget(abs) || !isAllowedForReferer(abs, ref, env)) return null;
        return proxyUrl(self, secret, abs, ref, extraRaw);
      });
      return new Response(body, {
        status: 200,
        headers: { ...CORS, "Content-Type": "application/vnd.apple.mpegurl", "Cache-Control": "no-store" },
      });
    }

    const out = new Headers(CORS);
    for (const h of ["content-type", "content-length", "content-range", "accept-ranges"]) {
      const v = up.headers.get(h);
      if (v) out.set(h, v);
    }
    out.set("Cache-Control", "public, max-age=300");
    return new Response(up.body, { status: up.status, headers: out });
  },
};
