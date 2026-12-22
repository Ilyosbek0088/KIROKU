// supabase/functions/stream-proxy/index.ts  (KIROKU v5.2)
// GET ?u=<upstream url>&r=<referer>&s=<signature>
// Fetches the stream server-side with the Referer the provider expects, adds CORS headers,
// and rewrites .m3u8 playlists so every segment also goes through this proxy.
// Also rewrites DASH .mpd manifests (Aksor, CVH): every segment template/URL is pointed
// back at this function with a *base-directory* signature, so Shaka Player can
// fetch the segments without hitting the provider's CORS policy.
// Only URLs signed by get-players (HMAC with PROXY_SECRET) are accepted — it is not an open proxy.
// The DASH branch adds a second, narrower proof: `b` (a directory) + `bs` (HMAC of that directory).
// It authorizes GETs inside that exact origin+directory only, never another host.
// Strict host allowlists are additionally enforced for Aksor and CVH referers (initial target,
// every redirect hop, and every rewritten manifest URI).
//
// Optional env vars:
//   AKSOR_MEDIA_HOSTS  comma-separated extra host suffixes for Aksor (default: tut-video.net, aksor.tv, yani.tv)
//   CVH_MEDIA_HOSTS    comma-separated extra host suffixes for CVH (default: okcdn.ru, mycdn.me, vkuser.net, cdnvideohub.com)
//
// Secrets:  supabase secrets set PROXY_SECRET=$(openssl rand -hex 32)
// Deploy:   supabase functions deploy stream-proxy   (supabase/config.toml already sets verify_jwt = false;
//           in the dashboard editor, switch off "Verify JWT")
//   (<video>/hls.js/Shaka requests can't carry an Authorization header, so JWT checks must be off; the
//    signature replaces them.)

// Shared helpers for get-players (signs URLs) and stream-proxy (verifies + rewrites playlists).
const enc = new TextEncoder();
const hex = (b: ArrayBuffer) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");

async function hmacKey(secret: string) {
  return crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
}
// `extra` is the raw JSON string of allow-listed extra headers (empty string when none) — it
// rides inside the signature so a request can't swap in a different header blob than the one
// get-players actually signed.
export async function sign(secret: string, url: string, ref: string, extra: string): Promise<string> {
  return hex(await crypto.subtle.sign("HMAC", await hmacKey(secret), enc.encode(url + "\n" + ref + "\n" + extra)));
}
export async function verify(secret: string, url: string, ref: string, extra: string, sig: string): Promise<boolean> {
  const good = await sign(secret, url, ref, extra);
  if (good.length !== sig.length) return false;
  let d = 0;
  for (let i = 0; i < good.length; i++) d |= good.charCodeAt(i) ^ sig.charCodeAt(i);
  return d === 0;
}
export async function proxyUrl(base: string, secret: string, url: string, ref: string, extra: string): Promise<string> {
  const q = new URLSearchParams({ u: url, r: ref });
  if (extra) q.set("h", extra);
  q.set("s", await sign(secret, url, ref, extra));
  return `${base}?${q}`;
}

// Only these upstream headers are ever honored from the signed `h` payload (must match the
// allow-list in get-players/index.ts that builds it). Keeps this from becoming a generic
// "send any header you like" proxy even though the payload is HMAC-signed.
const ALLOWED_EXTRA_HEADERS = new Set(["authorization"]);
export function parseExtraHeaders(raw: string): Record<string, string> {
  if (!raw) return {};
  try {
    const obj = JSON.parse(raw);
    if (!obj || typeof obj !== "object") return {};
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
      if (ALLOWED_EXTRA_HEADERS.has(k.toLowerCase()) && typeof v === "string" && v.length < 2048) out[k] = v;
    }
    return out;
  } catch {
    return {};
  }
}

// Rewrites every URI in an HLS playlist (segments, sub-playlists, keys, init maps) to go through the proxy.
export async function rewriteM3u8(
  text: string,
  baseUrl: string,
  wrap: (abs: string) => Promise<string | null>,
): Promise<string> {
  const abs = (u: string) => {
    try { return new URL(u, baseUrl).toString(); } catch { return ""; }
  };
  const out: string[] = [];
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

// ---- DASH (v4.11+) ---------------------------------------------------------------------------------
// A DASH client resolves relative segment URLs against the manifest URL. Through this proxy that
// would point at /functions/v1/<segment> instead of the CDN, so every URI in the MPD is rewritten to
// an absolute proxy URL. SegmentTemplate values keep their $…$ placeholders (the player fills them
// after URL construction), so those URLs are authorized by their base directory (`b` + `bs`) rather
// than by an exact per-file signature (`s`).
export function encodeDashTemplate(url: string): string {
  // Encode characters that would break a query value, but leave $RepresentationID$ / $Number%05d$
  // untouched so the player can substitute them later. `%` must be escaped too, otherwise
  // URLSearchParams would decode an existing %XX sequence in the CDN path before we fetch it.
  return url.split(/(\$[^$]*\$)/g).map((part) =>
    /^\$[^$]*\$$/.test(part) ? part : part.replace(/[&#+?=%\s]/g, (c) => encodeURIComponent(c))
  ).join("");
}

function xmlAttr(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

// MPD attribute values are XML text: a CDN URL with "&" is stored as "&amp;". Resolve the real
// URL first, then xmlAttr() re-escapes it when the proxy URL is written back into the manifest.
function xmlDecode(s: string): string {
  return s.replace(/&(#x[0-9a-f]+|#\d+|amp|lt|gt|quot|apos);/gi, (m, e: string) => {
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

function dashDir(abs: string): string {
  const u = new URL(abs);
  u.pathname = u.pathname.slice(0, u.pathname.lastIndexOf("/") + 1);
  u.search = "";
  u.hash = "";
  return u.toString();
}

// Base-mode authorization: same https origin and a path below the signed directory. Encoded
// traversal (%2e%2e) is rejected explicitly; ordinary dot segments are already normalized by URL.
export function isWithinBase(target: string, base: string): boolean {
  try {
    const t = new URL(target), b = new URL(base);
    if (t.protocol !== "https:" || b.protocol !== "https:") return false;
    if (t.origin !== b.origin) return false;
    const prefix = b.pathname.endsWith("/") ? b.pathname : b.pathname + "/";
    if (!t.pathname.startsWith(prefix)) return false;
    let decoded = t.pathname;
    try { decoded = decodeURIComponent(t.pathname); } catch (_) { return false; }
    return !decoded.split("/").some((seg) => seg === ".." || seg === ".");
  } catch { return false; }
}

// Rewrites URI attributes and <BaseURL> of an MPD. `wrap` returns an absolute proxy URL (or null).
export async function rewriteMpd(
  text: string,
  manifestUrl: string,
  wrap: (abs: string) => Promise<string | null>,
): Promise<string> {
  // Resolve relative URIs the way a DASH client would: first against <BaseURL>, then the MPD URL.
  let base = manifestUrl;
  const baseMatch = /<BaseURL>([\s\S]*?)<\/BaseURL>/i.exec(text);
  if (baseMatch) {
    const raw = baseMatch[1].trim();
    if (raw) {
      try { base = new URL(xmlDecode(raw), manifestUrl).toString(); } catch (_) { /* keep manifestUrl */ }
    }
  }
  const out = text.replace(/<BaseURL>[\s\S]*?<\/BaseURL>/gi, ""); // every URI we write becomes absolute
  const resolve = (v: string): string | null => {
    try { return new URL(v, base).toString(); } catch (_) { return null; }
  };
  const tagRe = /<(SegmentTemplate|SegmentURL|Representation|Initialization|SegmentList)\b([^>]*)>/gi;
  let res = "", last = 0, m: RegExpExecArray | null;
  while ((m = tagRe.exec(out))) {
    res += out.slice(last, m.index);
    const attrs = m[2];
    const attrRe = /\b(initialization|media|index|sourceURL)="([^"]*)"/gi;
    let newAttrs = "", aLast = 0, am: RegExpExecArray | null;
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

// Explicit provider CDN allowlists (enforced on top of HMAC verification and SSRF checks).
const AKSOR_BASE_HOSTS = ["tut-video.net", "aksor.tv", "yani.tv"];
const CVH_BASE_HOSTS = ["okcdn.ru", "mycdn.me", "vkuser.net", "cdnvideohub.com"];
function envHostList(name: string): string[] {
  try {
    return (Deno.env.get(name) ?? "").split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
  } catch {
    return [];
  }
}
function hostMatches(host: string, allow: string[]): boolean {
  const h = host.toLowerCase();
  return allow.some((s) => h === s || h.endsWith("." + s));
}
export function isAllowedForReferer(target: string, ref: string): boolean {
  if (!ref) return true;
  let tu: URL, ru: URL;
  try { tu = new URL(target); ru = new URL(ref); } catch { return false; }
  const rHost = ru.hostname.toLowerCase();
  if (rHost === "player.aksor.tv" || rHost.endsWith(".aksor.tv")) {
    return tu.protocol === "https:" && hostMatches(tu.hostname, [...AKSOR_BASE_HOSTS, ...envHostList("AKSOR_MEDIA_HOSTS")]);
  }
  if (rHost === "ru.yummyani.me" || rHost === "animego.org" || rHost.endsWith(".cdnvideohub.com") || rHost === "cdnvideohub.com") {
    return tu.protocol === "https:" && hostMatches(tu.hostname, [...CVH_BASE_HOSTS, ...envHostList("CVH_MEDIA_HOSTS")]);
  }
  return true;
}

// Basic SSRF guard: http(s) only, no loopback / private / link-local targets.
export function isSafeTarget(raw: string): boolean {
  let u: URL;
  try { u = new URL(raw); } catch { return false; }
  if (u.protocol !== "https:" && u.protocol !== "http:") return false;
  const h = u.hostname.toLowerCase();
  if (h === "localhost" || h.endsWith(".local") || h.endsWith(".internal") || h === "0.0.0.0") return false;
  if (h.includes(":")) return !(h === "[::1]" || /^\[(fc|fd|fe80)/.test(h)); // IPv6
  const m = h.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  if (m) {
    const [a, b] = [Number(m[1]), Number(m[2])];
    if (a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)) return false;
  }
  return true;
}

const CORS = {
  "Access-Control-Allow-Origin": "*", // tighten to your site origin in production
  "Access-Control-Allow-Headers": "range, content-type, if-none-match, if-modified-since",
  "Access-Control-Allow-Methods": "GET, OPTIONS",
  "Access-Control-Expose-Headers": "content-length, content-range, accept-ranges, content-type, etag, last-modified",
};
const UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36";

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS });
  if (req.method !== "GET") return new Response("GET only", { status: 405, headers: CORS });

  const secret = Deno.env.get("PROXY_SECRET");
  const self = `${Deno.env.get("SUPABASE_URL")}/functions/v1/stream-proxy`;
  if (!secret) return new Response("Forbidden", { status: 403, headers: CORS });
  const p = new URL(req.url).searchParams;
  const target = p.get("u") ?? "", ref = p.get("r") ?? "", sig = p.get("s") ?? "", extraRaw = p.get("h") ?? "";
  const baseParam = p.get("b") ?? "", baseSig = p.get("bs") ?? "";
  // Exact-URL mode (HLS and the initial MPD request) or DASH base-directory mode (segments).
  let allowed = false;
  if (target) {
    if (sig && await verify(secret, target, ref, extraRaw, sig)) allowed = true;
    else if (baseParam && baseSig && await verify(secret, baseParam, ref, extraRaw, baseSig)
      && isSafeTarget(baseParam) && isWithinBase(target, baseParam)) allowed = true;
  }
  if (!allowed) return new Response("Forbidden", { status: 403, headers: CORS });
  if (!isSafeTarget(target) || !isAllowedForReferer(target, ref)) {
    return new Response("Blocked target", { status: 400, headers: CORS });
  }

  const headers: Record<string, string> = { "User-Agent": UA, Accept: "*/*", ...parseExtraHeaders(extraRaw) };
  if (ref) { headers.Referer = ref; try { headers.Origin = new URL(ref).origin; } catch (_) { /* ignore */ } }
  const range = req.headers.get("range");
  if (range) headers.Range = range;

  // follow up to 3 redirects manually so every hop is re-checked against SSRF and host allowlists
  let url = target, up: Response | null = null;
  for (let i = 0; i < 4; i++) {
    try { up = await fetch(url, { headers, redirect: "manual" }); }
    catch (_) { return new Response("Upstream unreachable", { status: 502, headers: CORS }); }
    const loc = up.headers.get("location");
    if (up.status >= 300 && up.status < 400 && loc) {
      url = new URL(loc, url).toString();
      if (!isSafeTarget(url) || !isAllowedForReferer(url, ref)) {
        return new Response("Blocked target", { status: 400, headers: CORS });
      }
      continue;
    }
    break;
  }
  if (!up) return new Response("Upstream error", { status: 502, headers: CORS });

  const ct = up.headers.get("content-type") ?? "";
  const isDash = /dash\+xml/i.test(ct) || /\.mpd(\?|$)/i.test(new URL(url).pathname + new URL(url).search);
  if (isDash && up.ok) {
    const text = await up.text();
    if (!text.trimStart().startsWith("<?xml") && !text.trimStart().startsWith("<MPD")) {
      console.warn("stream-proxy: non-DASH manifest from", new URL(url).host, "head:", JSON.stringify(text.slice(0, 200)), "len:", text.length);
      return new Response("Upstream manifest is not DASH", {
        status: 502,
        headers: { ...CORS, "sb-proxy-reason": "non-dash-manifest" },
      });
    }
    const sigCache = new Map<string, string>();
    const wrap = async (abs: string): Promise<string | null> => {
      if (!isSafeTarget(abs) || !isAllowedForReferer(abs, ref)) return null;
      const dir = dashDir(abs);
      // Never sign a whole origin as a base directory; Aksor keeps each episode in its own folder.
      if (!dir || new URL(dir).pathname === "/") return null;
      let bs = sigCache.get(dir);
      if (!bs) { bs = await sign(secret, dir, ref, extraRaw); sigCache.set(dir, bs); }
      // h must ride along: bs was computed over it, and the segment fetch may need the same header.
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

  const isPlaylist = /mpegurl/i.test(ct) || /\.m3u8(\?|$)/i.test(new URL(url).pathname + new URL(url).search);
  if (isPlaylist && up.ok) {
    const text = await up.text();
    // Only rewrite real HLS playlists. Anything else must NOT be wrapped line-by-line: that turns
    // a non-playlist body into a fake one that hls.js rejects silently.
    if (!text.trimStart().startsWith("#EXTM3U")) {
      console.warn("stream-proxy: non-HLS manifest from", new URL(url).host, "head:", JSON.stringify(text.slice(0, 200)), "len:", text.length);
      return new Response("Upstream manifest is not HLS", {
        status: 502,
        headers: { ...CORS, "sb-proxy-reason": "non-hls-manifest" },
      });
    }
    const body = await rewriteM3u8(text, url, async (abs) => {
      if (!isSafeTarget(abs) || !isAllowedForReferer(abs, ref)) return null;
      return proxyUrl(self, secret, abs, ref, extraRaw);
    });
    return new Response(body, { status: 200, headers: { ...CORS, "Content-Type": "application/vnd.apple.mpegurl", "Cache-Control": "no-store" } });
  }

  const out = new Headers(CORS);
  for (const h of ["content-type", "content-length", "content-range", "accept-ranges"]) {
    const v = up.headers.get(h); if (v) out.set(h, v);
  }
  out.set("Cache-Control", "public, max-age=300");
  return new Response(up.body, { status: up.status, headers: out });
});
