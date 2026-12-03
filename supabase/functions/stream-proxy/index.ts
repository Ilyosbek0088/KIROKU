// supabase/functions/stream-proxy/index.ts  (KIROKU v4.5)
// GET ?u=<upstream url>&r=<referer>&s=<signature>
// Fetches the stream server-side with the Referer the provider expects, adds CORS headers,
// and rewrites .m3u8 playlists so every segment also goes through this proxy.
// Only URLs signed by get-players (HMAC with PROXY_SECRET) are accepted — it is not an open proxy.
//
// Secrets:  supabase secrets set PROXY_SECRET=$(openssl rand -hex 32)
// Deploy:   supabase functions deploy stream-proxy   (supabase/config.toml already sets verify_jwt = false;
//           in the dashboard editor, switch off "Verify JWT")
//   (<video>/hls.js requests can't carry an Authorization header, so JWT checks must be off; the signature replaces them.)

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
export async function rewriteM3u8(text: string, baseUrl: string, wrap: (abs: string) => Promise<string>): Promise<string> {
  const abs = (u: string) => new URL(u, baseUrl).toString();
  const out: string[] = [];
  for (const line of text.split(/\r?\n/)) {
    const t = line.trim();
    if (!t) { out.push(line); continue; }
    if (t.startsWith("#")) {
      const m = [...t.matchAll(/URI="([^"]+)"/g)];
      let res = line;
      for (const x of m) res = res.replace(x[0], `URI="${await wrap(abs(x[1]))}"`);
      out.push(res);
    } else out.push(await wrap(abs(t)));
  }
  return out.join("\n");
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
  "Access-Control-Allow-Headers": "range, content-type",
  "Access-Control-Allow-Methods": "GET, OPTIONS",
  "Access-Control-Expose-Headers": "content-length, content-range, accept-ranges, content-type",
};
const UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36";

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS });
  if (req.method !== "GET") return new Response("GET only", { status: 405, headers: CORS });

  const secret = Deno.env.get("PROXY_SECRET");
  const self = `${Deno.env.get("SUPABASE_URL")}/functions/v1/stream-proxy`;
  const p = new URL(req.url).searchParams;
  const target = p.get("u") ?? "", ref = p.get("r") ?? "", sig = p.get("s") ?? "", extraRaw = p.get("h") ?? "";
  if (!secret || !target || !(await verify(secret, target, ref, extraRaw, sig))) return new Response("Forbidden", { status: 403, headers: CORS });
  if (!isSafeTarget(target)) return new Response("Blocked target", { status: 400, headers: CORS });

  const headers: Record<string, string> = { "User-Agent": UA, Accept: "*/*", ...parseExtraHeaders(extraRaw) };
  if (ref) { headers.Referer = ref; try { headers.Origin = new URL(ref).origin; } catch (_) { /* ignore */ } }
  const range = req.headers.get("range");
  if (range) headers.Range = range;

  // follow up to 3 redirects manually so every hop is re-checked
  let url = target, up: Response | null = null;
  for (let i = 0; i < 4; i++) {
    try { up = await fetch(url, { headers, redirect: "manual" }); }
    catch (_) { return new Response("Upstream unreachable", { status: 502, headers: CORS }); }
    const loc = up.headers.get("location");
    if (up.status >= 300 && up.status < 400 && loc) {
      url = new URL(loc, url).toString();
      if (!isSafeTarget(url)) return new Response("Blocked target", { status: 400, headers: CORS });
      continue;
    }
    break;
  }
  if (!up) return new Response("Upstream error", { status: 502, headers: CORS });

  const ct = up.headers.get("content-type") ?? "";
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
    const body = await rewriteM3u8(text, url, (abs) => proxyUrl(self, secret, abs, ref, extraRaw));
    return new Response(body, { status: 200, headers: { ...CORS, "Content-Type": "application/vnd.apple.mpegurl", "Cache-Control": "no-store" } });
  }

  const out = new Headers(CORS);
  for (const h of ["content-type", "content-length", "content-range", "accept-ranges"]) {
    const v = up.headers.get(h); if (v) out.set(h, v);
  }
  out.set("Cache-Control", "public, max-age=300");
  return new Response(up.body, { status: up.status, headers: out });
});
