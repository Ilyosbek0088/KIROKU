// supabase/functions/get-players/index.ts  (KIROKU v4.8 — Anivexa (EN) + AniLiberty (RU))
//
// ENGLISH (Anivexa) — unchanged
// Request 1 — provider/episode listing:
//   POST { anilistId, malId?, title? }
//   → { providers: [{ slug, name, sub: Episode[], dub: Episode[] }] }
//   Episode = { id, number, title, audio, filler }
//   `id` is the exact watch-route path Anivexa returned (e.g. "watch/reanime/1/sub/reanime-1");
//   pass it back UNCHANGED as `episodeId` in request 2.
//
// RUSSIAN (AniLiberty / AniLibria public API v1, no key needed) — NEW in v4.8
// Request 1 — find the release + list its episodes:
//   POST { anilistId, lang: "ru", title? }
//   → { ru: { release: { id, alias, title, titleEn, year, poster }, episodes: Episode[] } | null, reason? }
//   Episode = { id: "ru:<releaseId>:<ordinal>", number, title, audio: "dub", filler: false, duration, opening, ending }
//   AniLiberty has no AniList ids, so the release is found by title: AniList gives the titles/year/episode
//   count, AniLiberty's quick search gives candidates, and the best-scoring candidate above a threshold wins.
//   When nothing matches well enough `ru` is null (the frontend then keeps the RU tab disabled).
//
// Request 2 — stream lookup for one episode (both languages use the same shape):
//   POST { episodeId }
//   → { streams: [{ url, alt?, format, quality, server, priority, subtitles }] }
//   `format` is "hls" | "mp4" | "embed" | "dash" | "other". The frontend plays hls/mp4 directly and
//   shows "embed" (a provider's own player page) in a sandboxed iframe; dash/other are reported,
//   not silently dropped.
//   For RU, `url` is the direct AniLibria CDN link and `alt` is the same stream through stream-proxy
//   (only when PROXY_SECRET is set). The frontend tries `url` first and falls back to `alt`.
//
// Env vars:
//   ANIVEXA_API_URL     e.g. https://anivexa-api-production-bd428427.up.railway.app  (no trailing slash)
//                       Defaults to that same Railway URL if unset.
//   ANILIBERTY_API_URL  optional, default https://aniliberty.top/api/v1 (https://anilibria.top/api/v1 is tried as a mirror).
//   PROXY_SECRET        shared with stream-proxy; when set, episode stream URLs are returned
//                       signed and routed through stream-proxy (fixes provider CORS / Referer /
//                       Authorization-header blocks). When unset, raw provider URLs are returned
//                       as-is (will fail in the browser for providers that need special headers).
//
// Deploy: supabase functions deploy get-players
//   supabase/config.toml sets verify_jwt = false for this function (required: this project's
//   sb_publishable_ key is not a JWT, and <video>/hls.js requests can't carry an Authorization
//   header anyway — the HMAC signature on proxied stream URLs replaces that check). If your
//   dashboard still shows a "Verify JWT" switch for this function, turn it off there too.

// ---- Shared HMAC signing (duplicated in stream-proxy/index.ts — the two Edge Functions are
// deployed independently, so each file is self-contained; keep both copies in sync by hand). ----
const enc = new TextEncoder();
const hex = (b: ArrayBuffer) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");

async function hmacKey(secret: string) {
  return crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
}
// `extra` is the (possibly empty) raw JSON string of allow-listed extra headers — it rides inside
// the signature so a tampered or injected header blob is rejected by stream-proxy's verify().
async function sign(secret: string, url: string, ref: string, extra: string): Promise<string> {
  return hex(await crypto.subtle.sign("HMAC", await hmacKey(secret), enc.encode(url + "\n" + ref + "\n" + extra)));
}
async function proxyUrl(base: string, secret: string, url: string, ref: string, extra: string): Promise<string> {
  const q = new URLSearchParams({ u: url, r: ref });
  if (extra) q.set("h", extra);
  q.set("s", await sign(secret, url, ref, extra));
  return `${base}?${q}`;
}

// Only these upstream headers are ever forwarded through the proxy (see stream-proxy's own
// allow-list, which must match). Keeps "additional headers" narrow and auditable rather than
// letting a provider response smuggle arbitrary headers to the upstream fetch.
const ALLOWED_EXTRA_HEADERS = new Set(["authorization"]);
function pickExtraHeaders(raw: unknown): string {
  if (!raw || typeof raw !== "object") return "";
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
    if (ALLOWED_EXTRA_HEADERS.has(k.toLowerCase()) && typeof v === "string" && v.length < 2048) out[k] = v;
  }
  return Object.keys(out).length ? JSON.stringify(out) : "";
}

const CORS = {
  "Access-Control-Allow-Origin": "*", // tighten to your site origin in production
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { ...CORS, "Content-Type": "application/json" } });

async function getJson(url: string, ms = 12000): Promise<any | null> {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), ms);
  try {
    const r = await fetch(url, { signal: ctl.signal, headers: { Accept: "application/json" } });
    if (!r.ok) { console.warn("upstream non-200:", r.status, url); return null; }
    return await r.json();
  } catch (e) {
    console.warn("upstream fetch failed:", url, String(e));
    return null;
  } finally {
    clearTimeout(t);
  }
}

function anivexaBase(): string {
  return (Deno.env.get("ANIVEXA_API_URL") ?? "https://anivexa-api-production-bd428427.up.railway.app").replace(/\/+$/, "");
}

type Ep = { id: string; number: number; title: string; audio: string; filler: boolean };
function normEp(e: any, fallbackAudio: string): Ep | null {
  const id = typeof e?.id === "string" ? e.id : "";
  if (!id) return null; // never invent an id — the watch route must be the one Anivexa gave us
  return {
    id,
    number: Number(e.number) || 0,
    title: String(e.title ?? ""),
    audio: String(e.audio ?? fallbackAudio),
    filler: !!e.filler,
  };
}

const PROVIDER_NAMES: Record<string, string> = {
  reanime: "Reanime", anihq: "AniHQ", anikoto: "AniKoto", animegg: "AnimeGG", animenosub: "AnimeNoSub",
  anizone: "AniZone", aniwaves: "AniWaves", pahenime: "Pahenime", kaa: "KickAssAnime",
  animedunya: "AnimeDunya", animeonsen: "AnimeOnsen", anipm: "Ani.pm", animeheaven: "AnimeHeaven", mmani: "MMani",
};

// One bad or slow provider must never take the whole response down with it — each provider's
// entry is validated independently, and anything that errors or comes back malformed is just
// skipped (it is simply absent from `providers`, not reported as a hard failure).
// Only providers that were live-tested (or documented) to give usable English streams are asked for.
// Asking Anivexa for just these (instead of all 14) keeps the response small and fast, so the
// request doesn't time out. To re-enable more providers later, extend this list.
//
//   anikoto, animegg, anipm  embed (iframe) — tested working
//   kaa                      embed — tested working, Japanese audio only
//   anizone                  documented as plain HLS + subtitles — NOT yet tested by the owner
//
// Removed on purpose (live-testing results, do not re-add without re-testing):
//   pahenime   its embed page refuses to be framed (X-Frame-Options), so it can never play in KIROKU.
//              (It also lists an image-wrapped HLS marked isActive:false — deliberately not unwrapped.)
//   aniwaves   its player shows a "file removed" page.
//   reanime    FlixCloud returns an ENCRYPTED manifest (not #EXTM3U). KIROKU deliberately does not
//              decrypt it; a format that can't be played safely is reported as unsupported, not bypassed.
const ENGLISH_PROVIDERS = ["anikoto", "animegg", "anipm", "kaa", "anizone"];

async function fetchProviders(anilistId: number) {
  const path = `${ENGLISH_PROVIDERS.join("/")}/${anilistId}`;
  const data = await getJson(`${anivexaBase()}/episodes/${path}?map=false`, 25000);
  const providers: { slug: string; name: string; sub: Ep[]; dub: Ep[] }[] = [];
  if (!data || typeof data !== "object") return providers;
  for (const slug of Object.keys(data)) {
    try {
      const entry = data[slug];
      if (!entry || typeof entry !== "object" || entry.error) continue;
      const epsRaw = entry.episodes;
      const sub = Array.isArray(epsRaw?.sub) ? (epsRaw.sub.map((e: any) => normEp(e, "sub")).filter(Boolean) as Ep[]) : [];
      const dub = Array.isArray(epsRaw?.dub) ? (epsRaw.dub.map((e: any) => normEp(e, "dub")).filter(Boolean) as Ep[]) : [];
      if (!sub.length && !dub.length) continue;
      providers.push({ slug, name: PROVIDER_NAMES[slug] || slug, sub, dub });
    } catch (e) {
      console.warn("provider parse failed:", slug, String(e));
    }
  }
  // Stable, predictable order: the order of ENGLISH_PROVIDERS (best-tested first), not the API's key order.
  providers.sort((a, b) => ENGLISH_PROVIDERS.indexOf(a.slug) - ENGLISH_PROVIDERS.indexOf(b.slug));
  return providers;
}

function detectFormat(s: any): "hls" | "mp4" | "embed" | "dash" | "other" {
  const t = String(s?.type ?? "").toLowerCase();
  if (t === "embed") return "embed";
  if (t === "hls" || /\.m3u8(\?|$)/i.test(String(s?.url))) return "hls";
  if (t === "mp4" || /\.mp4(\?|$)/i.test(String(s?.url))) return "mp4";
  if (t === "dash" || /\.mpd(\?|$)/i.test(String(s?.url))) return "dash";
  return "other";
}

async function fetchStreams(episodeId: string) {
  // The episode's `id` *is* the watch-route path Anivexa already gave us (e.g.
  // "watch/reanime/1/sub/reanime-1") — we deliberately do not reconstruct this ourselves.
  const path = episodeId.replace(/^\/+/, "");
  if (!/^watch\/[a-z0-9]+\/\d+\/(sub|dub)\/[a-z0-9]+-\d+$/i.test(path)) return { streams: [] as any[] };

  const data = await getJson(`${anivexaBase()}/${path}`);
  const raw = Array.isArray(data?.streams) ? data.streams : [];
  const secret = Deno.env.get("PROXY_SECRET");
  const proxyBase = secret ? `${Deno.env.get("SUPABASE_URL")}/functions/v1/stream-proxy` : null;

  const streams = await Promise.all(
    raw
      .filter((s: any) => s && typeof s.url === "string" && s.isActive !== false)
      .filter((s: any) => detectFormat(s) !== "embed" || /^https:\/\//i.test(s.url))
      .map(async (s: any) => {
        const url = String(s.url);
        const ref = String(s.referer ?? s.headers?.Referer ?? s.headers?.referer ?? "");
        const extra = pickExtraHeaders(s.headers);
        const subtitles = Array.isArray(s.subtitles)
          ? s.subtitles
              .filter((t: any) => t && typeof t.url === "string")
              .map((t: any) => ({
                url: String(t.url),
                label: String(t.label ?? t.language ?? ""),
                lang: String(t.srclang ?? ""),
                // Only .vtt plays natively in <track>; .ass/.srt/.sup are reported but not rendered.
                format: /\.vtt(\?|$)/i.test(t.url) ? "vtt" : String(t.format ?? "other"),
              }))
          : [];
        return {
          // Embeds are a provider's own player *page* (shown in an iframe), not a media file, so they
          // are passed through untouched; everything else goes through the signed proxy when available.
          url: detectFormat(s) === "embed" ? url : (proxyBase ? await proxyUrl(proxyBase, secret!, url, ref, extra) : url),
          format: detectFormat(s),
          quality: String(s.quality ?? "auto"),
          server: String(s.server ?? ""),
          priority: Number(s.priority) || 0,
          subtitles,
        };
      }),
  );
  return { streams };
}

// =====================================================================================================
// RUSSIAN STREAMING — AniLiberty (AniLibria) public API v1
// Endpoints used (all GET, no auth):
//   /app/search/releases?query=…   quick search by RU/EN title or alias (fuzzy, ≤20 results, no pagination)
//   /anime/releases/{id}           one release incl. its episodes (hls_480 / hls_720 / hls_1080, opening/ending)
// =====================================================================================================
function aniBases(): string[] {
  const own = Deno.env.get("ANILIBERTY_API_URL");
  const list = [own, "https://aniliberty.top/api/v1", "https://anilibria.top/api/v1"].filter(Boolean) as string[];
  return [...new Set(list.map((u) => u.replace(/\/+$/, "")))];
}

// Tries the primary host first, then the mirror, so a hiccup on one domain doesn't take RU down.
async function aniGet(path: string, ms = 12000): Promise<{ data: any; base: string } | null> {
  for (const base of aniBases()) {
    const data = await getJson(`${base}${path}`, ms);
    if (data) return { data, base };
  }
  return null;
}

type Media = { romaji: string; english: string; synonyms: string[]; year: number; episodes: number };

// AniLiberty doesn't know AniList ids, so the titles/year/episode count come from AniList itself.
async function anilistMedia(id: number): Promise<Media | null> {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), 8000);
  try {
    const r = await fetch("https://graphql.anilist.co", {
      method: "POST",
      signal: ctl.signal,
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({
        query: "query($id:Int){Media(id:$id,type:ANIME){title{romaji english} synonyms seasonYear startDate{year} episodes}}",
        variables: { id },
      }),
    });
    if (!r.ok) { console.warn("anilist non-200:", r.status); return null; }
    const m = (await r.json())?.data?.Media;
    if (!m) return null;
    return {
      romaji: String(m.title?.romaji ?? ""),
      english: String(m.title?.english ?? ""),
      synonyms: Array.isArray(m.synonyms) ? m.synonyms.map((x: unknown) => String(x)) : [],
      year: Number(m.seasonYear ?? m.startDate?.year) || 0,
      episodes: Number(m.episodes) || 0,
    };
  } catch (e) {
    console.warn("anilist fetch failed:", String(e));
    return null;
  } finally {
    clearTimeout(t);
  }
}

// Lower-case, strip accents and punctuation, collapse spaces — "Re:Zero" and "Re: Zero" compare equal.
export function norm(s: unknown): string {
  return String(s ?? "").toLowerCase().normalize("NFKD").replace(/[\u0300-\u036f]/g, "")
    .replace(/[^\p{L}\p{N}]+/gu, " ").trim();
}

// 0–65: how alike two titles are (equal > equal-ignoring-spaces > whole-word containment > token overlap).
export function titleScore(a: string, b: string): number {
  const x = norm(a), y = norm(b);
  if (!x || !y) return 0;
  if (x === y) return 60;
  if (x.replace(/ /g, "") === y.replace(/ /g, "")) return 55;
  const [s, l] = x.length <= y.length ? [x, y] : [y, x];
  if (s.length >= 5 && ` ${l} `.includes(` ${s} `)) return 30 + Math.round((10 * s.length) / l.length);
  const A = new Set(x.split(" ")), B = new Set(y.split(" "));
  let inter = 0;
  for (const t of A) if (B.has(t)) inter++;
  return Math.round((inter / (A.size + B.size - inter)) * 35);
}

// Title similarity + year agreement + episode-count agreement. The year is what tells "Foo" from "Foo 2nd Season".
export function scoreRelease(r: any, m: Media): { total: number; title: number } {
  const mine = [m.english, m.romaji, ...m.synonyms].filter(Boolean);
  const theirs = [r?.name?.english, r?.name?.main, String(r?.alias ?? "").replace(/-/g, " ")].filter(Boolean);
  let title = 0;
  for (const a of mine) for (const b of theirs) title = Math.max(title, titleScore(a, b));
  let total = title;
  const y = Number(r?.year) || 0;
  if (y && m.year) {
    const d = Math.abs(y - m.year);
    total += d === 0 ? 25 : d === 1 ? 8 : -25;
  }
  const n = Number(r?.episodes_total) || 0;
  if (n && m.episodes && n === m.episodes) total += 15;
  return { total, title };
}

export function searchQueries(m: Media): string[] {
  const out = new Set<string>();
  for (const raw of [m.english, m.romaji, ...m.synonyms.slice(0, 3)]) {
    const t = String(raw ?? "").trim();
    if (!t) continue;
    out.add(t);
    // AniLiberty search is punctuation-sensitive ("Re:Zero" finds nothing, "ReZero" does) — also try without it.
    const bare = t.replace(/[:!?'’".,;]/g, "").replace(/\s+/g, " ").trim();
    if (bare && bare !== t) out.add(bare);
  }
  return [...out].slice(0, 5);
}

const asList = (d: any): any[] => (Array.isArray(d) ? d : Array.isArray(d?.data) ? d.data : []);
const asRelease = (d: any): any => (d && typeof d === "object" && d.id ? d : d?.data && d.data.id ? d.data : null);

const relCache = new Map<number, { t: number; rel: any; base: string }>();
async function getRelease(id: number): Promise<{ rel: any; base: string } | null> {
  const c = relCache.get(id);
  if (c && Date.now() - c.t < 60_000) return c;
  const r = await aniGet(`/anime/releases/${id}`, 15000);
  const rel = r ? asRelease(r.data) : null;
  if (!r || !rel) return null;
  if (relCache.size > 50) relCache.clear();
  relCache.set(id, { t: Date.now(), rel, base: r.base });
  return { rel, base: r.base };
}

const absUrl = (u: unknown, base: string): string => {
  const s = typeof u === "string" ? u.trim() : "";
  if (!s) return "";
  const origin = new URL(base).origin;
  const full = s.startsWith("//") ? "https:" + s : s.startsWith("/") ? origin + s : s;
  return /^https:\/\//i.test(full) ? full : ""; // https only — an http stream would be blocked as mixed content anyway
};

async function fetchRu(anilistId: number, titleHint: string) {
  const media = (await anilistMedia(anilistId)) ??
    (titleHint ? { romaji: titleHint, english: "", synonyms: [], year: 0, episodes: 0 } : null);
  if (!media) return { ru: null, reason: "no-titles" };

  const found = await Promise.all(searchQueries(media).map((q) => aniGet(`/app/search/releases?query=${encodeURIComponent(q)}`)));
  const byId = new Map<number, any>();
  for (const f of found) for (const r of f ? asList(f.data) : []) if (r && Number(r.id) && !byId.has(Number(r.id))) byId.set(Number(r.id), r);

  let best: any = null, bestScore = -Infinity;
  for (const r of byId.values()) {
    const { total, title } = scoreRelease(r, media);
    if (title >= 30 && total > bestScore) { best = r; bestScore = total; }
  }
  if (!best || bestScore < 55) return { ru: null, reason: "no-match" };

  const got = await getRelease(Number(best.id));
  if (!got) return { ru: null, reason: "release-unavailable" };
  const { rel } = got;
  if (rel.is_blocked_by_copyrights) return { ru: null, reason: "blocked" };

  const episodes = (Array.isArray(rel.episodes) ? rel.episodes : [])
    .filter((e: any) => e && (e.hls_1080 || e.hls_720 || e.hls_480) && Number(e.ordinal) > 0)
    .map((e: any) => {
      const n = Number(e.ordinal);
      return {
        id: `ru:${Number(rel.id)}:${n}`,
        number: n,
        title: String(e.name ?? e.name_english ?? ""),
        audio: "dub",
        filler: false,
        duration: Number(e.duration) || 0,
        opening: e.opening ?? null,
        ending: e.ending ?? null,
      };
    })
    .sort((a: any, b: any) => a.number - b.number);
  if (!episodes.length) return { ru: null, reason: "no-episodes" };

  return {
    ru: {
      release: {
        id: Number(rel.id),
        alias: String(rel.alias ?? ""),
        title: String(rel.name?.main ?? ""),
        titleEn: String(rel.name?.english ?? ""),
        year: Number(rel.year) || 0,
        poster: String(rel.poster?.optimized?.src ?? rel.poster?.src ?? ""),
      },
      episodes,
    },
  };
}

async function fetchRuStreams(episodeId: string) {
  const m = /^ru:(\d+):(\d+(?:\.\d+)?)$/.exec(episodeId);
  if (!m) return { streams: [] as any[] };
  const got = await getRelease(Number(m[1]));
  if (!got) return { streams: [] as any[] };
  const ord = Number(m[2]);
  const ep = (Array.isArray(got.rel.episodes) ? got.rel.episodes : []).find((e: any) => Number(e?.ordinal) === ord);
  if (!ep) return { streams: [] as any[] };

  const secret = Deno.env.get("PROXY_SECRET");
  const proxyBase = secret ? `${Deno.env.get("SUPABASE_URL")}/functions/v1/stream-proxy` : null;
  const ref = new URL(got.base).origin + "/"; // some CDNs only serve requests that look like they come from the site
  const streams: any[] = [];
  for (const q of [1080, 720, 480]) {
    const url = absUrl(ep[`hls_${q}`], got.base);
    if (!url) continue;
    streams.push({
      url, // direct CDN link first: no bandwidth through the Edge Function when the CDN allows browser access
      alt: proxyBase ? await proxyUrl(proxyBase, secret!, url, ref, "") : "", // same stream via stream-proxy, used if the direct one fails
      format: "hls",
      quality: String(q),
      server: "AniLibria",
      priority: 0,
      subtitles: [],
    });
  }
  return { streams, skips: { opening: ep.opening ?? null, ending: ep.ending ?? null } };
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: CORS });
  if (req.method !== "POST") return json({ error: "POST only" }, 405);

  let body: any;
  try { body = await req.json(); } catch (_) { return json({ error: "Invalid JSON" }, 400); }

  try {
    if (typeof body.episodeId === "string" && body.episodeId) {
      if (body.episodeId.startsWith("ru:")) return json(await fetchRuStreams(body.episodeId)); // AniLiberty
      return json(await fetchStreams(body.episodeId)); // Anivexa
    }
    const anilistId = Number(body.anilistId) || null;
    const ru = body.lang === "ru";
    if (!anilistId) return json(ru ? { ru: null } : { providers: [] }); // both sources are looked up via the AniList id
    if (ru) return json(await fetchRu(anilistId, String(body.title ?? "")));
    return json({ providers: await fetchProviders(anilistId) });
  } catch (e) {
    console.error("get-players error:", String(e));
    return json({ error: "internal error" }, 500);
  }
});
