// supabase/functions/get-players/index.ts  (KIROKU v4.11 — Anivexa (EN) + AniLiberty (RU) + Aksor (AK))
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
//   `format` is "hls" | "mp4" | "embed" | "dash" | "other". The frontend plays hls/mp4/dash directly and
//   shows "embed" (a provider's own player page) in a sandboxed iframe; other formats are reported,
//   not silently dropped.
//   For RU, `url` is the direct AniLibria CDN link and `alt` is the same stream through stream-proxy
//   (only when PROXY_SECRET is set). The frontend tries `url` first and falls back to `alt`.
//
// RUSSIAN #2 (Aksor) — NEW in v4.11
// Request 1 — find the Yani catalogue entry + list its Aksor voices/episodes:
//   POST { anilistId, lang: "ak", title?, malId? }
//   → { ak: { catalogue: { id, title, year, poster }, voices: [{ id, name, episodes: Episode[] }] } | null, reason? }
//   Episode = { id: "ak:<videoId>", number, title: "", audio: "dub", filler: false }
//   Yani (api.yani.tv) is the metadata source; only videos whose player is Aksor are kept.
// Request 2 — stream lookup:
//   POST { episodeId: "ak:<videoId>" }
//   → { streams: [{ url, format: "dash", quality, server, priority, subtitles }, …,
//                 { url, format: "embed", ... }], skips? }
//   player.aksor.tv/api/video/<id> returns one DASH .mpd per quality (q1080/q720/…). Those CDNs only
//   allow the player.aksor.tv Origin/Referer and their CORS policy blocks KIROKU's origin, so the
//   .mpd URLs MUST go through stream-proxy (PROXY_SECRET). stream-proxy rewrites DASH manifests too;
//   without PROXY_SECRET the direct URLs are returned but browsers will usually refuse to play them.
//   The final `embed` entry is a sandboxed fallback for browsers without MSE (iOS Safari).
//
// Env vars:
//   ANIVEXA_API_URL     e.g. https://anivexa-api-production-bd428427.up.railway.app  (no trailing slash)
//                       Defaults to that same Railway URL if unset.
//   ANILIBERTY_API_URL  optional, default https://aniliberty.top/api/v1 (https://anilibria.top/api/v1 is tried as a mirror).
//   YANI_API_URL        optional, default https://api.yani.tv (Aksor metadata catalogue).
//   YANI_APPLICATION    optional, default the public Yani app header value. Override if Yani rotates it.
//   AKSOR_MEDIA_HOSTS   optional comma-separated extra CDN host suffixes allowed for Aksor .mpd URLs
//                       (tut-video.net / aksor.tv / yani.tv are always allowed).
//   PROXY_SECRET        shared with stream-proxy; when set, episode stream URLs are returned
//                       signed and routed through stream-proxy (fixes provider CORS / Referer /
//                       Authorization-header blocks). Required for reliable Aksor DASH playback.
//                       When unset, raw provider URLs are returned as-is (will fail in the browser
//                       for providers that need special headers).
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

// Same as getJson but with explicit headers and a small retry. Yani/Aksor occasionally reset a
// connection (observed on api.yani.tv); a second try turns that into a normal response instead of
// an empty tab. Only used by the new Aksor code, so Anivexa/AniLiberty keep their exact behavior.
async function getJsonHeaders(url: string, headers: Record<string, string>, ms = 12000, retries = 1): Promise<any | null> {
  for (let attempt = 0; attempt <= retries; attempt++) {
    const ctl = new AbortController();
    const t = setTimeout(() => ctl.abort(), ms);
    try {
      const r = await fetch(url, { signal: ctl.signal, headers: { Accept: "application/json", ...headers } });
      if (r.ok) return await r.json();
      console.warn("upstream non-200:", r.status, url);
      if (r.status < 500) return null; // a 4xx will not get better on retry
    } catch (e) {
      console.warn("upstream fetch failed:", url, String(e));
    } finally {
      clearTimeout(t);
    }
    if (attempt < retries) await new Promise((res) => setTimeout(res, 350));
  }
  return null;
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

type Media = { romaji: string; english: string; native: string; synonyms: string[]; year: number; episodes: number; malId: number };

// AniLiberty doesn't know AniList ids, so the titles/year/episode count come from AniList itself.
// idMal (when present) is used by the Aksor resolver for an exact Yani lookup.
// Short TTL cache: the Watch page asks RU and AK in parallel and both need the same Media object.
const anilistCache = new Map<number, { t: number; value: Media | null }>();
async function anilistMedia(id: number): Promise<Media | null> {
  const c = anilistCache.get(id);
  if (c && Date.now() - c.t < (c.value ? 10 * 60_000 : 60_000)) return c.value;
  const value = await anilistMediaFetch(id);
  if (anilistCache.size > 200) anilistCache.clear();
  anilistCache.set(id, { t: Date.now(), value });
  return value;
}
async function anilistMediaFetch(id: number): Promise<Media | null> {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), 8000);
  try {
    const r = await fetch("https://graphql.anilist.co", {
      method: "POST",
      signal: ctl.signal,
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({
        query: "query($id:Int){Media(id:$id,type:ANIME){idMal title{romaji english native} synonyms seasonYear startDate{year} episodes}}",
        variables: { id },
      }),
    });
    if (!r.ok) { console.warn("anilist non-200:", r.status); return null; }
    const m = (await r.json())?.data?.Media;
    if (!m) return null;
    return {
      romaji: String(m.title?.romaji ?? ""),
      english: String(m.title?.english ?? ""),
      native: String(m.title?.native ?? ""),
      synonyms: Array.isArray(m.synonyms) ? m.synonyms.map((x: unknown) => String(x)) : [],
      year: Number(m.seasonYear ?? m.startDate?.year) || 0,
      episodes: Number(m.episodes) || 0,
      malId: Number(m.idMal) || 0,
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
    (titleHint ? { romaji: titleHint, english: "", native: "", synonyms: [], year: 0, episodes: 0, malId: 0 } : null);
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

// =====================================================================================================
// AKSOR STREAMING — catalogue via Yani (api.yani.tv), video/quality via player.aksor.tv
// -----------------------------------------------------------------------------------------------------
// Yani is a public metadata catalogue that indexes many players. We only ever keep entries whose
// `data.player` is Aksor (and whose iframe is a player.aksor.tv/video/<32-hex> URL), so the new tab
// can never show a different provider by accident.
//
// Matching:
//   1. exact MAL id -> /anime?mal_ids=<id>            (fast, preferred — the frontend already has idMal)
//   2. AniList idMal  -> /anime?mal_ids=<id>            (when only the AniList id was sent)
//   3. title/year score over /anime?q=<title>           (best effort; Yani titles are mostly Russian,
//                                                        so this layer can miss obscure titles)
// Episode ids are self-contained: "ak:<videoId>" and the stream request only needs player.aksor.tv.
//
// The .mpd URLs are behind the player.aksor.tv origin/referer and their CORS policy does not include
// KIROKU, so the backend signs them through stream-proxy (PROXY_SECRET). stream-proxy rewrites the
// DASH manifest as well (see its own header) and keeps the open-proxy guard: a signed base directory
// only authorizes files inside that one Aksor directory.
// =====================================================================================================
const YANI_DEFAULT_APP = "o0nap18m_7a0od86";
function yaniBase(): string {
  return (Deno.env.get("YANI_API_URL") ?? "https://api.yani.tv").replace(/\/+$/, "");
}
function yaniGet(path: string, ms = 15000): Promise<any | null> {
  const app = Deno.env.get("YANI_APPLICATION") ?? YANI_DEFAULT_APP;
  return getJsonHeaders(`${yaniBase()}${path}`, { "X-Application": app }, ms, 1);
}
function aksorApiBase(): string {
  return (Deno.env.get("AKSOR_API_URL") ?? "https://player.aksor.tv/api").replace(/\/+$/, "");
}

type AkVoice = { id: string; name: string; episodes: any[] };

// Small TTL caches: catalogue matches / episode lists (10 min), video lists (5 min), negative
// lookups (2 min). Signed stream URLs are never cached here.
const akListCache = new Map<number, { t: number; value: any; neg: boolean }>();
const akVideoCache = new Map<number, { t: number; value: any[] }>();
function akCacheGet(key: number): any | null {
  const c = akListCache.get(key);
  if (!c) return null;
  if (Date.now() - c.t < (c.neg ? 2 * 60_000 : 10 * 60_000)) return c.value;
  akListCache.delete(key);
  return null;
}
function akCacheSet(key: number, value: any, neg = false): void {
  if (akListCache.size > 100) akListCache.clear();
  akListCache.set(key, { t: Date.now(), value, neg });
}

function yaniTitles(item: any): string[] {
  const out: string[] = [];
  if (item?.title) out.push(String(item.title));
  if (Array.isArray(item?.other_titles)) out.push(...item.other_titles.map((x: unknown) => String(x)));
  if (item?.anime_url) out.push(String(item.anime_url).replace(/-/g, " "));
  return out.filter(Boolean);
}
// Same shape as scoreRelease, but against Yani's catalogue fields.
function scoreYaniItem(item: any, m: Media): { total: number; title: number } {
  const mine = [m.english, m.romaji, m.native, ...m.synonyms].filter(Boolean);
  const theirs = yaniTitles(item);
  let title = 0;
  for (const a of mine) for (const b of theirs) title = Math.max(title, titleScore(a, b));
  let total = title;
  const y = Number(item?.year) || 0;
  if (y && m.year) {
    const d = Math.abs(y - m.year);
    total += d === 0 ? 25 : d === 1 ? 8 : -25;
  }
  return { total, title };
}

async function yaniByMal(malId: number): Promise<any | null> {
  if (!(malId > 0)) return null;
  const d = await yaniGet(`/anime?mal_ids=${malId}`);
  const list = Array.isArray(d?.response) ? d.response : [];
  return list.find((x: any) => Number(x?.remote_ids?.myanimelist_id) === malId) || list[0] || null;
}
async function yaniByTitle(m: Media): Promise<any | null> {
  const queries = new Set(searchQueries(m));
  if (m.native) queries.add(m.native);
  const found = await Promise.all(
    [...queries].slice(0, 6).map((q) => yaniGet(`/anime?q=${encodeURIComponent(q)}&limit=10`)),
  );
  const byId = new Map<number, any>();
  for (const d of found) for (const x of (Array.isArray(d?.response) ? d.response : [])) {
    const id = Number(x?.anime_id);
    if (id && !byId.has(id)) byId.set(id, x);
  }
  let best: any = null, bestScore = -Infinity;
  for (const x of byId.values()) {
    const { total, title } = scoreYaniItem(x, m);
    if (title >= 30 && total > bestScore) { best = x; bestScore = total; }
  }
  return best && bestScore >= 55 ? best : null;
}

const AKSOR_IFRAME_RE = /(?:https?:)?\/\/player\.aksor\.tv\/video\/([a-f0-9]{32})(?:[/?#]|$)/i;
function isAksorVideo(v: any): boolean {
  return /aksor/i.test(String(v?.data?.player ?? "")) || /player\.aksor\.tv/i.test(String(v?.iframe_url ?? ""));
}
async function yaniVideos(catalogueId: number): Promise<any[]> {
  const c = akVideoCache.get(catalogueId);
  if (c && Date.now() - c.t < 5 * 60_000) return c.value;
  const d = await yaniGet(`/anime/${catalogueId}/videos`, 20000);
  const list = Array.isArray(d?.response) ? d.response.filter(isAksorVideo) : [];
  if (list.length) {
    if (akVideoCache.size > 100) akVideoCache.clear();
    akVideoCache.set(catalogueId, { t: Date.now(), value: list });
  }
  return list;
}
function buildAkVoices(videos: any[]): AkVoice[] {
  const groups = new Map<string, { name: string; eps: Map<number, { id: string; number: number; index: number }> }>();
  for (const v of videos) {
    if (!v || typeof v !== "object" || !isAksorVideo(v)) continue;
    const m = AKSOR_IFRAME_RE.exec(String(v.iframe_url ?? ""));
    if (!m) continue;
    const num = Number(v.number);
    if (!(num > 0 && Number.isFinite(num))) continue;
    const name = String(v?.data?.dubbing ?? "").trim() || "Aksor";
    const index = Number(v?.index) || 0;
    let g = groups.get(name);
    if (!g) { g = { name, eps: new Map() }; groups.set(name, g); }
    const prev = g.eps.get(num);
    if (!prev || index < prev.index) g.eps.set(num, { id: `ak:${m[1].toLowerCase()}`, number: num, index });
  }
  const out: AkVoice[] = [];
  for (const g of groups.values()) {
    const episodes = [...g.eps.values()]
      .sort((a, b) => a.number - b.number)
      .map((e) => ({ id: e.id, number: e.number, title: "", audio: "dub", filler: false }));
    if (episodes.length) out.push({ id: "", name: g.name, episodes });
  }
  // Fullest voice first, then alphabetical — deterministic between requests.
  out.sort((a, b) => (b.episodes.length - a.episodes.length) || a.name.localeCompare(b.name));
  out.forEach((v, i) => { v.id = "v" + i; });
  return out;
}

async function fetchAk(anilistId: number, titleHint: string, malHint: number): Promise<any> {
  const cached = akCacheGet(anilistId);
  if (cached !== null) return cached;

  let cat: any = null;
  const malId = Number(malHint) || 0;
  if (malId > 0) cat = await yaniByMal(malId);
  if (!cat) {
    const media = (await anilistMedia(anilistId)) ??
      (titleHint ? { romaji: titleHint, english: "", native: "", synonyms: [], year: 0, episodes: 0, malId } : null);
    const exact = Number(media?.malId) || 0;
    if (exact > 0 && exact !== malId) cat = await yaniByMal(exact);
    if (!cat && media) cat = await yaniByTitle(media);
  }
  if (!cat) {
    const miss = { ak: null, reason: "no-match" };
    akCacheSet(anilistId, miss, true);
    return miss;
  }

  const videos = await yaniVideos(Number(cat.anime_id));
  const voices = buildAkVoices(videos);
  if (!voices.length) {
    const miss = { ak: null, reason: "no-aksor" };
    akCacheSet(anilistId, miss, true);
    return miss;
  }

  const result = {
    ak: {
      catalogue: {
        id: Number(cat.anime_id),
        title: String(cat.title ?? ""),
        year: Number(cat.year) || 0,
        poster: absUrl(cat.poster?.big ?? cat.poster?.fullsize ?? cat.poster?.medium ?? "", "https://yani.tv"),
      },
      voices,
    },
  };
  akCacheSet(anilistId, result);
  return result;
}

function aksorHeight(key: string): number {
  const k = String(key).toLowerCase();
  const map: Record<string, number> = { q360: 360, q480: 480, q720: 720, q1080: 1080, q2k: 1440, q4k: 2160 };
  if (map[k]) return map[k];
  const m = /(\d{3,4})/.exec(k);
  return m ? Number(m[1]) : 0;
}
function allowedAksorHost(host: string): boolean {
  const extra = (Deno.env.get("AKSOR_MEDIA_HOSTS") ?? "")
    .split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
  const list = ["tut-video.net", "aksor.tv", "yani.tv", ...extra];
  return list.some((s) => host === s || host.endsWith("." + s));
}
function isAllowedAksorMediaUrl(raw: string): boolean {
  try {
    const u = new URL(raw);
    return u.protocol === "https:" && allowedAksorHost(u.hostname.toLowerCase());
  } catch { return false; }
}

async function fetchAkStreams(episodeId: string) {
  const m = /^ak:([a-f0-9]{32})$/i.exec(episodeId);
  if (!m) return { streams: [] as any[] };
  const id = m[1].toLowerCase();
  const embed = () => ({
    url: `https://player.aksor.tv/video/${id}`,
    format: "embed",
    quality: "auto",
    server: "Aksor",
    priority: -1,
    subtitles: [] as any[],
  });
  // Referer is what player.aksor.tv's own frontend sends; the API answers without it too, but this
  // keeps the request consistent with the CDN rules applied below.
  const data = await getJsonHeaders(`${aksorApiBase()}/video/${id}`, { Referer: "https://player.aksor.tv/" }, 12000, 1);
  if (!data || typeof data !== "object") return { streams: [embed()] };

  const qualities = (data.qualities && typeof data.qualities === "object")
    ? data.qualities as Record<string, unknown>
    : {};
  const secret = Deno.env.get("PROXY_SECRET");
  const proxyBase = secret ? `${Deno.env.get("SUPABASE_URL")}/functions/v1/stream-proxy` : null;
  const ref = "https://player.aksor.tv/"; // makes stream-proxy send the Origin/Referer the CDN expects
  const streams: any[] = [];
  for (const [key, value] of Object.entries(qualities)) {
    const raw = typeof value === "string" ? value.trim() : "";
    if (!raw) continue;
    if (!isAllowedAksorMediaUrl(raw)) {
      console.warn("aksor: refused media host", key, raw.slice(0, 120));
      continue;
    }
    streams.push({
      url: proxyBase ? await proxyUrl(proxyBase, secret!, raw, ref, "") : raw,
      format: "dash",
      quality: String(aksorHeight(key)),
      server: "Aksor",
      priority: 0,
      subtitles: [],
    });
  }
  streams.sort((a, b) => (parseInt(b.quality, 10) || 0) - (parseInt(a.quality, 10) || 0));
  // Last-resort fallback for browsers without Media Source Extensions (notably iOS Safari): the
  // provider's own player page. It is sandboxed by the frontend and owns its quality menu, so the
  // Shaka path above stays the primary one everywhere MSE is available.
  streams.push(embed());
  const skips = {
    opening: Number(data.opening_length) > 0
      ? { time: Number(data.opening_start) || 0, length: Number(data.opening_length) || 0 } : null,
    ending: Number(data.ending_length) > 0
      ? { time: Number(data.ending_start) || 0, length: Number(data.ending_length) || 0 } : null,
  };
  return { streams, skips };
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: CORS });
  if (req.method !== "POST") return json({ error: "POST only" }, 405);

  let body: any;
  try { body = await req.json(); } catch (_) { return json({ error: "Invalid JSON" }, 400); }

  try {
    if (typeof body.episodeId === "string" && body.episodeId) {
      if (body.episodeId.startsWith("ru:")) return json(await fetchRuStreams(body.episodeId)); // AniLiberty
      if (body.episodeId.startsWith("ak:")) return json(await fetchAkStreams(body.episodeId)); // Aksor
      return json(await fetchStreams(body.episodeId)); // Anivexa
    }
    const anilistId = Number(body.anilistId) || null;
    const ru = body.lang === "ru";
    const ak = body.lang === "ak";
    if (!anilistId) return json(ak ? { ak: null } : ru ? { ru: null } : { providers: [] });
    if (ak) return json(await fetchAk(anilistId, String(body.title ?? ""), Number(body.malId) || 0));
    if (ru) return json(await fetchRu(anilistId, String(body.title ?? "")));
    return json({ providers: await fetchProviders(anilistId) });
  } catch (e) {
    console.error("get-players error:", String(e));
    return json({ error: "internal error" }, 500);
  }
});
