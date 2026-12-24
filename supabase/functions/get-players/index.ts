// supabase/functions/get-players/index.ts  (KIROKU v5.2 — Unified Multi-Provider Adapter Architecture)
//
// Providers:
//   ENGLISH:
//     - Anivexa     (live — split fast/slow subsets: anikoto/anipm/kaa/anizone vs animegg)
//     - AnimeEmbed  (gated stub — official API URL/docs not available; reads ANIMEEMBED_API_URL / ANIMEEMBED_TOKEN)
//   RUSSIAN:
//     - AniLiberty  (live — aniliberty.top/api/v1 + anilibria.top mirror)
//     - Aksor       (live — Yani api.yani.tv -> player.aksor.tv DASH via stream-proxy + embed fallback)
//     - CVH         (live — CdnVideoHub plapi.cdnvideohub.com HLS/DASH/MP4 via stream-proxy, okcdn.ru allowlist)
//     - Alloha      (secret-gated — api.alloha.tv iframe embed; requires ALLOHA_TOKEN secret)
//
// Unified catalog API (v5.2):
//   POST { action: "catalog", anilistId, lang: "en"|"ru", subset?: "fast"|"slow"|"aniliberty"|"yani"|"all", title?, malId? }
//   → { lang, subset, providers: ProviderCatalogResult[] }
//
// Backward-compatible legacy requests (preserved unchanged):
//   POST { anilistId, malId?, title? }             → { providers: AnivexaProvider[] }
//   POST { anilistId, lang: "ru", title? }         → { ru: { release, episodes } | null, reason? }
//   POST { anilistId, lang: "ak", title?, malId? } → { ak: { catalogue, voices } | null, reason? }
//   POST { anilistId, lang: "cvh", title?, malId? }→ { cvh: ProviderCatalogResult }
//   POST { anilistId, lang: "alloha", title?, malId? } → { alloha: ProviderCatalogResult }
//
// Stream lookup (all providers share one response shape):
//   POST { episodeId }
//     "ru:<releaseId>:<ordinal>"                         → AniLiberty HLS (+ OP/ED skips)
//     "ak:<32-hex>"                                      → Aksor DASH (+ embed fallback + OP/ED skips)
//     "cvh:<vkId>"                                       → CVH HLS/DASH/MP4 (proxied via stream-proxy)
//     "alloha:<kp|imdb>:<id>:<season>:<ep>:<transId>"    → Alloha sandboxed iframe embed
//     "animeembed:..."                                   → gated stub (returns empty until configured)
//     "watch/<slug>/<id>/<sub|dub>/<slug>-<ep>"          → Anivexa HLS/MP4/embed (+ intro/outro skips)
//   → { streams: [{ url, alt?, format, quality, server, priority, subtitles, subtitleType?, audioLang? }], skips?, provider?, reason? }
//
// Env vars / Supabase secrets:
//   PROXY_SECRET        shared with stream-proxy (required for Aksor DASH, CVH HLS/DASH/MP4, Anivexa CORS/Referer)
//   ANIVEXA_API_URL     optional, default https://anivexa-api-production-bd428427.up.railway.app
//   ANILIBERTY_API_URL  optional, default https://aniliberty.top/api/v1 (anilibria.top mirror is automatic)
//   YANI_API_URL        optional, default https://api.yani.tv
//   YANI_APPLICATION    optional, default public Yani X-Application header value
//   AKSOR_API_URL       optional, default https://player.aksor.tv/api
//   AKSOR_MEDIA_HOSTS   optional comma-separated extra CDN host suffixes for Aksor
//   CVH_API_URL         optional, default https://plapi.cdnvideohub.com/api/v1/player/sv
//   CVH_PUB             optional, default "745" (Yani publisher id; "747" is AnimeGO)
//   CVH_AGGR            optional, default "mali" (MAL ID aggregator — exact season match for AniList)
//   CVH_MEDIA_HOSTS     optional comma-separated extra CDN host suffixes for CVH
//   ALLOHA_TOKEN        required for Alloha (secret; provider stays disabled/hidden when unset)
//   ALLOHA_API_URL      optional, default https://api.alloha.tv
//   ANIMEEMBED_API_URL  reserved for future official AnimeEmbed API URL
//   ANIMEEMBED_TOKEN    reserved for future official AnimeEmbed secret
//
// Deploy: supabase functions deploy get-players   (keep verify_jwt = false in supabase/config.toml)

// ---- Shared HMAC signing (duplicated in stream-proxy/index.ts; keep both copies in sync). ----
const enc = new TextEncoder();
const hex = (b: ArrayBuffer) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");

async function hmacKey(secret: string) {
  return crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
}
async function sign(secret: string, url: string, ref: string, extra: string): Promise<string> {
  return hex(await crypto.subtle.sign("HMAC", await hmacKey(secret), enc.encode(url + "\n" + ref + "\n" + extra)));
}
async function proxyUrl(base: string, secret: string, url: string, ref: string, extra: string): Promise<string> {
  const q = new URLSearchParams({ u: url, r: ref });
  if (extra) q.set("h", extra);
  q.set("s", await sign(secret, url, ref, extra));
  return `${base}?${q}`;
}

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

const BROWSER_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36";

// ---- Shared types for unified provider adapter architecture ----
export type NormalizedEp = {
  id: string;
  number: number;
  title: string;
  audio: "sub" | "dub";
  filler: boolean;
  duration?: number;
  season?: number;
  opening?: any;
  ending?: any;
  voiceType?: string;
};
export type NormalizedStudio = {
  id: string;
  name: string;
  audio: "sub" | "dub" | "both";
  voiceType?: string;
  episodes: NormalizedEp[];
  sub?: NormalizedEp[];
  dub?: NormalizedEp[];
};
export type ProviderCatalogResult = {
  id: string;
  name: string;
  lang: "en" | "ru";
  configured: boolean;
  available: boolean;
  playback: "native" | "embed" | "mixed";
  studios: NormalizedStudio[];
  meta?: Record<string, unknown>;
  reason?: string;
};
type StreamEntry = {
  url: string;
  alt?: string;
  format: "hls" | "mp4" | "embed" | "dash" | "other";
  quality: string;
  server: string;
  priority: number;
  subtitles: { url: string; label: string; lang: string; format: string }[];
  subtitleType?: string;
  audioLang?: string;
};
type StreamResult = {
  streams: StreamEntry[];
  skips?: { opening: any; ending: any };
  provider?: string;
  reason?: string;
};
type LookupContext = {
  anilistId: number;
  titleHint: string;
  malHint: number;
};

// ---- HTTP helpers ----
async function getJson(url: string, ms = 10000): Promise<any | null> {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), ms);
  try {
    const r = await fetch(url, { signal: ctl.signal, headers: { Accept: "application/json", "User-Agent": BROWSER_UA } });
    if (!r.ok) { console.warn("upstream non-200:", r.status, redactUrl(url)); return null; }
    return await r.json();
  } catch (e) {
    console.warn("upstream fetch failed:", redactUrl(url), String(e));
    return null;
  } finally {
    clearTimeout(t);
  }
}

async function getJsonHeaders(url: string, headers: Record<string, string>, ms = 10000, retries = 1): Promise<any | null> {
  for (let attempt = 0; attempt <= retries; attempt++) {
    const ctl = new AbortController();
    const t = setTimeout(() => ctl.abort(), ms);
    let timedOut = false;
    try {
      const r = await fetch(url, {
        signal: ctl.signal,
        headers: { Accept: "application/json", "User-Agent": BROWSER_UA, ...headers },
      });
      if (r.ok) return await r.json();
      console.warn("upstream non-200:", r.status, redactUrl(url));
      if (r.status < 500) return null;
    } catch (e) {
      timedOut = String(e).includes("AbortError") || String(e).toLowerCase().includes("abort");
      console.warn("upstream fetch failed:", redactUrl(url), String(e));
      if (timedOut) return null; // do not double-wait on a full timeout
    } finally {
      clearTimeout(t);
    }
    if (attempt < retries) await new Promise((res) => setTimeout(res, 280));
  }
  return null;
}

// Keep secrets (e.g. Alloha token query param) out of logs.
function redactUrl(raw: string): string {
  return String(raw).replace(/([?&](?:token|api_?key|key|secret)=)[^&]*/gi, "$1***");
}

function getProxyConfig(): { secret: string; proxyBase: string; isExternal: boolean } | null {
  const secret = Deno.env.get("PROXY_SECRET") ?? "";
  const custom = (Deno.env.get("STREAM_PROXY_URL") ?? "").trim().replace(/\/+$/, "");
  if (secret && /^https:\/\//i.test(custom)) {
    return { secret, proxyBase: custom, isExternal: true };
  }
  const supaUrl = Deno.env.get("SUPABASE_URL") ?? "";
  if (!secret || !supaUrl) return null;
  return { secret, proxyBase: `${supaUrl}/functions/v1/stream-proxy`, isExternal: false };
}

function egressMode(proxy: { isExternal: boolean } | null): "saver" | "balanced" | "proxy" {
  const raw = (Deno.env.get("EGRESS_MODE") ?? "").trim().toLowerCase();
  if (raw === "saver" || raw === "balanced" || raw === "proxy") return raw;
  if (proxy?.isExternal) return "proxy";
  return "balanced";
}

function envHosts(name: string): string[] {
  return (Deno.env.get(name) ?? "").split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
}
function hostMatches(host: string, allow: string[]): boolean {
  const h = host.toLowerCase();
  return allow.some((s) => h === s || h.endsWith("." + s));
}

// ---- Title matching & normalization helpers ----
export function norm(s: unknown): string {
  return String(s ?? "").toLowerCase().normalize("NFKD").replace(/[\u0300-\u036f]/g, "")
    .replace(/[^\p{L}\p{N}]+/gu, " ").trim();
}

export function cleanStudioName(raw: unknown, fallback = "Original"): string {
  const s = String(raw ?? "").trim();
  if (!s) return fallback;
  const stripped = s.replace(/^(?:озвучка|дубляж|озвучивание|перевод)\s+/iu, "").trim();
  return stripped || s;
}

export function detectStudioAudio(studioName: string, voiceType = ""): "sub" | "dub" {
  const combined = `${studioName} ${voiceType}`;
  return /(?:субтитр|subtitles?|softsub|hardsub|\bsub\b)/iu.test(combined) ? "sub" : "dub";
}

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

type Media = {
  romaji: string;
  english: string;
  native: string;
  synonyms: string[];
  year: number;
  episodes: number;
  airedEpisodes?: number;
  format?: string;
  status?: string;
  malId: number;
};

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
    const bare = t.replace(/[:!?'’".,;]/g, "").replace(/\s+/g, " ").trim();
    if (bare && bare !== t) out.add(bare);
  }
  return [...out].slice(0, 5);
}

const absUrl = (u: unknown, base: string): string => {
  const s = typeof u === "string" ? u.trim() : "";
  if (!s) return "";
  try {
    const origin = new URL(base).origin;
    const full = s.startsWith("//") ? "https:" + s : s.startsWith("/") ? origin + s : s;
    return /^https:\/\//i.test(full) ? full : "";
  } catch { return ""; }
};

// ---- Shared AniList Media lookup with TTL cache + in-flight dedup ----
const anilistCache = new Map<number, { t: number; value: Media | null }>();
const anilistInflight = new Map<number, Promise<Media | null>>();

async function anilistMedia(id: number): Promise<Media | null> {
  const c = anilistCache.get(id);
  if (c && Date.now() - c.t < (c.value ? 10 * 60_000 : 60_000)) return c.value;
  const inflight = anilistInflight.get(id);
  if (inflight) return inflight;
  const p = anilistMediaFetch(id).then((value) => {
    if (anilistCache.size > 200) anilistCache.clear();
    anilistCache.set(id, { t: Date.now(), value });
    anilistInflight.delete(id);
    return value;
  });
  anilistInflight.set(id, p);
  return p;
}

async function anilistMediaFetch(id: number): Promise<Media | null> {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), 7000);
  try {
    const r = await fetch("https://graphql.anilist.co", {
      method: "POST",
      signal: ctl.signal,
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({
        query: "query($id:Int){Media(id:$id,type:ANIME){idMal format status title{romaji english native} synonyms seasonYear startDate{year} episodes nextAiringEpisode{episode}}}",
        variables: { id },
      }),
    });
    if (!r.ok) { console.warn("anilist non-200:", r.status); return null; }
    const m = (await r.json())?.data?.Media;
    if (!m) return null;
    const nextEp = Number(m.nextAiringEpisode?.episode) || 0;
    const airedEpisodes = nextEp > 1 ? nextEp - 1 : (Number(m.episodes) || 0);
    return {
      romaji: String(m.title?.romaji ?? ""),
      english: String(m.title?.english ?? ""),
      native: String(m.title?.native ?? ""),
      synonyms: Array.isArray(m.synonyms) ? m.synonyms.map((x: unknown) => String(x)) : [],
      year: Number(m.seasonYear ?? m.startDate?.year) || 0,
      episodes: Number(m.episodes) || 0,
      airedEpisodes,
      format: String(m.format ?? ""),
      status: String(m.status ?? ""),
      malId: Number(m.idMal) || 0,
    };
  } catch (e) {
    console.warn("anilist fetch failed:", String(e));
    return null;
  } finally {
    clearTimeout(t);
  }
}

async function mediaOrHint(ctx: LookupContext): Promise<Media | null> {
  const m = await anilistMedia(ctx.anilistId);
  if (m) return m;
  if (ctx.titleHint || ctx.malHint) {
    return { romaji: ctx.titleHint, english: "", native: "", synonyms: [], year: 0, episodes: 0, malId: ctx.malHint || 0 };
  }
  return null;
}

// =====================================================================================================
// 1. ANIVEXA (English — live)
// Live latency audit showed anikoto/anipm/kaa/anizone settle in ~0.4–1.2s while animegg takes ~10.6s.
// Splitting into fast/slow subsets lets KIROKU render English players in ~1s and merge animegg lazily.
// =====================================================================================================
function anivexaBase(): string {
  return (Deno.env.get("ANIVEXA_API_URL") ?? "https://anivexa-api-production-bd428427.up.railway.app").replace(/\/+$/, "");
}

type Ep = { id: string; number: number; title: string; audio: "sub" | "dub"; filler: boolean };
function normEp(e: any, fallbackAudio: "sub" | "dub"): Ep | null {
  const id = typeof e?.id === "string" ? e.id : "";
  if (!id) return null;
  return {
    id,
    number: Number(e.number) || 0,
    title: String(e.title ?? ""),
    audio: (e.audio === "dub" || e.audio === "sub") ? e.audio : fallbackAudio,
    filler: !!e.filler,
  };
}

const PROVIDER_NAMES: Record<string, string> = {
  reanime: "Reanime", anihq: "AniHQ", anikoto: "AniKoto", animegg: "AnimeGG", animenosub: "AnimeNoSub",
  anizone: "AniZone", aniwaves: "AniWaves", pahenime: "Pahenime", kaa: "KickAssAnime",
  animedunya: "AnimeDunya", animeonsen: "AnimeOnsen", anipm: "Ani.pm", animeheaven: "AnimeHeaven", mmani: "MMani",
};
const ANIVEXA_FAST = ["anikoto", "kaa", "anizone"];
const ANIVEXA_SLOW = ["animegg"];
const ENGLISH_PROVIDERS = ["anikoto", "animegg", "kaa", "anizone"];
const BLOCKED_EMBED_HOSTS = ["settlar.io"];
function isBlockedEmbedUrl(raw: string): boolean {
  try { return hostMatches(new URL(raw).hostname, BLOCKED_EMBED_HOSTS); } catch (_) { return true; }
}

const anivexaCache = new Map<string, { t: number; value: { slug: string; name: string; sub: Ep[]; dub: Ep[] }[]; neg: boolean }>();
const anivexaInflight = new Map<string, Promise<{ slug: string; name: string; sub: Ep[]; dub: Ep[] }[]>>();

async function fetchAnivexaProviders(anilistId: number, subset: "fast" | "slow" | "all" = "all") {
  const list = subset === "fast" ? ANIVEXA_FAST : subset === "slow" ? ANIVEXA_SLOW : ENGLISH_PROVIDERS;
  const ck = `${anilistId}:${subset}`;
  const c = anivexaCache.get(ck);
  if (c && Date.now() - c.t < (c.neg ? 60_000 : 10 * 60_000)) return c.value;
  const inflight = anivexaInflight.get(ck);
  if (inflight) return inflight;

  const timeoutMs = subset === "fast" ? 8500 : 15000;
  const p = (async () => {
    const path = `${list.join("/")}/${anilistId}`;
    const data = await getJsonHeaders(`${anivexaBase()}/episodes/${path}?map=false`, {}, timeoutMs, 1);
    const providers: { slug: string; name: string; sub: Ep[]; dub: Ep[] }[] = [];
    if (data && typeof data === "object") {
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
      providers.sort((a, b) => ENGLISH_PROVIDERS.indexOf(a.slug) - ENGLISH_PROVIDERS.indexOf(b.slug));
    }
    if (anivexaCache.size > 150) anivexaCache.clear();
    anivexaCache.set(ck, { t: Date.now(), value: providers, neg: providers.length === 0 });
    anivexaInflight.delete(ck);
    return providers;
  })();
  anivexaInflight.set(ck, p);
  return p;
}

export function normalizeAnivexaCatalog(raw: { slug: string; name: string; sub: Ep[]; dub: Ep[] }[]): ProviderCatalogResult {
  const studios: NormalizedStudio[] = raw.map((p) => {
    const hasSub = p.sub.length > 0, hasDub = p.dub.length > 0;
    return {
      id: p.slug,
      name: p.name,
      audio: hasSub && hasDub ? "both" : hasSub ? "sub" : "dub",
      voiceType: hasSub && hasDub ? "Sub / Dub" : hasSub ? "Sub" : "Dub",
      episodes: hasSub ? p.sub : p.dub,
      sub: p.sub,
      dub: p.dub,
    };
  });
  return {
    id: "anivexa",
    name: "Anivexa",
    lang: "en",
    configured: true,
    available: studios.length > 0,
    playback: "mixed",
    studios,
    reason: studios.length ? undefined : "no-match",
  };
}

function detectFormat(s: any): "hls" | "mp4" | "embed" | "dash" | "other" {
  const t = String(s?.type ?? "").toLowerCase();
  if (t === "embed") return "embed";
  if (t === "hls" || /\.m3u8(\?|$)/i.test(String(s?.url))) return "hls";
  if (t === "mp4" || /\.mp4(\?|$)/i.test(String(s?.url))) return "mp4";
  if (t === "dash" || /\.mpd(\?|$)/i.test(String(s?.url))) return "dash";
  return "other";
}

function normSkip(seg: any): { start: number; end: number } | null {
  if (!seg || typeof seg !== "object") return null;
  if (seg.start != null && seg.end != null) {
    const a = Number(seg.start), b = Number(seg.end);
    return Number.isFinite(a) && Number.isFinite(b) && b > a ? { start: a, end: b } : null;
  }
  if (seg.time != null && seg.length != null) {
    const a = Number(seg.time), l = Number(seg.length);
    return Number.isFinite(a) && Number.isFinite(l) && l > 0 ? { start: a, end: a + l } : null;
  }
  return null;
}

async function fetchAnivexaStreams(episodeId: string): Promise<StreamResult> {
  const path = episodeId.replace(/^anivexa:/i, "").replace(/^\/+/, "");
  if (!/^watch\/[a-z0-9]+\/\d+\/(sub|dub)\/[a-z0-9]+-\d+$/i.test(path)) return { streams: [], provider: "anivexa" };

  const data = await getJson(`${anivexaBase()}/${path}`, 12000);
  const raw = Array.isArray(data?.streams) ? data.streams : [];
  const proxy = getProxyConfig();
  const embedFallbacks: StreamEntry[] = [];
  const seenEmbed = new Set<string>();
  let opening: any = null, ending: any = null;

  const streams: StreamEntry[] = [];
  for (const s of raw) {
    if (!s || typeof s !== "object") continue;
    if (!opening && s.intro) opening = normSkip(s.intro);
    if (!ending && s.outro) ending = normSkip(s.outro);

    const emb = typeof s.embedUrl === "string" ? s.embedUrl : (typeof s.embed === "string" ? s.embed : "");
    if (emb && /^https:\/\//i.test(emb) && !seenEmbed.has(emb) && !isBlockedEmbedUrl(emb)) {
      seenEmbed.add(emb);
      embedFallbacks.push({
        url: emb,
        format: "embed",
        quality: "auto",
        server: String(s.server ?? "Embed"),
        priority: -1,
        subtitles: [],
        subtitleType: s.subtitleType ? String(s.subtitleType) : undefined,
        audioLang: s.audioLang ? String(s.audioLang) : undefined,
      });
    }

    if (typeof s.url !== "string" || s.isActive === false) continue;
    const fmt = detectFormat(s);
    if (fmt === "embed" && (!/^https:\/\//i.test(s.url) || isBlockedEmbedUrl(s.url))) continue;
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
            format: /\.vtt(\?|$)/i.test(t.url) ? "vtt" : String(t.format ?? "other"),
          }))
      : [];
    const needsProxy = !!(ref || extra);
    const mode = egressMode(proxy);
    const proxied = (fmt !== "embed" && proxy) ? await proxyUrl(proxy.proxyBase, proxy.secret, url, ref, extra) : "";
    const directFirst = fmt !== "embed" && (!needsProxy || mode === "saver") && (!proxy?.isExternal || mode === "saver");
    const primaryUrl = fmt === "embed" ? url : (directFirst ? url : (proxied || url));
    const altUrl = fmt === "embed" ? undefined : (directFirst && proxied ? proxied : undefined);
    streams.push({
      url: primaryUrl,
      ...(altUrl ? { alt: altUrl } : {}),
      format: fmt,
      quality: String(s.quality ?? "auto"),
      server: String(s.server ?? ""),
      priority: (mode === "saver" && fmt !== "embed" && !proxy?.isExternal) ? -1 : (Number(s.priority) || 0),
      subtitles,
      subtitleType: s.subtitleType ? String(s.subtitleType) : undefined,
      audioLang: s.audioLang ? String(s.audioLang) : undefined,
    });
  }
  const mode = egressMode(proxy);
  for (const ef of embedFallbacks) {
    if (mode === "saver" && !proxy?.isExternal) ef.priority = 10;
    streams.push(ef);
  }
  return {
    streams,
    skips: (opening || ending) ? { opening, ending } : undefined,
    provider: "anivexa",
  };
}

// =====================================================================================================
// 2. ANIMEEMBED (English — gated stub pending official API URL & docs)
// No official public streaming API documentation for "AnimeEmbed" was found. Rather than guessing
// endpoints or substituting an unrelated service, this adapter stays cleanly gated until configured.
// =====================================================================================================
function fetchAnimeEmbedCatalog(): ProviderCatalogResult {
  const apiUrl = (Deno.env.get("ANIMEEMBED_API_URL") ?? "").trim();
  if (!apiUrl) {
    return {
      id: "animeembed",
      name: "AnimeEmbed",
      lang: "en",
      configured: false,
      available: false,
      playback: "embed",
      studios: [],
      reason: "missing-docs-or-url",
    };
  }
  return {
    id: "animeembed",
    name: "AnimeEmbed",
    lang: "en",
    configured: false,
    available: false,
    playback: "embed",
    studios: [],
    reason: "adapter-awaiting-spec",
  };
}

// =====================================================================================================
// 3. ANILIBERTY / ANILIBRIA (Russian — live)
// =====================================================================================================
function aniBases(): string[] {
  const own = Deno.env.get("ANILIBERTY_API_URL");
  const list = [own, "https://aniliberty.top/api/v1", "https://anilibria.top/api/v1"].filter(Boolean) as string[];
  return [...new Set(list.map((u) => u.replace(/\/+$/, "")))];
}

async function aniGet(path: string, ms = 8000): Promise<{ data: any; base: string } | null> {
  for (const base of aniBases()) {
    const data = await getJson(`${base}${path}`, ms);
    if (data) return { data, base };
  }
  return null;
}

const asList = (d: any): any[] => (Array.isArray(d) ? d : Array.isArray(d?.data) ? d.data : []);
const asRelease = (d: any): any => (d && typeof d === "object" && d.id ? d : d?.data && d.data.id ? d.data : null);

const relCache = new Map<number, { t: number; rel: any; base: string }>();
async function getRelease(id: number): Promise<{ rel: any; base: string } | null> {
  const c = relCache.get(id);
  if (c && Date.now() - c.t < 2 * 60_000) return c;
  const r = await aniGet(`/anime/releases/${id}`, 10000);
  const rel = r ? asRelease(r.data) : null;
  if (!r || !rel) return null;
  if (relCache.size > 60) relCache.clear();
  relCache.set(id, { t: Date.now(), rel, base: r.base });
  return { rel, base: r.base };
}

const ruListCache = new Map<number, { t: number; value: any; neg: boolean }>();
const ruInflight = new Map<number, Promise<any>>();

async function fetchRu(anilistId: number, titleHint: string) {
  const c = ruListCache.get(anilistId);
  if (c && Date.now() - c.t < (c.neg ? 2 * 60_000 : 10 * 60_000)) return c.value;
  const inflight = ruInflight.get(anilistId);
  if (inflight) return inflight;

  const p = (async () => {
    const media = (await anilistMedia(anilistId)) ??
      (titleHint ? { romaji: titleHint, english: "", native: "", synonyms: [], year: 0, episodes: 0, malId: 0 } : null);
    if (!media) return { ru: null, reason: "no-titles" };

    const found = await Promise.all(searchQueries(media).map((q) => aniGet(`/app/search/releases?query=${encodeURIComponent(q)}`, 7000)));
    const byId = new Map<number, any>();
    for (const f of found) for (const r of f ? asList(f.data) : []) if (r && Number(r.id) && !byId.has(Number(r.id))) byId.set(Number(r.id), r);

    let best: any = null, bestScore = -Infinity;
    for (const r of byId.values()) {
      const { total, title } = scoreRelease(r, media);
      if (title >= 30 && total > bestScore) { best = r; bestScore = total; }
    }
    if (!best || bestScore < 55) {
      const miss = { ru: null, reason: "no-match" };
      if (ruListCache.size > 120) ruListCache.clear();
      ruListCache.set(anilistId, { t: Date.now(), value: miss, neg: true });
      return miss;
    }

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
          audio: "dub" as const,
          filler: false,
          duration: Number(e.duration) || 0,
          opening: e.opening ?? null,
          ending: e.ending ?? null,
        };
      })
      .sort((a: any, b: any) => a.number - b.number);
    if (!episodes.length) return { ru: null, reason: "no-episodes" };

    const result = {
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
    if (ruListCache.size > 120) ruListCache.clear();
    ruListCache.set(anilistId, { t: Date.now(), value: result, neg: false });
    return result;
  })().finally(() => { ruInflight.delete(anilistId); });

  ruInflight.set(anilistId, p);
  return p;
}

export function normalizeRuCatalog(raw: { ru: any; reason?: string }): ProviderCatalogResult {
  const eps = raw?.ru?.episodes;
  if (!Array.isArray(eps) || !eps.length) {
    return {
      id: "aniliberty",
      name: "AniLiberty",
      lang: "ru",
      configured: true,
      available: false,
      playback: "native",
      studios: [],
      reason: raw?.reason || "no-match",
    };
  }
  return {
    id: "aniliberty",
    name: "AniLiberty",
    lang: "ru",
    configured: true,
    available: true,
    playback: "native",
    studios: [{
      id: "anilibria",
      name: "AniLibria",
      audio: "dub",
      voiceType: "Дубляж / Озвучка",
      episodes: eps,
    }],
    meta: { release: raw.ru.release },
  };
}

async function fetchRuStreams(episodeId: string): Promise<StreamResult> {
  const m = /^ru:(\d+):(\d+(?:\.\d+)?)$/.exec(episodeId);
  if (!m) return { streams: [], provider: "aniliberty" };
  const got = await getRelease(Number(m[1]));
  if (!got) return { streams: [], provider: "aniliberty" };
  const ord = Number(m[2]);
  const ep = (Array.isArray(got.rel.episodes) ? got.rel.episodes : []).find((e: any) => Number(e?.ordinal) === ord);
  if (!ep) return { streams: [], provider: "aniliberty" };

  const proxy = getProxyConfig();
  const ref = new URL(got.base).origin + "/";
  const streams: StreamEntry[] = [];
  for (const q of [1080, 720, 480]) {
    const url = absUrl(ep[`hls_${q}`], got.base);
    if (!url) continue;
    streams.push({
      url,
      alt: proxy ? await proxyUrl(proxy.proxyBase, proxy.secret, url, ref, "") : "",
      format: "hls",
      quality: String(q),
      server: new URL(url).hostname,
      priority: 0,
      subtitles: [],
    });
  }
  return { streams, skips: { opening: ep.opening ?? null, ending: ep.ending ?? null }, provider: "aniliberty" };
}

// =====================================================================================================
// 4. SHARED YANI CATALOGUE RESOLVER (used by Aksor, CVH fallback, and Alloha KP/IMDb ID mapping)
// =====================================================================================================
const YANI_DEFAULT_APP = "o0nap18m_7a0od86";
function yaniBase(): string {
  return (Deno.env.get("YANI_API_URL") ?? "https://api.yani.tv").replace(/\/+$/, "");
}
function yaniGet(path: string, ms = 9000): Promise<any | null> {
  const app = Deno.env.get("YANI_APPLICATION") ?? YANI_DEFAULT_APP;
  return getJsonHeaders(`${yaniBase()}${path}`, { "X-Application": app }, ms, 1);
}

const yaniCatCache = new Map<number, { t: number; value: any | null; neg: boolean }>();
const yaniCatInflight = new Map<number, Promise<any | null>>();
const yaniVideoCache = new Map<number, { t: number; value: any[] }>();
const yaniVideoInflight = new Map<number, Promise<any[]>>();

function yaniTitles(item: any): string[] {
  const out: string[] = [];
  if (item?.title) out.push(String(item.title));
  if (Array.isArray(item?.other_titles)) out.push(...item.other_titles.map((x: unknown) => String(x)));
  if (item?.anime_url) out.push(String(item.anime_url).replace(/-/g, " "));
  return out.filter(Boolean);
}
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
  const d = await yaniGet(`/anime?mal_ids=${malId}`, 8000);
  const list = Array.isArray(d?.response) ? d.response : [];
  return list.find((x: any) => Number(x?.remote_ids?.myanimelist_id) === malId) || list[0] || null;
}

async function yaniByTitle(m: Media): Promise<any | null> {
  const queries = new Set(searchQueries(m));
  if (m.native) queries.add(m.native);
  const found = await Promise.all([...queries].slice(0, 4).map((q) => yaniGet(`/anime?q=${encodeURIComponent(q)}&limit=10`, 8000)));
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

async function yaniMeta(ctx: LookupContext): Promise<any | null> {
  const c = yaniCatCache.get(ctx.anilistId);
  if (c && Date.now() - c.t < (c.neg ? 2 * 60_000 : 10 * 60_000)) return c.value;
  const inflight = yaniCatInflight.get(ctx.anilistId);
  if (inflight) return inflight;

  const p = (async () => {
    let cat: any = null;
    const malId = Number(ctx.malHint) || 0;
    if (malId > 0) cat = await yaniByMal(malId);
    if (!cat) {
      const media = await mediaOrHint(ctx);
      const exact = Number(media?.malId) || 0;
      if (exact > 0 && exact !== malId) cat = await yaniByMal(exact);
      if (!cat && media) cat = await yaniByTitle(media);
    }
    if (yaniCatCache.size > 120) yaniCatCache.clear();
    yaniCatCache.set(ctx.anilistId, { t: Date.now(), value: cat, neg: !cat });
    return cat;
  })().finally(() => { yaniCatInflight.delete(ctx.anilistId); });

  yaniCatInflight.set(ctx.anilistId, p);
  return p;
}

async function yaniVideos(catalogueId: number): Promise<any[]> {
  const c = yaniVideoCache.get(catalogueId);
  if (c && Date.now() - c.t < 5 * 60_000) return c.value;
  const inflight = yaniVideoInflight.get(catalogueId);
  if (inflight) return inflight;

  const p = (async () => {
    const d = await yaniGet(`/anime/${catalogueId}/videos`, 12000);
    const list = Array.isArray(d?.response) ? d.response : [];
    if (list.length) {
      if (yaniVideoCache.size > 100) yaniVideoCache.clear();
      yaniVideoCache.set(catalogueId, { t: Date.now(), value: list });
    }
    return list;
  })().finally(() => { yaniVideoInflight.delete(catalogueId); });

  yaniVideoInflight.set(catalogueId, p);
  return p;
}

// =====================================================================================================
// 5. AKSOR (Russian — live, via Yani catalogue -> player.aksor.tv DASH)
// =====================================================================================================
function aksorApiBase(): string {
  return (Deno.env.get("AKSOR_API_URL") ?? "https://player.aksor.tv/api").replace(/\/+$/, "");
}

const AKSOR_IFRAME_RE = /(?:https?:)?\/\/player\.aksor\.tv\/video\/([a-f0-9]{32})(?:[/?#]|$)/i;
function isAksorVideo(v: any): boolean {
  return /aksor/i.test(String(v?.data?.player ?? "")) || /player\.aksor\.tv/i.test(String(v?.iframe_url ?? ""));
}

type AkVoice = {
  id: string;
  name: string;
  rawName?: string;
  audio?: "sub" | "dub" | "both";
  episodes: NormalizedEp[];
  sub?: NormalizedEp[];
  dub?: NormalizedEp[];
};

function buildAkVoices(videos: any[]): AkVoice[] {
  const groups = new Map<string, {
    name: string;
    rawName: string;
    sub: Map<number, { id: string; number: number; index: number }>;
    dub: Map<number, { id: string; number: number; index: number }>;
  }>();
  for (const v of videos) {
    if (!v || typeof v !== "object" || !isAksorVideo(v)) continue;
    const m = AKSOR_IFRAME_RE.exec(String(v.iframe_url ?? ""));
    if (!m) continue;
    const num = Number(v.number);
    if (!(num > 0 && Number.isFinite(num))) continue;
    const rawName = String(v?.data?.dubbing ?? "").trim() || "Aksor";
    const name = cleanStudioName(rawName, "Aksor");
    const audio = detectStudioAudio(name, rawName);
    const index = Number(v?.index) || 0;
    let g = groups.get(name);
    if (!g) { g = { name, rawName, sub: new Map(), dub: new Map() }; groups.set(name, g); }
    const bucket = audio === "sub" ? g.sub : g.dub;
    const prev = bucket.get(num);
    if (!prev || index < prev.index) bucket.set(num, { id: `ak:${m[1].toLowerCase()}`, number: num, index });
  }
  const out: AkVoice[] = [];
  for (const g of groups.values()) {
    const sub: NormalizedEp[] = [...g.sub.values()]
      .sort((a, b) => a.number - b.number)
      .map((e) => ({ id: e.id, number: e.number, title: "", audio: "sub", filler: false }));
    const dub: NormalizedEp[] = [...g.dub.values()]
      .sort((a, b) => a.number - b.number)
      .map((e) => ({ id: e.id, number: e.number, title: "", audio: "dub", filler: false }));
    if (!sub.length && !dub.length) continue;
    const audio: "sub" | "dub" | "both" = sub.length && dub.length ? "both" : sub.length ? "sub" : "dub";
    const primary = dub.length ? dub : sub;
    out.push({
      id: "",
      name: g.name,
      rawName: g.rawName,
      audio,
      episodes: primary,
      ...(sub.length && dub.length ? { sub, dub } : {}),
    });
  }
  out.sort((a, b) => (b.episodes.length - a.episodes.length) || a.name.localeCompare(b.name));
  out.forEach((v, i) => {
    const slug = norm(v.name).replace(/\s+/g, "-");
    v.id = slug ? `ak-${slug}` : `v${i}`;
  });
  // Ensure unique IDs even if two studio names normalize identically.
  const used = new Set<string>();
  out.forEach((v, i) => {
    if (!v.id || used.has(v.id)) v.id = `v${i}`;
    used.add(v.id);
  });
  return out;
}

const akListCache = new Map<number, { t: number; value: any; neg: boolean }>();
const akInflight = new Map<number, Promise<any>>();
async function fetchAk(ctx: LookupContext): Promise<any> {
  const c = akListCache.get(ctx.anilistId);
  if (c && Date.now() - c.t < (c.neg ? 2 * 60_000 : 10 * 60_000)) return c.value;
  const inflight = akInflight.get(ctx.anilistId);
  if (inflight) return inflight;

  const p = (async () => {
    const cat = await yaniMeta(ctx);
    if (!cat) {
      const miss = { ak: null, reason: "no-match" };
      akListCache.set(ctx.anilistId, { t: Date.now(), value: miss, neg: true });
      return miss;
    }
    const videos = await yaniVideos(Number(cat.anime_id));
    const voices = buildAkVoices(videos);
    if (!voices.length) {
      const miss = { ak: null, reason: "no-aksor" };
      akListCache.set(ctx.anilistId, { t: Date.now(), value: miss, neg: true });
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
    if (akListCache.size > 100) akListCache.clear();
    akListCache.set(ctx.anilistId, { t: Date.now(), value: result, neg: false });
    return result;
  })().finally(() => { akInflight.delete(ctx.anilistId); });

  akInflight.set(ctx.anilistId, p);
  return p;
}

export function normalizeAkCatalog(raw: { ak: any; reason?: string }): ProviderCatalogResult {
  const voices = raw?.ak?.voices;
  if (!Array.isArray(voices) || !voices.length) {
    return {
      id: "aksor",
      name: "Aksor",
      lang: "ru",
      configured: true,
      available: false,
      playback: "mixed",
      studios: [],
      reason: raw?.reason || "no-aksor",
    };
  }
  return {
    id: "aksor",
    name: "Aksor",
    lang: "ru",
    configured: true,
    available: true,
    playback: "mixed",
    studios: voices.map((v: AkVoice) => ({
      id: v.id,
      name: v.name,
      audio: v.audio || "dub",
      voiceType: v.audio === "both" ? "Озвучка / Субтитры" : (v.audio === "sub" ? "Субтитры" : "Озвучка"),
      episodes: v.episodes,
      ...(v.sub && v.dub ? { sub: v.sub, dub: v.dub } : {}),
    })),
    meta: { catalogue: raw.ak.catalogue },
  };
}

function aksorHeight(key: string): number {
  const k = String(key).toLowerCase();
  const map: Record<string, number> = { q360: 360, q480: 480, q720: 720, q1080: 1080, q2k: 1440, q4k: 2160 };
  if (map[k]) return map[k];
  const m = /(\d{3,4})/.exec(k);
  return m ? Number(m[1]) : 0;
}
function isAllowedAksorMediaUrl(raw: string): boolean {
  try {
    const u = new URL(raw);
    return u.protocol === "https:" && hostMatches(u.hostname, ["tut-video.net", "aksor.tv", "yani.tv", ...envHosts("AKSOR_MEDIA_HOSTS")]);
  } catch { return false; }
}

async function fetchAkStreams(episodeId: string): Promise<StreamResult> {
  const m = /^ak:([a-f0-9]{32})$/i.exec(episodeId);
  if (!m) return { streams: [], provider: "aksor" };
  const id = m[1].toLowerCase();
  const proxy = getProxyConfig();
  const mode = egressMode(proxy);
  const embedFirst = mode === "saver" && !proxy?.isExternal;
  const embed = (): StreamEntry => ({
    url: `https://player.aksor.tv/video/${id}`,
    format: "embed",
    quality: "auto",
    server: "player.aksor.tv",
    priority: embedFirst ? 10 : -1,
    subtitles: [],
  });
  if (embedFirst) {
    return { streams: [embed()], provider: "aksor" };
  }
  const data = await getJsonHeaders(`${aksorApiBase()}/video/${id}`, { Referer: "https://player.aksor.tv/" }, 10000, 1);
  if (!data || typeof data !== "object") return { streams: [embed()], provider: "aksor" };

  const qualities = (data.qualities && typeof data.qualities === "object")
    ? data.qualities as Record<string, unknown>
    : {};
  const ref = "https://player.aksor.tv/";
  const streams: StreamEntry[] = [];
  for (const [key, value] of Object.entries(qualities)) {
    const raw = typeof value === "string" ? value.trim() : "";
    if (!raw) continue;
    if (!isAllowedAksorMediaUrl(raw)) {
      console.warn("aksor: refused media host", key, raw.slice(0, 120));
      continue;
    }
    streams.push({
      url: proxy ? await proxyUrl(proxy.proxyBase, proxy.secret, raw, ref, "") : raw,
      format: "dash",
      quality: String(aksorHeight(key)),
      server: new URL(raw).hostname,
      priority: 0,
      subtitles: [],
    });
  }
  streams.sort((a, b) => (parseInt(b.quality, 10) || 0) - (parseInt(a.quality, 10) || 0));
  streams.push(embed());
  const skips = {
    opening: Number(data.opening_length) > 0
      ? { time: Number(data.opening_start) || 0, length: Number(data.opening_length) || 0 } : null,
    ending: Number(data.ending_length) > 0
      ? { time: Number(data.ending_start) || 0, length: Number(data.ending_length) || 0 } : null,
  };
  return { streams, skips, provider: "aksor" };
}

// =====================================================================================================
// 6. CVH — CdnVideoHub (Russian — live, HLS/DASH/MP4 via stream-proxy)
// Verified live:
//   GET https://plapi.cdnvideohub.com/api/v1/player/sv/playlist?pub=745&aggr=mali&id=<malId>
//   GET https://plapi.cdnvideohub.com/api/v1/player/sv/video/<vkId>
//       (requires Origin: https://ru.yummyani.me, Referer: https://ru.yummyani.me/, browser User-Agent)
//   Streams live on *.okcdn.ru without Access-Control-Allow-Origin, so they are routed through
//   HMAC-signed stream-proxy with strict host allowlisting.
// =====================================================================================================
const CVH_ORIGIN = "https://ru.yummyani.me";
const CVH_REF = "https://ru.yummyani.me/";
function cvhApiBase(): string {
  return (Deno.env.get("CVH_API_URL") ?? "https://plapi.cdnvideohub.com/api/v1/player/sv").replace(/\/+$/, "");
}
function cvhPub(): string {
  return (Deno.env.get("CVH_PUB") ?? "745").trim() || "745";
}
function cvhAggr(): string {
  return (Deno.env.get("CVH_AGGR") ?? "mali").trim() || "mali";
}
const CVH_MP4_KEYS: Record<string, number> = {
  mpegFullHdUrl: 1080,
  mpegHighUrl: 720,
  mpegMediumUrl: 480,
  mpegLowUrl: 360,
  mpegLowestUrl: 240,
  mpegTinyUrl: 144,
  mpegMobileUrl: 144,
  mpegQhdUrl: 1440,
  mpeg2kUrl: 2048,
  mpeg4kUrl: 2160,
};

function isAllowedCvhMediaUrl(raw: string): boolean {
  try {
    const u = new URL(raw);
    return u.protocol === "https:" && hostMatches(
      u.hostname,
      ["okcdn.ru", "mycdn.me", "vkuser.net", "cdnvideohub.com", ...envHosts("CVH_MEDIA_HOSTS")],
    );
  } catch { return false; }
}

export function buildCvhCatalog(payload: any, mediaId: string): ProviderCatalogResult {
  const items = Array.isArray(payload?.items) ? payload.items : [];
  if (!items.length) {
    return {
      id: "cvh",
      name: "CVH",
      lang: "ru",
      configured: true,
      available: false,
      playback: "native",
      studios: [],
      reason: "no-episodes",
    };
  }
  const seasons = [...new Set(items.map((x: any) => Number(x?.season) || 1))].sort((a, b) => a - b);
  const targetSeason = seasons.includes(1) ? 1 : seasons[0];
  const groups = new Map<string, {
    name: string;
    voiceType: string;
    sub: Map<number, NormalizedEp>;
    dub: Map<number, NormalizedEp>;
  }>();

  for (const it of items) {
    if (!it || typeof it !== "object") continue;
    const vkId = String(it.vkId ?? "").trim();
    if (!/^\d{4,24}$/.test(vkId)) continue;
    const season = Number(it.season) || 1;
    if (seasons.length > 1 && season !== targetSeason) continue;
    const epNum = Number(it.episode);
    if (!(epNum > 0 && Number.isFinite(epNum))) continue;
    const voiceType = String(it.voiceType ?? "").trim();
    const studioName = cleanStudioName(it.voiceStudio, "CVH");
    const audio = detectStudioAudio(studioName, voiceType);
    let g = groups.get(studioName);
    if (!g) { g = { name: studioName, voiceType, sub: new Map(), dub: new Map() }; groups.set(studioName, g); }
    const bucket = audio === "sub" ? g.sub : g.dub;
    if (!bucket.has(epNum)) {
      bucket.set(epNum, {
        id: `cvh:${vkId}`,
        number: epNum,
        title: "",
        audio,
        filler: false,
        season,
        voiceType: voiceType || undefined,
      });
    }
  }

  const studios: NormalizedStudio[] = [];
  const usedIds = new Set<string>();
  for (const g of groups.values()) {
    const sub = [...g.sub.values()].sort((a, b) => a.number - b.number);
    const dub = [...g.dub.values()].sort((a, b) => a.number - b.number);
    if (!sub.length && !dub.length) continue;
    const audio: "sub" | "dub" | "both" = sub.length && dub.length ? "both" : sub.length ? "sub" : "dub";
    const episodes = dub.length ? dub : sub;
    let sid = "cvh-" + (norm(g.name).replace(/\s+/g, "-") || "studio");
    let n = 1;
    while (usedIds.has(sid)) sid = `cvh-s${n++}`;
    usedIds.add(sid);
    studios.push({
      id: sid,
      name: g.name,
      audio,
      voiceType: audio === "both"
        ? "Озвучка / Субтитры"
        : (g.voiceType && g.voiceType !== "Неизвестный" ? g.voiceType : (audio === "sub" ? "Субтитры" : "Озвучка")),
      episodes,
      ...(sub.length && dub.length ? { sub, dub } : {}),
    });
  }
  studios.sort((a, b) => (b.episodes.length - a.episodes.length) || a.name.localeCompare(b.name));
  return {
    id: "cvh",
    name: "CVH",
    lang: "ru",
    configured: true,
    available: studios.length > 0,
    playback: "native",
    studios,
    meta: { mediaId, title: String(payload?.titleName ?? ""), season: targetSeason, isSerial: !!payload?.isSerial },
    reason: studios.length ? undefined : "no-episodes",
  };
}

const cvhListCache = new Map<string, { t: number; value: ProviderCatalogResult; neg: boolean }>();
const cvhInflight = new Map<string, Promise<ProviderCatalogResult>>();

async function resolveCvhMalId(ctx: LookupContext, yaniCat: any | null): Promise<string> {
  if (ctx.malHint > 0) return String(ctx.malHint);
  const fromYani = Number(yaniCat?.remote_ids?.myanimelist_id) || 0;
  if (fromYani > 0) return String(fromYani);
  const m = await anilistMedia(ctx.anilistId);
  if (m && m.malId > 0) return String(m.malId);
  return "";
}

async function fetchCvhCatalog(ctx: LookupContext, preloadedYani?: any | null): Promise<ProviderCatalogResult> {
  const malId = await resolveCvhMalId(ctx, preloadedYani ?? null);
  if (!malId) {
    return {
      id: "cvh",
      name: "CVH",
      lang: "ru",
      configured: true,
      available: false,
      playback: "native",
      studios: [],
      reason: "no-mal-id",
    };
  }
  const ck = `${cvhPub()}:${cvhAggr()}:${malId}`;
  const c = cvhListCache.get(ck);
  if (c && Date.now() - c.t < (c.neg ? 2 * 60_000 : 10 * 60_000)) return c.value;
  const inflight = cvhInflight.get(ck);
  if (inflight) return inflight;

  const p = (async () => {
    const url = `${cvhApiBase()}/playlist?pub=${encodeURIComponent(cvhPub())}&aggr=${encodeURIComponent(cvhAggr())}&id=${encodeURIComponent(malId)}`;
    const payload = await getJsonHeaders(url, { Origin: CVH_ORIGIN, Referer: CVH_REF }, 8500, 1);
    const result = payload
      ? buildCvhCatalog(payload, malId)
      : { id: "cvh", name: "CVH", lang: "ru" as const, configured: true, available: false, playback: "native" as const, studios: [], reason: "upstream-error" };
    if (cvhListCache.size > 120) cvhListCache.clear();
    cvhListCache.set(ck, { t: Date.now(), value: result, neg: !result.available });
    return result;
  })().finally(() => { cvhInflight.delete(ck); });

  cvhInflight.set(ck, p);
  return p;
}

async function fetchCvhStreams(episodeId: string): Promise<StreamResult> {
  const m = /^cvh:(\d{4,24})$/i.exec(episodeId);
  if (!m) return { streams: [], provider: "cvh" };
  const vkId = m[1];
  const data = await getJsonHeaders(`${cvhApiBase()}/video/${vkId}`, { Origin: CVH_ORIGIN, Referer: CVH_REF }, 9000, 1);
  if (!data || typeof data !== "object") return { streams: [], provider: "cvh", reason: "upstream-error" };

  const sources = (data.sources && typeof data.sources === "object") ? data.sources as Record<string, unknown> : {};
  const proxy = getProxyConfig();
  const streams: StreamEntry[] = [];

  const pushStream = async (rawUrl: string, format: "hls" | "dash" | "mp4", quality: string, priority: number) => {
    if (!rawUrl || !isAllowedCvhMediaUrl(rawUrl)) {
      if (rawUrl) console.warn("cvh: refused media host", rawUrl.slice(0, 100));
      return;
    }
    const host = new URL(rawUrl).hostname;
    const proxied = proxy ? await proxyUrl(proxy.proxyBase, proxy.secret, rawUrl, CVH_REF, "") : "";
    const directFirst = format === "mp4";
    streams.push({
      url: directFirst ? rawUrl : (proxied || rawUrl),
      ...(directFirst && proxied ? { alt: proxied } : (!directFirst && proxied ? { alt: rawUrl } : {})),
      format,
      quality,
      server: host,
      priority,
      subtitles: [],
    });
  };

  if (typeof sources.hlsUrl === "string" && sources.hlsUrl.trim()) {
    await pushStream(sources.hlsUrl.trim(), "hls", "auto", 2);
  }
  const dash = typeof sources.dashUrl === "string" ? sources.dashUrl.trim()
    : (typeof sources.dashManifestUrl === "string" ? sources.dashManifestUrl.trim() : "");
  if (dash) await pushStream(dash, "dash", "auto", 1);

  for (const [key, q] of Object.entries(CVH_MP4_KEYS)) {
    const val = typeof sources[key] === "string" ? (sources[key] as string).trim() : "";
    if (!val) continue;
    await pushStream(val, "mp4", String(q), 0);
  }

  // Deduplicate MP4s with same quality height
  const seenMp4 = new Set<string>();
  const deduped = streams.filter((s) => {
    if (s.format !== "mp4") return true;
    if (seenMp4.has(s.quality)) return false;
    seenMp4.add(s.quality);
    return true;
  });
  return {
    streams: deduped,
    provider: "cvh",
    reason: (!proxy && deduped.length) ? "proxy-secret-recommended" : undefined,
  };
}

// =====================================================================================================
// 7. ALLOHA (Russian — secret-gated, official API iframe embed)
// Verified API shape:
//   GET https://api.alloha.tv/?token=<ALLOHA_TOKEN>&kp=<id> | &imdb=<id> | &name=<title>
//   Returns metadata, seasons -> episodes -> per-episode translations, and iframe embed URLs.
//   Direct HLS/DASH links are NOT exposed by Alloha's HTTP API (player fetches them over WebSocket
//   inside obfuscated JS), so KIROKU uses Alloha's official iframe embedding.
//   Stays cleanly disabled/hidden when ALLOHA_TOKEN is unset.
// =====================================================================================================
function allohaToken(): string {
  return (Deno.env.get("ALLOHA_TOKEN") ?? "").trim();
}
function allohaApiBase(): string {
  return (Deno.env.get("ALLOHA_API_URL") ?? "https://api.alloha.tv").replace(/\/+$/, "");
}

const allohaPayloadCache = new Map<string, { t: number; value: any | null; neg: boolean }>();
const allohaInflight = new Map<string, Promise<any | null>>();
async function allohaFetchBy(kind: "kp" | "imdb" | "name", val: string): Promise<any | null> {
  const token = allohaToken();
  if (!token || !val) return null;
  const ck = `${kind}:${norm(val)}`;
  const c = allohaPayloadCache.get(ck);
  if (c && Date.now() - c.t < (c.neg ? 2 * 60_000 : 10 * 60_000)) return c.value;
  const inflight = allohaInflight.get(ck);
  if (inflight) return inflight;

  const p = (async () => {
    const url = `${allohaApiBase()}/?token=${encodeURIComponent(token)}&${kind}=${encodeURIComponent(val)}`;
    const res = await getJson(url, 8500);
    let payload: any = null;
    if (res && res.status === "success" && res.data) {
      payload = Array.isArray(res.data) ? (res.data[0] || null) : res.data;
    }
    if (allohaPayloadCache.size > 80) allohaPayloadCache.clear();
    allohaPayloadCache.set(ck, { t: Date.now(), value: payload, neg: !payload });
    return payload;
  })().finally(() => { allohaInflight.delete(ck); });

  allohaInflight.set(ck, p);
  return p;
}

export function buildAllohaCatalog(data: any): ProviderCatalogResult {
  if (!data || typeof data !== "object") {
    return { id: "alloha", name: "Alloha", lang: "ru", configured: true, available: false, playback: "embed", studios: [], reason: "no-match" };
  }
  const kpId = Number(data.id_kp) || 0;
  const imdbId = typeof data.id_imdb === "string" ? data.id_imdb.trim() : "";
  const idKind = kpId > 0 ? "kp" : (/^tt\d+$/i.test(imdbId) ? "imdb" : "");
  const idVal = kpId > 0 ? String(kpId) : imdbId;
  if (!idKind || !idVal) {
    return { id: "alloha", name: "Alloha", lang: "ru", configured: true, available: false, playback: "embed", studios: [], reason: "no-stable-id" };
  }

  const studiosMap = new Map<string, { id: string; name: string; sub: Map<number, NormalizedEp>; dub: Map<number, NormalizedEp> }>();
  const seasonsObj = (data.seasons && typeof data.seasons === "object") ? data.seasons : null;

  if (seasonsObj && Object.keys(seasonsObj).length) {
    const seasonNums = Object.keys(seasonsObj).map((k) => Number(k)).filter((n) => Number.isFinite(n) && n >= 0).sort((a, b) => a - b);
    const targetSeason = seasonNums.includes(1) ? 1 : seasonNums[0];
    const epsObj = seasonsObj[String(targetSeason)]?.episodes || {};
    for (const [epKey, epVal] of Object.entries(epsObj as Record<string, any>)) {
      const epNum = Number(epVal?.episode ?? epKey);
      if (!(epNum > 0 && Number.isFinite(epNum))) continue;
      const transMap = (epVal?.translation && typeof epVal.translation === "object") ? epVal.translation : {};
      for (const [tid, tVal] of Object.entries(transMap as Record<string, any>)) {
        if (!tVal?.iframe) continue;
        const name = cleanStudioName(tVal.translation || tVal.name, String(tid));
        const audio = detectStudioAudio(name);
        let g = studiosMap.get(name);
        if (!g) { g = { id: `alloha-${tid}`, name, sub: new Map(), dub: new Map() }; studiosMap.set(name, g); }
        const bucket = audio === "sub" ? g.sub : g.dub;
        if (!bucket.has(epNum)) {
          bucket.set(epNum, {
            id: `alloha:${idKind}:${idVal}:${targetSeason}:${epNum}:${tid}`,
            number: epNum,
            title: "",
            audio,
            filler: false,
            season: targetSeason,
          });
        }
      }
    }
  } else if (data.translation_iframe && typeof data.translation_iframe === "object") {
    for (const [tid, tVal] of Object.entries(data.translation_iframe as Record<string, any>)) {
      if (!tVal?.iframe) continue;
      const name = cleanStudioName(tVal.name || tVal.translation, String(tid));
      const audio = detectStudioAudio(name);
      let g = studiosMap.get(name);
      if (!g) { g = { id: `alloha-${tid}`, name, sub: new Map(), dub: new Map() }; studiosMap.set(name, g); }
      const bucket = audio === "sub" ? g.sub : g.dub;
      bucket.set(1, {
        id: `alloha:${idKind}:${idVal}:0:1:${tid}`,
        number: 1,
        title: String(data.name ?? ""),
        audio,
        filler: false,
        season: 0,
      });
    }
  }

  const studios: NormalizedStudio[] = [];
  for (const g of studiosMap.values()) {
    const sub = [...g.sub.values()].sort((a, b) => a.number - b.number);
    const dub = [...g.dub.values()].sort((a, b) => a.number - b.number);
    if (!sub.length && !dub.length) continue;
    const audio: "sub" | "dub" | "both" = sub.length && dub.length ? "both" : sub.length ? "sub" : "dub";
    studios.push({
      id: g.id,
      name: g.name,
      audio,
      voiceType: audio === "both" ? "Озвучка / Субтитры" : (audio === "sub" ? "Субтитры" : "Озвучка"),
      episodes: dub.length ? dub : sub,
      ...(sub.length && dub.length ? { sub, dub } : {}),
    });
  }
  studios.sort((a, b) => (b.episodes.length - a.episodes.length) || a.name.localeCompare(b.name));

  return {
    id: "alloha",
    name: "Alloha",
    lang: "ru",
    configured: true,
    available: studios.length > 0,
    playback: "embed",
    studios,
    meta: { name: String(data.name ?? ""), year: Number(data.year) || 0, id_kp: kpId || undefined, id_imdb: imdbId || undefined },
    reason: studios.length ? undefined : "no-translations",
  };
}

async function fetchAllohaCatalog(ctx: LookupContext, preloadedYani?: any | null): Promise<ProviderCatalogResult> {
  if (!allohaToken()) {
    return {
      id: "alloha",
      name: "Alloha",
      lang: "ru",
      configured: false,
      available: false,
      playback: "embed",
      studios: [],
      reason: "missing-token",
    };
  }
  const kpId = Number(preloadedYani?.remote_ids?.kp_id) || 0;
  const imdbId = String(preloadedYani?.remote_ids?.imdb_id ?? "").trim();
  let data: any = null;
  if (kpId > 0) data = await allohaFetchBy("kp", String(kpId));
  if (!data && /^tt\d+$/i.test(imdbId)) data = await allohaFetchBy("imdb", imdbId);
  if (!data) {
    const media = await mediaOrHint(ctx);
    const title = String(preloadedYani?.title ?? media?.english ?? media?.romaji ?? "").trim();
    if (title) {
      const cand = await allohaFetchBy("name", title);
      if (cand) {
        const y = Number(cand.year) || 0;
        const yearOk = !media?.year || !y || Math.abs(y - media.year) <= 1;
        if (yearOk) data = cand;
      }
    }
  }
  return buildAllohaCatalog(data);
}

async function fetchAllohaStreams(episodeId: string): Promise<StreamResult> {
  if (!allohaToken()) return { streams: [], provider: "alloha", reason: "missing-token" };
  const m = /^alloha:(kp|imdb):([a-z0-9]+):(\d+):(\d+):([a-z0-9_-]+)$/i.exec(episodeId);
  if (!m) return { streams: [], provider: "alloha" };
  const [, kind, idVal, seasonStr, epStr, tid] = m;
  const data = await allohaFetchBy(kind.toLowerCase() as "kp" | "imdb", idVal);
  if (!data) return { streams: [], provider: "alloha", reason: "upstream-error" };

  let iframe = "";
  if (seasonStr === "0" && data.translation_iframe?.[tid]?.iframe) {
    iframe = String(data.translation_iframe[tid].iframe);
  } else {
    const epNode = data.seasons?.[seasonStr]?.episodes?.[epStr];
    iframe = String(epNode?.translation?.[tid]?.iframe ?? epNode?.iframe ?? data.iframe ?? "");
  }
  if (iframe.startsWith("//")) iframe = "https:" + iframe;
  if (!/^https:\/\//i.test(iframe)) return { streams: [], provider: "alloha", reason: "no-iframe" };
  return {
    streams: [{
      url: iframe,
      format: "embed",
      quality: "auto",
      server: "Alloha",
      priority: 0,
      subtitles: [],
    }],
    provider: "alloha",
  };
}

// =====================================================================================================
// 8. KODIK (Russian — live when KODIK_API_TOKEN secret is set; 0 bytes Supabase egress iframe embeds)
// Verified API shape:
//   GET https://kodikapi.com/search?token=<KODIK_API_TOKEN>&shikimori_id=<id>&types=anime,anime-serial&with_episodes=true
//   (mirror: https://kodik-api.com)
//   Returns real translation studio names (translation.title), type (voice/subtitles), and episode embed links.
// =====================================================================================================
function kodikToken(): string {
  return (Deno.env.get("KODIK_API_TOKEN") ?? "").trim();
}
function kodikBases(): string[] {
  const own = (Deno.env.get("KODIK_API_URL") ?? "").trim();
  const list = [own, "https://kodikapi.com", "https://kodik-api.com"].filter(Boolean);
  return [...new Set(list.map((u) => u.replace(/\/+$/, "")))];
}
const KODIK_BASE_EMBED_HOSTS = ["kodik.info", "kodikplayer.com", "aniqit.com", "kodik.online", "kodik.cc", "kodik.biz"];
function isAllowedKodikEmbed(raw: string): boolean {
  try {
    const u = new URL(raw.startsWith("//") ? "https:" + raw : raw);
    return u.protocol === "https:" && hostMatches(u.hostname, [...KODIK_BASE_EMBED_HOSTS, ...envHosts("KODIK_EMBED_HOSTS")]);
  } catch { return false; }
}
async function kodikSearch(params: Record<string, string>): Promise<any[] | null> {
  const token = kodikToken();
  if (!token) return null;
  const qs = new URLSearchParams({ token, with_episodes: "true", ...params });
  for (const base of kodikBases()) {
    const data = await getJson(`${base}/search?${qs}`, 8500);
    if (data && Array.isArray(data.results)) return data.results;
  }
  return null;
}

const kodikCache = new Map<string, { t: number; value: any[] | null; neg: boolean }>();
const kodikInflight = new Map<string, Promise<any[] | null>>();
async function kodikFetchCached(ck: string, params: Record<string, string>): Promise<any[] | null> {
  const c = kodikCache.get(ck);
  if (c && Date.now() - c.t < (c.neg ? 2 * 60_000 : 10 * 60_000)) return c.value;
  const inflight = kodikInflight.get(ck);
  if (inflight) return inflight;
  const p = kodikSearch(params).then((results) => {
    const clean = results && results.length ? results : null;
    if (kodikCache.size > 120) kodikCache.clear();
    kodikCache.set(ck, { t: Date.now(), value: clean, neg: !clean });
    return clean;
  }).finally(() => { kodikInflight.delete(ck); });
  kodikInflight.set(ck, p);
  return p;
}

export function buildKodikCatalog(results: any[]): ProviderCatalogResult {
  if (!Array.isArray(results) || !results.length) {
    return { id: "kodik", name: "Kodik", lang: "ru", configured: true, available: false, playback: "embed", studios: [], reason: "no-match" };
  }
  const groups = new Map<string, { id: string; name: string; sub: Map<number, NormalizedEp>; dub: Map<number, NormalizedEp> }>();
  for (const r of results) {
    if (!r || typeof r !== "object" || !r.id) continue;
    const itemId = String(r.id).trim();
    if (!/^[a-z0-9-]+$/i.test(itemId)) continue;
    const trans = (r.translation && typeof r.translation === "object") ? r.translation : {};
    const transId = String(trans.id ?? "0");
    const transType = String(trans.type ?? trans.translation_type ?? "").toLowerCase();
    const studioName = cleanStudioName(trans.title, "Kodik");
    const audio: "sub" | "dub" = transType === "subtitles" ? "sub" : detectStudioAudio(studioName, transType);
    let g = groups.get(studioName);
    if (!g) { g = { id: `kodik-${transId}`, name: studioName, sub: new Map(), dub: new Map() }; groups.set(studioName, g); }
    const bucket = audio === "sub" ? g.sub : g.dub;

    const seasonsObj = (r.seasons && typeof r.seasons === "object") ? r.seasons : null;
    if (seasonsObj && Object.keys(seasonsObj).length) {
      const seasonNums = Object.keys(seasonsObj).map((k) => Number(k)).filter((n) => Number.isFinite(n) && n >= 0).sort((a, b) => a - b);
      const targetSeason = seasonNums.includes(1) ? 1 : seasonNums[0];
      const epsObj = seasonsObj[String(targetSeason)]?.episodes || {};
      for (const [epKey, epVal] of Object.entries(epsObj as Record<string, any>)) {
        const epNum = Number(epKey);
        if (!(epNum > 0 && Number.isFinite(epNum))) continue;
        const rawLink = typeof epVal === "string" ? epVal : String(epVal?.link ?? "");
        if (!rawLink || !isAllowedKodikEmbed(rawLink)) continue;
        if (!bucket.has(epNum)) {
          bucket.set(epNum, {
            id: `kodik:${itemId}:${targetSeason}:${epNum}`,
            number: epNum,
            title: (epVal && typeof epVal === "object" && epVal.title) ? String(epVal.title) : "",
            audio,
            filler: false,
            season: targetSeason,
          });
        }
      }
    } else if (typeof r.link === "string" && isAllowedKodikEmbed(r.link)) {
      if (!bucket.has(1)) {
        bucket.set(1, {
          id: `kodik:${itemId}:0:1`,
          number: 1,
          title: String(r.title ?? ""),
          audio,
          filler: false,
          season: 0,
        });
      }
    }
  }

  const studios: NormalizedStudio[] = [];
  const usedIds = new Set<string>();
  for (const g of groups.values()) {
    const sub = [...g.sub.values()].sort((a, b) => a.number - b.number);
    const dub = [...g.dub.values()].sort((a, b) => a.number - b.number);
    if (!sub.length && !dub.length) continue;
    const audio: "sub" | "dub" | "both" = sub.length && dub.length ? "both" : sub.length ? "sub" : "dub";
    let sid = g.id;
    let n = 1;
    while (usedIds.has(sid)) sid = `${g.id}-${n++}`;
    usedIds.add(sid);
    studios.push({
      id: sid,
      name: g.name,
      audio,
      voiceType: audio === "both" ? "Озвучка / Субтитры" : (audio === "sub" ? "Субтитры" : "Озвучка"),
      episodes: dub.length ? dub : sub,
      ...(sub.length && dub.length ? { sub, dub } : {}),
    });
  }
  studios.sort((a, b) => (b.episodes.length - a.episodes.length) || a.name.localeCompare(b.name));
  return {
    id: "kodik",
    name: "Kodik",
    lang: "ru",
    configured: true,
    available: studios.length > 0,
    playback: "embed",
    studios,
    reason: studios.length ? undefined : "no-episodes",
  };
}

async function fetchKodikCatalog(ctx: LookupContext, preloadedYani?: any | null): Promise<ProviderCatalogResult> {
  if (!kodikToken()) {
    return { id: "kodik", name: "Kodik", lang: "ru", configured: false, available: false, playback: "embed", studios: [], reason: "missing-token" };
  }
  const malId = await resolveCvhMalId(ctx, preloadedYani ?? null);
  let results: any[] | null = null;
  if (malId) {
    results = await kodikFetchCached(`shiki:${malId}`, { shikimori_id: malId, types: "anime,anime-serial" });
  }
  if (!results || !results.length) {
    const media = await mediaOrHint(ctx);
    const title = String(media?.english || media?.romaji || "").trim();
    if (title) {
      const cand = await kodikFetchCached(`title:${norm(title)}`, { title, types: "anime,anime-serial" });
      if (cand && media) {
        results = cand.filter((r: any) => {
          const y = Number(r?.year) || 0;
          const yearOk = !media.year || !y || Math.abs(y - media.year) <= 1;
          const score = Math.max(
            titleScore(String(r?.title_orig ?? ""), media.romaji),
            titleScore(String(r?.title_orig ?? ""), media.english),
            titleScore(String(r?.title ?? ""), media.english),
          );
          return yearOk && score >= 40;
        });
      }
    }
  }
  return buildKodikCatalog(results || []);
}

// Fallback: YummyAnime lists Kodik embeds too, and they work when the direct Kodik search finds nothing.
export function yaniKodikKey(name: string): number {
  let h = 0;
  for (const ch of name) h = (h * 31 + ch.codePointAt(0)!) >>> 0;
  return h;
}

export function yaniKodikVideos(videos: any[]): { key: number; name: string; num: number; url: string }[] {
  const out: { key: number; name: string; num: number; url: string }[] = [];
  for (const v of videos) {
    const num = Number(v?.number);
    const url = String(v?.iframe_url ?? "");
    if (!/kodik/i.test(String(v?.data?.player ?? "")) || !(num > 0) || !Number.isInteger(num) || !isAllowedKodikEmbed(url)) continue;
    const name = String(v?.data?.dubbing ?? "").trim() || "Kodik";
    out.push({ key: yaniKodikKey(name), name, num, url: url.startsWith("//") ? "https:" + url : url });
  }
  return out;
}

async function kodikWithFallback(ctx: LookupContext, cat: any | null): Promise<ProviderCatalogResult> {
  const direct = await withDeadline(fetchKodikCatalog(ctx, cat), 7000, lateProvider("kodik", "Kodik", "embed"));
  const animeId = Number(cat?.anime_id) || 0;
  if (direct.available || !animeId) return direct;
  const groups = new Map<number, { name: string; eps: Map<number, NormalizedEp> }>();
  for (const v of yaniKodikVideos(await yaniVideos(animeId))) {
    const g = groups.get(v.key) ?? { name: v.name, eps: new Map<number, NormalizedEp>() };
    groups.set(v.key, g);
    const audio = detectStudioAudio(cleanStudioName(v.name, "Kodik"), v.name);
    g.eps.set(v.num, { id: `kodik:yv${animeId}:${v.key}:${v.num}`, number: v.num, title: "", audio, filler: false });
  }
  const studios: NormalizedStudio[] = [...groups].map(([key, g]) => {
    const episodes = [...g.eps.values()].sort((a, b) => a.number - b.number);
    const audio = episodes[0].audio as "sub" | "dub";
    return { id: `kodik-yv-${key}`, name: cleanStudioName(g.name, "Kodik"), audio, voiceType: audio === "sub" ? "Субтитры" : "Озвучка", episodes };
  }).sort((a, b) => b.episodes.length - a.episodes.length);
  return studios.length ? { ...direct, configured: true, available: true, studios, reason: undefined } : direct;
}

async function fetchKodikStreams(episodeId: string): Promise<StreamResult> {
  const yv = /^kodik:yv(\d+):(\d+):(\d+)$/.exec(episodeId);
  if (yv) {
    const hit = yaniKodikVideos(await yaniVideos(Number(yv[1]))).find((v) => v.key === Number(yv[2]) && v.num === Number(yv[3]));
    if (!hit) return { streams: [], provider: "kodik", reason: "no-iframe" };
    return { streams: [{ url: hit.url, format: "embed", quality: "auto", server: new URL(hit.url).hostname, priority: 0, subtitles: [] }], provider: "kodik" };
  }
  if (!kodikToken()) return { streams: [], provider: "kodik", reason: "missing-token" };
  const m = /^kodik:([a-z0-9-]+):(\d+):(\d+)$/i.exec(episodeId);
  if (!m) return { streams: [], provider: "kodik" };
  const [, itemId, seasonStr, epStr] = m;
  const results = await kodikFetchCached(`id:${itemId}`, { id: itemId });
  const r = results?.find((x: any) => String(x?.id ?? "") === itemId) ?? results?.[0];
  if (!r) return { streams: [], provider: "kodik", reason: "upstream-error" };
  let rawLink = "";
  if (seasonStr === "0") {
    rawLink = String(r.link ?? "");
  } else {
    const epVal = r.seasons?.[seasonStr]?.episodes?.[epStr];
    rawLink = typeof epVal === "string" ? epVal : String(epVal?.link ?? r.link ?? "");
  }
  if (!rawLink || !isAllowedKodikEmbed(rawLink)) return { streams: [], provider: "kodik", reason: "no-iframe" };
  const url = rawLink.startsWith("//") ? "https:" + rawLink : rawLink;
  return {
    streams: [{
      url,
      format: "embed",
      quality: "auto",
      server: new URL(url).hostname,
      priority: 0,
      subtitles: [],
    }],
    provider: "kodik",
  };
}

// =====================================================================================================
// 9. VIDLINK (English — documented MAL iframe embed; 0 bytes Supabase egress fallback)
// Documented URL shape:
//   https://vidlink.pro/anime/{malId}/{ep}/{sub|dub}?fallback=true&primaryColor=...
// Replaces Videasy, whose /anime/ endpoint now returns "Anime titles are not available from this source yet".
// =====================================================================================================
export function buildVidlinkCatalog(anilistId: number, media: Media | null, malHint = 0): ProviderCatalogResult {
  const malId = Number(media?.malId || malHint) || 0;
  if (!(anilistId > 0) || !(malId > 0)) {
    return { id: "vidlink", name: "VidLink", lang: "en", configured: true, available: false, playback: "embed", studios: [], reason: "no-mal-id" };
  }
  if (media?.status === "NOT_YET_RELEASED") {
    return { id: "vidlink", name: "VidLink", lang: "en", configured: true, available: false, playback: "embed", studios: [], reason: "unreleased" };
  }
  const isMovie = media?.format === "MOVIE" || media?.episodes === 1;
  const count = isMovie ? 1 : Math.min(Math.max(Number(media?.airedEpisodes || media?.episodes) || 12, 1), 200);
  const sub: NormalizedEp[] = [];
  const dub: NormalizedEp[] = [];
  for (let i = 1; i <= count; i++) {
    sub.push({ id: `vidlink:${malId}:${i}:sub`, number: i, title: "", audio: "sub", filler: false });
    dub.push({ id: `vidlink:${malId}:${i}:dub`, number: i, title: "", audio: "dub", filler: false });
  }
  return {
    id: "vidlink",
    name: "VidLink",
    lang: "en",
    configured: true,
    available: sub.length > 0,
    playback: "embed",
    studios: [{
      id: "vidlink-player",
      name: "VidLink",
      audio: "both",
      voiceType: "Sub / Dub",
      episodes: sub,
      sub,
      dub,
    }],
  };
}

async function fetchVidlinkCatalog(ctx: LookupContext): Promise<ProviderCatalogResult> {
  const media = await anilistMedia(ctx.anilistId);
  return buildVidlinkCatalog(ctx.anilistId, media, ctx.malHint);
}

function fetchVidlinkStreams(episodeId: string): StreamResult {
  const m = /^vidlink:(\d+):(\d+):(sub|dub)$/i.exec(episodeId);
  if (!m) return { streams: [], provider: "vidlink" };
  const malId = Number(m[1]), ep = Number(m[2]), audio = m[3].toLowerCase() === "dub" ? "dub" : "sub";
  if (!(malId > 0) || !(ep > 0)) return { streams: [], provider: "vidlink" };
  const url = `https://vidlink.pro/anime/${malId}/${ep}/${audio}?fallback=true&primaryColor=ffb4a3&secondaryColor=201b1a&iconColor=fbf8f6`;
  return {
    streams: [{
      url,
      format: "embed",
      quality: "auto",
      server: "vidlink.pro",
      priority: 0,
      subtitles: [],
    }],
    provider: "vidlink",
  };
}

// =====================================================================================================
// Unified Catalog Orchestrator
// =====================================================================================================
// One slow or broken upstream must not hold back the other providers in the same response.
export function withDeadline<T>(p: Promise<T>, ms: number, fallback: T): Promise<T> {
  let t: ReturnType<typeof setTimeout>;
  const late = new Promise<T>((res) => { t = setTimeout(() => res(fallback), ms); });
  return Promise.race([p.catch((e) => { console.warn("provider failed:", String(e).slice(0, 160)); return fallback; }), late])
    .finally(() => clearTimeout(t));
}

const lateProvider = (id: string, name: string, playback: "native" | "embed"): ProviderCatalogResult =>
  ({ id, name, lang: "ru", configured: true, available: false, playback, studios: [], reason: "timeout" });

async function fetchUnifiedCatalog(ctx: LookupContext, lang: "en" | "ru", subset: string) {
  if (lang === "en") {
    if (subset === "slow") {
      const slow = await fetchAnivexaProviders(ctx.anilistId, "slow");
      return { lang: "en", subset: "slow", providers: [normalizeAnivexaCatalog(slow)], anivexa: slow };
    }
    const mode = subset === "fast" ? "fast" : "all";
    const [anivexaRes, vidlinkRes] = await Promise.allSettled([
      fetchAnivexaProviders(ctx.anilistId, mode),
      fetchVidlinkCatalog(ctx),
    ]);
    const anivexaRaw = anivexaRes.status === "fulfilled" ? anivexaRes.value : [];
    const providers: ProviderCatalogResult[] = [normalizeAnivexaCatalog(anivexaRaw)];
    if (vidlinkRes.status === "fulfilled") providers.push(vidlinkRes.value);
    providers.push(fetchAnimeEmbedCatalog());
    return { lang: "en", subset: mode, providers, anivexa: anivexaRaw };
  }

  // Russian language
  if (subset === "aniliberty") {
    const ruRaw = await withDeadline(fetchRu(ctx.anilistId, ctx.titleHint), 14000, { ru: null, reason: "timeout" });
    return { lang: "ru", subset: "aniliberty", providers: [normalizeRuCatalog(ruRaw)], ru: ruRaw.ru ?? null };
  }

  const runYaniGroup = async () => {
    const cat = await withDeadline(yaniMeta(ctx), 6000, null);
    const [akRes, cvhRes, allohaRes, kodikRes] = await Promise.allSettled([
      (async () => {
        const ak = await withDeadline(fetchAk(ctx), 10000, { ak: null, reason: "timeout" });
        return { raw: ak, norm: normalizeAkCatalog(ak) };
      })(),
      withDeadline(fetchCvhCatalog(ctx, cat), 10000, lateProvider("cvh", "CVH", "native")),
      withDeadline(fetchAllohaCatalog(ctx, cat), 10000, lateProvider("alloha", "Alloha", "embed")),
      withDeadline(kodikWithFallback(ctx, cat), 14000, lateProvider("kodik", "Kodik", "embed")),
    ]);
    const list: ProviderCatalogResult[] = [];
    let akRaw: any = null;
    if (akRes.status === "fulfilled") { list.push(akRes.value.norm); akRaw = akRes.value.raw.ak ?? null; }
    if (cvhRes.status === "fulfilled") list.push(cvhRes.value);
    if (allohaRes.status === "fulfilled") list.push(allohaRes.value);
    if (kodikRes.status === "fulfilled") list.push(kodikRes.value);
    return { list, akRaw };
  };

  if (subset === "yani") {
    const { list, akRaw } = await runYaniGroup();
    return { lang: "ru", subset: "yani", providers: list, ak: akRaw };
  }

  const [ruRawRes, yaniRes] = await Promise.allSettled([
    withDeadline(fetchRu(ctx.anilistId, ctx.titleHint), 14000, { ru: null, reason: "timeout" }),
    runYaniGroup(),
  ]);
  const providers: ProviderCatalogResult[] = [];
  let ruRaw: any = null, akRaw: any = null;
  if (ruRawRes.status === "fulfilled") {
    providers.push(normalizeRuCatalog(ruRawRes.value));
    ruRaw = ruRawRes.value.ru ?? null;
  }
  if (yaniRes.status === "fulfilled") {
    providers.push(...yaniRes.value.list);
    akRaw = yaniRes.value.akRaw;
  }
  return { lang: "ru", subset: "all", providers, ru: ruRaw, ak: akRaw };
}

// =====================================================================================================
// HTTP Entry Point
// =====================================================================================================
Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: CORS });
  if (req.method !== "POST") return json({ error: "POST only" }, 405);

  let body: any;
  try { body = await req.json(); } catch (_) { return json({ error: "Invalid JSON" }, 400); }

  try {
    if (typeof body.episodeId === "string" && body.episodeId) {
      const id = body.episodeId;
      if (id.startsWith("ru:")) return json(await fetchRuStreams(id));
      if (id.startsWith("ak:")) return json(await fetchAkStreams(id));
      if (id.startsWith("cvh:")) return json(await fetchCvhStreams(id));
      if (id.startsWith("alloha:")) return json(await fetchAllohaStreams(id));
      if (id.startsWith("kodik:")) return json(await fetchKodikStreams(id));
      if (id.startsWith("vidlink:")) return json(fetchVidlinkStreams(id));
      if (id.startsWith("videasy:")) return json({ streams: [], provider: "videasy", reason: "deprecated" });
      if (id.startsWith("animeembed:")) return json({ streams: [], provider: "animeembed", reason: "not-configured" });
      return json(await fetchAnivexaStreams(id));
    }

    const anilistId = Number(body.anilistId) || 0;
    const ctx: LookupContext = {
      anilistId,
      titleHint: String(body.title ?? ""),
      malHint: Number(body.malId) || 0,
    };

    // New unified adapter catalog mode
    if (body.action === "catalog") {
      const lang = body.lang === "ru" ? "ru" : "en";
      const subset = typeof body.subset === "string" ? body.subset : "all";
      if (!anilistId) return json({ lang, subset, providers: [] });
      return json(await fetchUnifiedCatalog(ctx, lang, subset));
    }

    // Legacy backward-compatible routes
    const lang = String(body.lang ?? "");
    if (!anilistId) {
      if (lang === "ak") return json({ ak: null });
      if (lang === "ru") return json({ ru: null });
      if (lang === "cvh") return json({ cvh: { id: "cvh", name: "CVH", lang: "ru", configured: true, available: false, playback: "native", studios: [] } });
      if (lang === "alloha") return json({ alloha: { id: "alloha", name: "Alloha", lang: "ru", configured: !!allohaToken(), available: false, playback: "embed", studios: [] } });
      if (lang === "kodik") return json({ kodik: { id: "kodik", name: "Kodik", lang: "ru", configured: !!kodikToken(), available: false, playback: "embed", studios: [] } });
      if (lang === "vidlink") return json({ vidlink: { id: "vidlink", name: "VidLink", lang: "en", configured: true, available: false, playback: "embed", studios: [] } });
      if (lang === "videasy") return json({ videasy: { id: "videasy", name: "Videasy", lang: "en", configured: false, available: false, playback: "embed", studios: [], reason: "deprecated" } });
      return json({ providers: [] });
    }
    if (lang === "ak") return json(await fetchAk(ctx));
    if (lang === "ru") return json(await fetchRu(anilistId, ctx.titleHint));
    if (lang === "cvh") return json({ cvh: await fetchCvhCatalog(ctx, await yaniMeta(ctx)) });
    if (lang === "alloha") return json({ alloha: await fetchAllohaCatalog(ctx, await yaniMeta(ctx)) });
    if (lang === "kodik") return json({ kodik: await fetchKodikCatalog(ctx, await yaniMeta(ctx)) });
    if (lang === "vidlink") return json({ vidlink: await fetchVidlinkCatalog(ctx) });
    if (lang === "videasy") return json({ videasy: { id: "videasy", name: "Videasy", lang: "en", configured: false, available: false, playback: "embed", studios: [], reason: "deprecated" } });
    return json({ providers: await fetchAnivexaProviders(anilistId, "all") });
  } catch (e) {
    console.error("get-players error:", String(e).slice(0, 240));
    return json({ error: "internal error" }, 500);
  }
});
