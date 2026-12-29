import type { Env } from "./env";

// WHOOP API v2 (official, read-only scopes). Docs: https://developer.whoop.com/api
// The owner links their WHOOP account once, with a one-time link that only an authenticated MCP
// call can create, so nobody else can link an account to this server.
const AUTH_URL = "https://api.prod.whoop.com/oauth/oauth2/auth";
const TOKEN_URL = "https://api.prod.whoop.com/oauth/oauth2/token";
const API = "https://api.prod.whoop.com/developer";
const SCOPES = "offline read:recovery read:cycles read:sleep read:workout";
const TOKENS = "whoop:tokens";
const LINK_TTL_S = 600;
const COOKIE = "__Host-whoop_state";
const MAX_PAGES = 12;
export const WHOOP_MAX_DAYS = 92;

interface Tokens { access: string; refresh: string; exp: number }

export class WhoopError extends Error {}

export const whoopConfigured = (env: Env) => Boolean(env.WHOOP_CLIENT_ID?.trim() && env.WHOOP_CLIENT_SECRET?.trim());

function randomId(): string {
  return [...crypto.getRandomValues(new Uint8Array(32))].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** One-time link (10 minutes) that starts the WHOOP sign-in. Call only from an authenticated tool. */
export async function whoopLink(env: Env, origin: string): Promise<string> {
  if (!whoopConfigured(env)) throw new WhoopError("Set the WHOOP_CLIENT_ID and WHOOP_CLIENT_SECRET secrets first.");
  const id = randomId();
  await env.OAUTH_KV.put(`whoop:link:${id}`, "1", { expirationTtl: LINK_TTL_S });
  return `${origin}/whoop/connect?t=${id}`;
}

const text = (msg: string, status = 200, headers: HeadersInit = {}) =>
  new Response(msg, { status, headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store", "Referrer-Policy": "no-referrer", ...headers } });

const setCookie = (v: string, age: number) => `${COOKIE}=${v}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=${age}`;

export async function whoopConnect(request: Request, env: Env, origin: string): Promise<Response> {
  const t = new URL(request.url).searchParams.get("t") ?? "";
  if (!/^[0-9a-f]{64}$/.test(t) || !(await env.OAUTH_KV.get(`whoop:link:${t}`))) return text("This link expired. Ask Claude for a new one.", 400);
  await env.OAUTH_KV.delete(`whoop:link:${t}`);
  const state = randomId();
  await env.OAUTH_KV.put(`whoop:state:${state}`, "1", { expirationTtl: LINK_TTL_S });
  const url = new URL(AUTH_URL);
  url.search = new URLSearchParams({
    response_type: "code", client_id: env.WHOOP_CLIENT_ID!.trim(), redirect_uri: `${origin}/whoop/callback`, scope: SCOPES, state,
  }).toString();
  return new Response(null, { status: 302, headers: { Location: url.href, "Set-Cookie": setCookie(state, LINK_TTL_S), "Referrer-Policy": "no-referrer" } });
}

export async function whoopCallback(request: Request, env: Env, origin: string): Promise<Response> {
  const q = new URL(request.url).searchParams;
  const state = q.get("state") ?? "";
  const cookie = (request.headers.get("Cookie") ?? "").split(";").map((c) => c.trim()).find((c) => c.startsWith(`${COOKIE}=`))?.slice(COOKIE.length + 1);
  // The state must come from the browser that opened the one-time link, and works once.
  if (!/^[0-9a-f]{64}$/.test(state) || state !== cookie || !(await env.OAUTH_KV.get(`whoop:state:${state}`))) return text("WHOOP sign-in failed. Ask Claude for a new link.", 400);
  await env.OAUTH_KV.delete(`whoop:state:${state}`);
  const code = q.get("code");
  if (!code) return text("WHOOP access was not approved.", 400);
  await tokenRequest(env, { grant_type: "authorization_code", code, redirect_uri: `${origin}/whoop/callback` });
  return text("WHOOP conectado. Ya puedes cerrar esta ventana y volver a Claude.", 200, { "Set-Cookie": setCookie("", 0) });
}

async function tokenRequest(env: Env, params: Record<string, string>): Promise<Tokens> {
  const res = await fetch(TOKEN_URL, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
    body: new URLSearchParams({ ...params, client_id: env.WHOOP_CLIENT_ID!.trim(), client_secret: env.WHOOP_CLIENT_SECRET!.trim() }),
  });
  if (!res.ok) throw new WhoopError(`WHOOP token request failed (${res.status}).`);
  const j = (await res.json()) as { access_token?: string; refresh_token?: string; expires_in?: number };
  if (!j.access_token || !j.refresh_token) throw new WhoopError("WHOOP did not return a refresh token.");
  const tokens = { access: j.access_token, refresh: j.refresh_token, exp: Date.now() / 1000 + (j.expires_in ?? 3600) };
  await env.OAUTH_KV.put(TOKENS, JSON.stringify(tokens));
  return tokens;
}

// WHOOP refresh tokens work once, so calls in this isolate share a single refresh.
let refreshing: Promise<Tokens> | null = null;

async function accessToken(env: Env, rejected?: string): Promise<string> {
  const cur = await env.OAUTH_KV.get<Tokens>(TOKENS, "json");
  if (!cur) throw new WhoopError("WHOOP is not linked yet. Call whoop_connect_link and open the link.");
  if (cur.access !== rejected && cur.exp - Date.now() / 1000 > 300) return cur.access;
  refreshing ??= (async () => {
    try {
      return await tokenRequest(env, { grant_type: "refresh_token", refresh_token: cur.refresh, scope: "offline" });
    } catch (err) {
      // Another isolate may have used this refresh token first: use what it saved.
      await new Promise((r) => setTimeout(r, 1500));
      const now = await env.OAUTH_KV.get<Tokens>(TOKENS, "json");
      if (now && now.refresh !== cur.refresh) return now;
      throw err instanceof WhoopError ? new WhoopError(`${err.message} If it keeps failing, call whoop_connect_link to link WHOOP again.`) : err;
    }
  })().finally(() => { refreshing = null; });
  return (await refreshing).access;
}

type Rec = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any

async function collect(env: Env, path: string, start: string, end: string): Promise<Rec[]> {
  const out: Rec[] = [];
  let next: string | undefined;
  for (let i = 0; i < MAX_PAGES; i++) {
    const url = new URL(API + path);
    url.searchParams.set("limit", "25");
    url.searchParams.set("start", start);
    url.searchParams.set("end", end);
    if (next) url.searchParams.set("nextToken", next);
    let token = await accessToken(env);
    let res = await fetch(url, { headers: { Authorization: `Bearer ${token}`, Accept: "application/json" } });
    if (res.status === 401) {
      token = await accessToken(env, token);
      res = await fetch(url, { headers: { Authorization: `Bearer ${token}`, Accept: "application/json" } });
    }
    if (!res.ok) throw new WhoopError(`WHOOP API ${res.status} for ${path}.`);
    const j = (await res.json()) as { records?: Rec[]; next_token?: string };
    out.push(...(j.records ?? []));
    next = j.next_token || undefined;
    if (!next) return out;
  }
  throw new WhoopError("Too much WHOOP data for one request. Ask for a shorter range.");
}

/** Local date and time (YYYY-MM-DDTHH:MM) at a UTC time, in the offset WHOOP recorded (such as "-06:00"). */
export function localTime(iso: string, offset?: string): string {
  const m = /^([+-])(\d{2}):?(\d{2})$/.exec(offset ?? "");
  const min = m ? (m[1] === "-" ? -1 : 1) * (Number(m[2]) * 60 + Number(m[3])) : 0;
  return new Date(Date.parse(iso) + min * 60_000).toISOString().slice(0, 16);
}

export const localDate = (iso: string, offset?: string) => localTime(iso, offset).slice(0, 10);

const r1 = (n: unknown) => (typeof n === "number" ? Math.round(n * 10) / 10 : null);
const sec = (n: unknown) => (typeof n === "number" ? Math.round(n / 1000) : null);

const kcal = (kj: unknown) => (typeof kj === "number" ? Math.round(kj / 4.184) : null);
/** Seconds in heart-rate zones 0 to 5, or null when WHOOP sent none. */
const zones = (z: Rec | undefined) => (z ? ["zero", "one", "two", "three", "four", "five"].map((k) => sec(z[`zone_${k}_milli`]) ?? 0) : null);

/** One row per day (the day you woke up): recovery, main sleep, strain and workouts. */
export async function whoopDays(env: Env, startDate: string, endDate: string): Promise<{ days: Rec[] }> {
  const DAY = 86_400_000;
  // Two days of margin each side, because WHOOP filters by UTC time and a night starts the day before.
  const s = new Date(Date.parse(`${startDate}T00:00:00Z`) - 2 * DAY).toISOString();
  const e = new Date(Date.parse(`${endDate}T00:00:00Z`) + 2 * DAY).toISOString();
  await accessToken(env); // refresh once, before the parallel reads
  const [sleeps, recoveries, cycles, workouts] = await Promise.all([
    collect(env, "/v2/activity/sleep", s, e), collect(env, "/v2/recovery", s, e), collect(env, "/v2/cycle", s, e), collect(env, "/v2/activity/workout", s, e),
  ]);
  const days = new Map<string, Rec>();
  const day = (d: string) => days.get(d) ?? days.set(d, { date: d }).get(d)!;
  const sleepDay = new Map<string, string>();
  for (const x of sleeps) {
    const d = localDate(x.end, x.timezone_offset);
    if (x.nap) {
      const n = x.score?.stage_summary;
      const nap = n ? sec((n.total_light_sleep_time_milli ?? 0) + (n.total_slow_wave_sleep_time_milli ?? 0) + (n.total_rem_sleep_time_milli ?? 0))! : 0;
      if (nap > 0) { const o = day(d); o.napSeconds = (o.napSeconds ?? 0) + nap; }
      continue;
    }
    sleepDay.set(String(x.id), d);
    const g = x.score?.stage_summary;
    if (!g) continue;
    const asleep = sec((g.total_light_sleep_time_milli ?? 0) + (g.total_slow_wave_sleep_time_milli ?? 0) + (g.total_rem_sleep_time_milli ?? 0))!;
    const o = day(d);
    if ((o.sleepSeconds ?? 0) >= asleep) continue;
    Object.assign(o, { sleepStart: localTime(x.start, x.timezone_offset), sleepEnd: localTime(x.end, x.timezone_offset), sleepSeconds: asleep, deepSeconds: sec(g.total_slow_wave_sleep_time_milli), remSeconds: sec(g.total_rem_sleep_time_milli), awakeSeconds: sec(g.total_awake_time_milli), sleepPerformance: r1(x.score.sleep_performance_percentage), respiratoryRate: r1(x.score.respiratory_rate) });
    const q = x.score.sleep_needed;
    Object.assign(o, {
      sleepNeedSeconds: q ? sec((q.baseline_milli ?? 0) + (q.need_from_sleep_debt_milli ?? 0) + (q.need_from_recent_strain_milli ?? 0) + (q.need_from_recent_nap_milli ?? 0)) : null,
      sleepDebtSeconds: sec(q?.need_from_sleep_debt_milli), lightSeconds: sec(g.total_light_sleep_time_milli), disturbances: g.disturbance_count ?? null,
      sleepConsistency: r1(x.score.sleep_consistency_percentage), sleepEfficiency: r1(x.score.sleep_efficiency_percentage),
    });
  }
  const cycleDay = new Map<string, string>();
  for (const x of recoveries) {
    const d = sleepDay.get(String(x.sleep_id));
    if (!d) continue;
    cycleDay.set(String(x.cycle_id), d);
    if (!x.score) continue;
    Object.assign(day(d), { recovery: r1(x.score.recovery_score), hrv: r1(x.score.hrv_rmssd_milli), restingHeartRate: r1(x.score.resting_heart_rate), spo2: r1(x.score.spo2_percentage), skinTempC: r1(x.score.skin_temp_celsius), calibrating: Boolean(x.score.user_calibrating) });
  }
  for (const x of cycles) {
    const d = cycleDay.get(String(x.id));
    if (d && x.score) Object.assign(day(d), { strain: r1(x.score.strain), strainFinal: Boolean(x.end), kcal: kcal(x.score.kilojoule), steps: x.step_count ?? null });
  }
  for (const x of workouts) {
    const o = day(localDate(x.start, x.timezone_offset));
    (o.workouts ??= []).push({ sport: x.sport_name ?? null, start: x.start, minutes: Math.round((Date.parse(x.end) - Date.parse(x.start)) / 60_000), strain: r1(x.score?.strain), avgHr: x.score?.average_heart_rate ?? null, maxHr: x.score?.max_heart_rate ?? null, kcal: kcal(x.score?.kilojoule), distanceMeters: r1(x.score?.distance_meter), climbMeters: r1(x.score?.altitude_gain_meter), zoneSeconds: zones(x.score?.zone_durations ?? x.score?.zone_duration) });
  }
  return { days: [...days.values()].filter((o) => o.date >= startDate && o.date <= endDate).sort((a, b) => (a.date < b.date ? -1 : 1)) };
}
