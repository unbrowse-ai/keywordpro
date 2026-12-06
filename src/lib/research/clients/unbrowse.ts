/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unbrowse-only research client for keywordpro (replaces DataForSEO HTTP calls).
 * Talks directly to a local Unbrowse node (UNBROWSE_NODE / UNBROWSE_URL, default
 * http://127.0.0.1:7788) with mutual proof (/v1/node/proof), unbrowse/request/v2
 * HMAC-SHA256 request signing, and unbrowse/reply/v1 reply verification.
 *
 * Proprietary metrics (search volume, CPC, competition index, KD, total backlinks)
 * are explicitly emitted as `null` (unmeasured) rather than fabricated.
 */

import { execFileSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import {
  proveUnbrowseNode,
  signUnbrowseRequest,
  verifyUnbrowseReply,
} from './unbrowseSign';

const DEFAULT_NODE_URL = 'http://127.0.0.1:7788';
const DEFAULT_TIMEOUT_MS = 90_000;
const MAX_UNAVAILABLE_RETRIES = 3;

const GOOGLE_ORGANIC_GOAL =
  'Google organic search results for a keyword (titles, urls, snippets, people also ask)';
const GOOGLE_AUTOCOMPLETE_GOAL =
  'Google search autocomplete suggestions for a keyword';
const PAGE_CONTENT_GOAL = 'Read page title, text content, headings, and links';

const CHALLENGE_TITLES = [
  'just a moment',
  'attention required',
  'verify you are human',
  'are you a robot',
  'access denied',
  'security check',
];

const NOISE_TEXT =
  /^(read more|privacy policy|terms|about|settings|help|feedback|sign in|more results from |next|previous|images|videos|news|shopping|maps|books|flights|finance)$/i;
const CRUMB_RE = /(https?:\/\/[^\s›]+(?:\s*›\s*[^\s›]+)*)/i;
const REDDIT_CARD_RE = /^(.*?)\s+Reddit\s*·\s*(r\/[A-Za-z0-9_]+)/i;

const PREFERRED_KEYS = [
  'organic_results',
  'organic',
  'organicResults',
  'search_results',
  'results',
  'items',
  'links',
];
const SKIP_KEYS = new Set([
  'people_also_ask',
  'peopleAlsoAsk',
  'related_questions',
  'relatedQuestions',
  'paa',
  'ads',
  'ad_results',
  'paid_results',
  'knowledge_graph',
  'state',
]);

export type UnbrowseClientCredentials = {
  nodeUrl?: string;
  agentToken?: string;
  login?: string;
  password?: string;
};

export type ResearchProviderLogEvent = {
  provider: 'unbrowse';
  type: string;
  ok: boolean;
  duration_ms: number;
  cost?: number;
  http_status?: number;
  status_code?: number;
  error_class?: string;
  request_id?: string;
  credential_index: number;
  attempt: number;
};

export type UnbrowseClientOptions = {
  credentials?: UnbrowseClientCredentials[];
  endpoint: { type: string; path: string; method: string };
  body: unknown;
  input: Record<string, unknown>;
  sandbox?: boolean;
  timeoutMs?: number;
  requestId?: string;
  logger?: (event: ResearchProviderLogEvent) => void;
};

export class UnbrowseClientError extends Error {
  constructor(
    message: string,
    public readonly statusCode: number,
    public readonly statusMessage: string,
    public readonly httpStatus: number,
  ) {
    super(message);
    this.name = 'UnbrowseClientError';
  }
}

export function resolveNodeUrl(creds?: UnbrowseClientCredentials[]): string {
  const fromCred = creds?.find((c) => c.nodeUrl?.trim())?.nodeUrl?.trim();
  const raw = (
    fromCred ||
    process.env.UNBROWSE_NODE ||
    process.env.UNBROWSE_URL ||
    DEFAULT_NODE_URL
  ).trim();
  const parsed = new URL(raw);
  return parsed.origin;
}

export function resolveAgentToken(creds?: UnbrowseClientCredentials[]): string {
  const fromCred = creds?.find((c) => c.agentToken?.trim())?.agentToken?.trim();
  if (fromCred) return fromCred;
  const fromEnv = (process.env.UNBROWSE_AGENT_TOKEN || '').trim();
  if (fromEnv && fromEnv !== 'your_agent_token_here') return fromEnv;
  const macBin = '/Applications/Unbrowse.app/Contents/MacOS/unbrowse-node';
  if (existsSync(macBin)) {
    try {
      const out = execFileSync(macBin, ['agent', 'token'], {
        encoding: 'utf8',
        timeout: 5000,
      }).trim();
      if (out) return out.split(/\r?\n/).pop()?.trim() || '';
    } catch {
      // fall through
    }
  }
  return '';
}

function isGoogleHost(host: string): boolean {
  const h = host.toLowerCase();
  return h === 'google.com' || h.endsWith('.google.com');
}

export function normalizeDomain(raw: string): string {
  try {
    const h = new URL(raw.startsWith('http') ? raw : `https://${raw}`).hostname.toLowerCase();
    return h.startsWith('www.') ? h.slice(4) : h;
  } catch {
    return raw.toLowerCase().replace(/^www\./, '').split('/')[0] || '';
  }
}

function collapseDoubled(text: string): string {
  const cleaned = text.replace(/\s+/g, ' ').trim();
  const words = cleaned.split(' ');
  if (words.length >= 2 && words.length % 2 === 0) {
    const half = words.length / 2;
    if (
      words.slice(0, half).join(' ').toLowerCase() ===
      words.slice(half).join(' ').toLowerCase()
    ) {
      return words.slice(0, half).join(' ');
    }
  }
  return cleaned;
}

function parseDomLink(text: string): { title: string; url: string } | null {
  const trimmed = text.replace(/\s+/g, ' ').trim();
  if (!trimmed || NOISE_TEXT.test(trimmed)) return null;
  const m = CRUMB_RE.exec(trimmed);
  if (m) {
    const before = trimmed.slice(0, m.index).trim();
    const parts = m[1]
      .split(/\s*›\s*/)
      .map((s) => s.trim())
      .filter(Boolean);
    const basePart = parts[0].replace(/(\.\.\.|…)$/, '');
    try {
      const u = new URL(basePart);
      if ((u.protocol === 'http:' || u.protocol === 'https:') && !isGoogleHost(u.hostname)) {
        const segs = parts.slice(1).filter((s) => s && !s.includes('...') && !s.includes('…'));
        const prefix = u.pathname.replace(/\/+$/, '');
        const path = segs.length
          ? `${prefix}/${segs.map((s) => encodeURIComponent(s)).join('/')}`
          : u.pathname || '/';
        return { title: collapseDoubled(before || u.hostname), url: `${u.origin}${path}` };
      }
    } catch {
      return null;
    }
    return null;
  }
  const rm = REDDIT_CARD_RE.exec(trimmed);
  if (rm) {
    return {
      title: collapseDoubled(rm[1] || rm[2]),
      url: `https://www.reddit.com/${rm[2]}`,
    };
  }
  return null;
}

export type OrganicRow = {
  type: 'organic';
  rank_group: number;
  rank_absolute: number;
  title: string;
  url: string;
  domain: string;
  description: string;
};

function rowsFromList(items: unknown[]): OrganicRow[] {
  const rows: OrganicRow[] = [];
  for (const item of items) {
    if (!item || typeof item !== 'object') continue;
    const rec = item as Record<string, unknown>;
    const rawTitle = typeof rec.title === 'string' ? rec.title.trim() : '';
    const rawText = typeof rec.text === 'string' ? rec.text.trim() : '';
    const rawUrl =
      (typeof rec.url === 'string' && rec.url) ||
      (typeof rec.link === 'string' && rec.link) ||
      (typeof rec.href === 'string' && rec.href) ||
      '';
    const snippet =
      (typeof rec.description === 'string' && rec.description) ||
      (typeof rec.snippet === 'string' && rec.snippet) ||
      (typeof rec.summary === 'string' && rec.summary) ||
      '';
    let url = rawUrl;
    let title = rawTitle;

    if (url) {
      try {
        const u = new URL(url);
        if (isGoogleHost(u.hostname)) {
          if (u.pathname === '/url') {
            const target = u.searchParams.get('q') || u.searchParams.get('url') || '';
            if (/^https?:\/\//i.test(target)) {
              url = target;
            } else {
              const p = parseDomLink(rawText || rawTitle);
              if (!p) continue;
              title = rawTitle || p.title;
              url = p.url;
            }
          } else if (u.pathname === '/goto') {
            const p = parseDomLink(rawText || rawTitle);
            if (!p) continue;
            title = rawTitle || p.title;
            url = p.url;
          } else {
            continue;
          }
        }
      } catch {
        continue;
      }
    }
    if (!title && rawText) {
      if (NOISE_TEXT.test(rawText)) continue;
      const p = parseDomLink(rawText);
      title = p ? p.title : collapseDoubled(rawText);
    }
    if (!title || !/^https?:\/\//i.test(url)) continue;
    const pos =
      typeof rec.position === 'number'
        ? rec.position
        : typeof rec.rank === 'number'
          ? rec.rank
          : rows.length + 1;
    rows.push({
      type: 'organic',
      rank_group: pos,
      rank_absolute: pos,
      title,
      url,
      domain: normalizeDomain(url),
      description: snippet,
    });
  }
  return rows;
}

export function extractOrganicResults(data: unknown): OrganicRow[] {
  const out: OrganicRow[] = [];
  const walk = (node: unknown, key: string, depth: number): void => {
    if (depth > 8 || node == null || SKIP_KEYS.has(key)) return;
    if (Array.isArray(node)) {
      const rows = rowsFromList(node);
      if (rows.length) out.push(...rows);
      else for (const ch of node) walk(ch, key, depth + 1);
      return;
    }
    if (typeof node !== 'object') return;
    const rec = node as Record<string, unknown>;
    for (const pref of PREFERRED_KEYS) {
      if (pref in rec) {
        const before = out.length;
        walk(rec[pref], pref, depth + 1);
        if (out.length > before) return;
      }
    }
    for (const [k, v] of Object.entries(rec)) {
      if (!PREFERRED_KEYS.includes(k)) {
        const before = out.length;
        walk(v, k, depth + 1);
        if (out.length > before) return;
      }
    }
  };
  walk(data, '', 0);
  const seen = new Set<string>();
  const unique: OrganicRow[] = [];
  for (const r of out.sort((a, b) => a.rank_absolute - b.rank_absolute)) {
    const norm = r.url.replace(/\/+$/, '').toLowerCase();
    if (seen.has(norm)) continue;
    seen.add(norm);
    const idx = unique.length + 1;
    unique.push({ ...r, rank_group: idx, rank_absolute: idx });
  }
  return unique;
}

async function postNodeJson(
  origin: string,
  token: string,
  path: string,
  payload: Record<string, unknown>,
  timeoutMs: number,
): Promise<Record<string, unknown>> {
  if (token) {
    await proveUnbrowseNode(token, origin, fetch, Math.min(timeoutMs, 15_000));
  }
  const url = `${origin}${path}`;
  const rawBody = JSON.stringify(payload);
  const { headers: sigHeaders, nonce } = signUnbrowseRequest(token, url, rawBody);
  const signal =
    timeoutMs > 0 && typeof AbortSignal?.timeout === 'function'
      ? AbortSignal.timeout(timeoutMs)
      : undefined;
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...sigHeaders },
    body: rawBody,
    redirect: 'manual',
    signal,
  });
  const text = await res.text();
  if (token && nonce && !verifyUnbrowseReply(token, res.status, res.headers, text, nonce)) {
    throw new UnbrowseClientError(
      'Unbrowse node reply signature verification failed',
      50000,
      'Invalid reply MAC',
      res.status,
    );
  }
  let parsed: Record<string, unknown> = {};
  try {
    parsed = JSON.parse(text) as Record<string, unknown>;
  } catch {
    throw new UnbrowseClientError(
      `Invalid JSON from Unbrowse node (${res.status}): ${text.slice(0, 200)}`,
      50000,
      'Invalid JSON',
      res.status,
    );
  }
  if (!res.ok) {
    const code = String(parsed.code || parsed.error || 'error');
    throw new UnbrowseClientError(
      `Unbrowse node error (${code}): ${String(parsed.message || parsed.error || res.statusText)}`,
      res.status >= 500 ? 50000 : 40000,
      code,
      res.status,
    );
  }
  return parsed;
}

async function doGoalWithRetry(
  origin: string,
  token: string,
  goal: string,
  targetUrl: string,
  timeoutMs: number,
): Promise<{ data: unknown; how: string }> {
  let lastErr: unknown;
  for (let attempt = 0; attempt < MAX_UNAVAILABLE_RETRIES; attempt++) {
    try {
      const reply = await postNodeJson(
        origin,
        token,
        '/v1/do',
        {
          goal,
          url: targetUrl,
          fields: ['*'],
          wait_ms: Math.min(timeoutMs, 180_000),
        },
        timeoutMs,
      );
      const how = String(reply.how || 'called');
      if (how === 'browse') {
        throw new UnbrowseClientError(
          `Target page requires interaction (${String(reply.why || 'browse')})`,
          50000,
          'browse_required',
          503,
        );
      }
      const inner = reply.result as Record<string, unknown> | undefined;
      if (!inner || inner.ok === false) {
        const msg = String(inner?.error || reply.error || 'empty response');
        if (msg.toLowerCase().includes('unavailable') && attempt + 1 < MAX_UNAVAILABLE_RETRIES) {
          await new Promise((r) => setTimeout(r, 1500 * (attempt + 1)));
          continue;
        }
        throw new UnbrowseClientError(`Unbrowse call failed: ${msg}`, 50000, msg, 502);
      }
      const data = inner.data;
      if (data && typeof data === 'object' && typeof (data as Record<string, unknown>).title === 'string') {
        const titleLow = String((data as Record<string, unknown>).title).toLowerCase();
        if (CHALLENGE_TITLES.some((t) => titleLow.includes(t))) {
          throw new UnbrowseClientError(
            `Target site returned a challenge page: ${String((data as Record<string, unknown>).title)}`,
            50000,
            'challenge_page',
            403,
          );
        }
      }
      return { data, how };
    } catch (err) {
      lastErr = err;
      const isUnavail =
        err instanceof UnbrowseClientError &&
        err.statusMessage.toLowerCase() === 'unavailable';
      if (isUnavail && attempt + 1 < MAX_UNAVAILABLE_RETRIES) {
        await new Promise((r) => setTimeout(r, 1500 * (attempt + 1)));
        continue;
      }
      throw err;
    }
  }
  throw lastErr;
}

export async function checkUnbrowseHealth(
  origin = resolveNodeUrl(),
  token = resolveAgentToken(),
  timeoutMs = 10_000,
): Promise<{ ok: boolean; nodeUrl: string; error?: string }> {
  try {
    if (token) {
      await proveUnbrowseNode(token, origin, fetch, timeoutMs);
    }
    const url = `${origin}/v1/whoami`;
    const { headers: sigHeaders } = signUnbrowseRequest(token, url, '');
    // Fallback to POST /v1/do validation already proved node identity via /v1/node/proof
    if (token) return { ok: true, nodeUrl: origin };
    const res = await fetch(url, { headers: sigHeaders, signal: AbortSignal.timeout(timeoutMs) });
    return { ok: res.ok, nodeUrl: origin };
  } catch (err) {
    return {
      ok: false,
      nodeUrl: origin,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

function readKeyword(body: unknown, input: Record<string, unknown>): string {
  const b = (body && typeof body === 'object' ? body : {}) as Record<string, unknown>;
  const direct = b.keyword ?? input.keyword ?? b.target ?? input.target ?? input.domain;
  if (typeof direct === 'string' && direct.trim()) return direct.trim();
  const list = b.keywords ?? input.keywords;
  if (Array.isArray(list) && typeof list[0] === 'string') return list[0].trim();
  return '';
}

function readGl(input: Record<string, unknown>): string {
  const iso = String(input.country_iso_code || input.country || 'us').trim().toLowerCase();
  return /^[a-z]{2}$/.test(iso) ? iso : 'us';
}

function readHl(input: Record<string, unknown>): string {
  const lang = String(input.language_code || input.language || 'en').trim().toLowerCase();
  return /^[a-z]{2}$/.test(lang) ? lang : 'en';
}

function wrapEnvelope(
  items: unknown[],
  meta: Record<string, unknown>,
  how: string,
): Record<string, unknown> {
  return {
    version: 'unbrowse-v1',
    source: 'unbrowse',
    how,
    status_code: 20000,
    status_message: 'Ok.',
    time: '0',
    cost: 0,
    tasks_count: 1,
    tasks_error: 0,
    tasks: [
      {
        status_code: 20000,
        status_message: 'Ok.',
        cost: 0,
        source: 'unbrowse',
        how,
        data: meta,
        result_count: 1,
        result: [
          {
            ...meta,
            items_count: items.length,
            total_count: items.length,
            items,
          },
        ],
      },
    ],
  };
}

function extractAutocompleteSuggestions(data: unknown): string[] {
  if (Array.isArray(data) && Array.isArray(data[1])) {
    return Array.from(
      new Set(data[1].map((s) => String(s || '').trim()).filter(Boolean)),
    );
  }
  if (data && typeof data === 'object') {
    const rec = data as Record<string, unknown>;
    if (Array.isArray(rec.suggestions)) {
      return Array.from(
        new Set(rec.suggestions.map((s) => String(s || '').trim()).filter(Boolean)),
      );
    }
    if (typeof rec.text === 'string') {
      try {
        const parsed = JSON.parse(rec.text.trim());
        if (Array.isArray(parsed) && Array.isArray(parsed[1])) {
          return Array.from(
            new Set(parsed[1].map((s: unknown) => String(s || '').trim()).filter(Boolean)),
          );
        }
      } catch {
        // ignore
      }
    }
  }
  return [];
}

/**
 * Execute any keywordpro research endpoint exclusively against the local Unbrowse node.
 * Returns a result envelope compatible with `unwrapProviderResult()` and existing projectors.
 */
export async function callUnbrowse(options: UnbrowseClientOptions): Promise<unknown> {
  const startedAt = Date.now();
  const origin = resolveNodeUrl(options.credentials);
  const token = resolveAgentToken(options.credentials);
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const key = readKeyword(options.body, options.input);
  const gl = readGl(options.input);
  const hl = readHl(options.input);
  const kind = `${options.endpoint.type} ${options.endpoint.path}`.toLowerCase();

  try {
    let envelope: Record<string, unknown>;
    if (
      kind.includes('autocomplete') ||
      kind.includes('keyword_suggestion') ||
      kind.includes('keyword_ideas') ||
      kind.includes('related_keywords') ||
      kind.includes('search_volume') ||
      kind.includes('keyword_overview') ||
      kind.includes('keywords_for_')
    ) {
      const acUrl = `https://www.google.com/complete/search?client=firefox&hl=${encodeURIComponent(hl)}&gl=${encodeURIComponent(gl)}&q=${encodeURIComponent(key)}`;
      const { data, how } = await doGoalWithRetry(origin, token, GOOGLE_AUTOCOMPLETE_GOAL, acUrl, timeoutMs);
      const suggestions = extractAutocompleteSuggestions(data);
      const items = suggestions.map((kw, idx) => ({
        keyword: kw,
        position: idx + 1,
        location_code: options.input.location_code ?? 2840,
        language_code: hl,
        keyword_info: {
          search_volume: null,
          cpc: null,
          competition: null,
          competition_level: null,
          monthly_searches: [],
        },
        keyword_properties: {
          keyword_difficulty: null,
        },
        source: 'unbrowse',
        metrics_unmeasured: true,
      }));
      envelope = wrapEnvelope(items, { keyword: key, language_code: hl, gl, metrics_unmeasured: true }, how);
    } else if (kind.includes('backlink') || kind.includes('referring_domain')) {
      const dom = normalizeDomain(key);
      const q = `"${dom}" -site:${dom}`;
      const serpUrl = `https://www.google.com/search?q=${encodeURIComponent(q)}&hl=${encodeURIComponent(hl)}&gl=${encodeURIComponent(gl)}&num=10`;
      const { data, how } = await doGoalWithRetry(origin, token, GOOGLE_ORGANIC_GOAL, serpUrl, timeoutMs);
      const rows = extractOrganicResults(data);
      const items = rows.map((r) => ({
        domain_from: r.domain,
        url_from: r.url,
        page_from_title: r.title,
        domain_to: dom,
        rank: null,
        backlinks: null,
        source: 'unbrowse',
        metrics_unmeasured: true,
      }));
      envelope = wrapEnvelope(items, { target: dom, metrics_unmeasured: true }, how);
    } else if (kind.includes('on_page') || kind.includes('content_parsing')) {
      const targetUrl = /^https?:\/\//i.test(key) ? key : `https://${key}`;
      const { data, how } = await doGoalWithRetry(origin, token, PAGE_CONTENT_GOAL, targetUrl, timeoutMs);
      const rec = (data && typeof data === 'object' ? data : {}) as Record<string, unknown>;
      envelope = wrapEnvelope(
        [{ url: targetUrl, title: String(rec.title || ''), text: String(rec.text || ''), links: rec.links || [], source: 'unbrowse' }],
        { url: targetUrl },
        how,
      );
    } else {
      const q = kind.includes('domain') || kind.includes('competitor')
        ? (key.includes('.') ? `site:${normalizeDomain(key)}` : key)
        : key;
      const serpUrl = `https://www.google.com/search?q=${encodeURIComponent(q)}&hl=${encodeURIComponent(hl)}&gl=${encodeURIComponent(gl)}&num=10`;
      const { data, how } = await doGoalWithRetry(origin, token, GOOGLE_ORGANIC_GOAL, serpUrl, timeoutMs);
      const items = extractOrganicResults(data);
      envelope = wrapEnvelope(items, { keyword: key, language_code: hl, gl }, how);
    }

    options.logger?.({
      provider: 'unbrowse',
      type: options.endpoint.type,
      ok: true,
      duration_ms: Date.now() - startedAt,
      cost: 0,
      http_status: 200,
      status_code: 20000,
      request_id: options.requestId,
      credential_index: 0,
      attempt: 1,
    });
    return envelope;
  } catch (err) {
    options.logger?.({
      provider: 'unbrowse',
      type: options.endpoint.type,
      ok: false,
      duration_ms: Date.now() - startedAt,
      error_class: err instanceof Error ? err.name : 'Error',
      request_id: options.requestId,
      credential_index: 0,
      attempt: 1,
    });
    throw err;
  }
}

export { UnbrowseClientError as DataForSEOError };
