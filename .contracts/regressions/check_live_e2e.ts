#!/usr/bin/env bun
/**
 * Standing contract: live E2E verification of keywordpro's Unbrowse TypeScript client
 * against local unbrowse-node (http://127.0.0.1:7788).
 */
import { execFileSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { keccak256Hex } from '../../src/lib/research/clients/unbrowseSign';
import { callUnbrowse, extractOrganicResults } from '../../src/lib/research/clients/unbrowse';

function resolveToken(): string {
  const fromEnv = (process.env.UNBROWSE_AGENT_TOKEN || '').trim();
  if (fromEnv) return fromEnv;
  const bin = '/Applications/Unbrowse.app/Contents/MacOS/unbrowse-node';
  if (existsSync(bin)) {
    return execFileSync(bin, ['agent', 'token'], { encoding: 'utf8', timeout: 10000 }).trim();
  }
  return '';
}

async function main() {
  // 1. Offline Keccak-256 vector check (catches round-constant regressions)
  const emptyHash = keccak256Hex(Buffer.from(''));
  if (emptyHash !== 'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470') {
    throw new Error(`keccak256("") mismatch: ${emptyHash}`);
  }
  const abcHash = keccak256Hex(Buffer.from('abc'));
  if (abcHash !== '4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45') {
    throw new Error(`keccak256("abc") mismatch: ${abcHash}`);
  }

  // 2. Offline /goto breadcrumb parser check
  const parsed = extractOrganicResults({
    links: [
      {
        text: 'Rust Programming Language Rust Programming Language https://www.rust-lang.org › en-US',
        url: 'https://www.google.com/goto?url=CAES_TEST',
      },
    ],
  });
  if (parsed.length !== 1 || parsed[0].url !== 'https://www.rust-lang.org/en-US') {
    throw new Error(`breadcrumb parser failed: ${JSON.stringify(parsed)}`);
  }

  process.env.UNBROWSE_NODE = process.env.UNBROWSE_NODE || 'http://127.0.0.1:7788';
  const tok = resolveToken();
  if (tok) process.env.UNBROWSE_AGENT_TOKEN = tok;

  // 3. Live Google SERP via mutual-auth Unbrowse client
  const serpEnv: any = await callUnbrowse({
    endpoint: { type: 'serp_organic_live_advanced', path: '/v3/serp/google/organic/live/advanced', method: 'POST' },
    body: { keyword: 'rust programming language', location_code: 2840, language_code: 'en', depth: 10 },
    input: { keyword: 'rust programming language', country: 'US', language: 'en' },
    timeoutMs: 90_000,
  });
  const serpItems = serpEnv?.tasks?.[0]?.result?.[0]?.items || [];
  if (serpItems.length < 2) {
    throw new Error(`expected >=2 live SERP items, got ${serpItems.length}`);
  }
  const domains = serpItems.map((i: any) => i.domain);
  if (!domains.some((d: string) => String(d).includes('rust-lang.org'))) {
    throw new Error(`expected rust-lang.org in SERP domains, got ${JSON.stringify(domains)}`);
  }

  // 4. Live Google Autocomplete keyword ideas (unmeasured proprietary volume MUST be null)
  const kwEnv: any = await callUnbrowse({
    endpoint: { type: 'keyword_suggestions_live', path: '/v3/dataforseo_labs/google/keyword_suggestions/live', method: 'POST' },
    body: { keyword: 'rust programming', language_code: 'en', location_code: 2840, limit: 10 },
    input: { keyword: 'rust programming', country: 'US', language: 'en' },
    timeoutMs: 90_000,
  });
  const kwItems = kwEnv?.tasks?.[0]?.result?.[0]?.items || [];
  if (kwItems.length < 3) {
    throw new Error(`expected >=3 live autocomplete suggestions, got ${kwItems.length}`);
  }
  if (kwItems.some((k: any) => k?.keyword_info?.search_volume !== null)) {
    throw new Error('proprietary search_volume must be null (unmeasured), not fabricated');
  }

  console.log(
    `PASS: keywordpro Unbrowse TS client live E2E verified (serp=${serpItems.length} items, top_domains=${JSON.stringify(domains.slice(0, 4))}, suggestions=${kwItems.length}, search_volume=null, cost=0)`
  );
}

main().catch((err) => {
  console.error(`FAIL: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
