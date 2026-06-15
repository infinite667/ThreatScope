// lib/scanners.ts — Live threat intelligence API integrations

const VT_API_KEY  = process.env.VT_API_KEY        ?? '';
const URLSCAN_KEY = process.env.URLSCAN_API_KEY    ?? '';
const OTX_API_KEY = process.env.OTX_API_KEY        ?? '';

// ─── Timeout helper ───────────────────────────────────────────────────────────
function withTimeout(ms: number): AbortSignal {
  const ctrl = new AbortController();
  setTimeout(() => ctrl.abort(), ms);
  return ctrl.signal;
}

// ─── URL Normaliser ───────────────────────────────────────────────────────────
function normaliseUrl(rawUrl: string): string {
  const s = rawUrl.trim();
  if (/^https?:\/\//i.test(s)) return s;
  return 'http://' + s;
}

// ─── Domain Extraction ────────────────────────────────────────────────────────
export function extractDomain(rawUrl: string): string {
  try {
    const url = normaliseUrl(rawUrl);
    const parsed = new URL(url);
    let host = parsed.hostname.toLowerCase();
    if (host.startsWith('www.')) host = host.slice(4);
    return host;
  } catch {
    return rawUrl
      .replace(/^https?:\/\//i, '')
      .replace(/^www\./, '')
      .split('/')[0]
      .split('?')[0]
      .toLowerCase();
  }
}

// ─── VirusTotal shared types ──────────────────────────────────────────────────
export interface VTDetection {
  engine:   string;
  category: string;
  result:   string;
}

export interface VTResolution {
  date:       string | null;
  ip:         string;
  resolver:   string;
  detections: number;
  total:      number;
}

// ─── NEW: VT Relations types ──────────────────────────────────────────────────
export interface VTRelation {
  type:   string;    // 'contacted_ips' | 'dropped_files' | 'communicating_files' etc.
  label:  string;    // Human-readable label
  items:  VTRelationItem[];
}

export interface VTRelationItem {
  id:          string;
  name?:       string;
  malicious:   number;
  suspicious:  number;
  total:       number;
  tags?:       string[];
}

// ─── NEW: VT Community Comment type ──────────────────────────────────────────
export interface VTComment {
  id:      string;
  date:    string;
  author:  string;
  text:    string;
  votes:   { positive: number; negative: number; abuse: number };
}

export interface VTResult {
  malicious:        number;
  suspicious:       number;
  clean:            number;
  undetected:       number;
  total:            number;
  score:            number;
  label:            'MALICIOUS' | 'SUSPICIOUS' | 'CLEAN';
  reputation?:      number;
  communityVotes?:  { harmless: number; malicious: number };
  categories?:      Record<string, string>;
  tags?:            string[];
  vtUrl:            string;
  notFound?:        boolean;
  detections?:      VTDetection[];
  resolutions?:     VTResolution[];
  relations?:       VTRelation[];
  comments?:        VTComment[];
}

// ─── VirusTotal: URL Report ───────────────────────────────────────────────────
export async function vtUrlReport(rawUrl: string): Promise<VTResult | null> {
  if (!VT_API_KEY) { console.warn('[VT] VT_API_KEY missing'); return null; }

  const urlForVT = normaliseUrl(rawUrl);
  const encoded  = Buffer.from(urlForVT).toString('base64url').replace(/=+$/, '');

  try {
    const res = await fetch(`https://www.virustotal.com/api/v3/urls/${encoded}`, {
      headers: { 'x-apikey': VT_API_KEY },
      signal: withTimeout(15000),
    });
    if (res.status === 404) {
      console.warn('[VT] URL not in VT database:', urlForVT);
      return { notFound: true, malicious: 0, suspicious: 0, clean: 0, undetected: 0, total: 0, score: 0, label: 'CLEAN', vtUrl: `https://www.virustotal.com/gui/url/${encoded}` };
    }
    if (!res.ok) {
      const body = await res.text();
      console.error('[VT] URL report error:', res.status, body);
      return null;
    }
    const data  = await res.json();
    const attrs = data?.data?.attributes ?? {};

    // FIX #2: also capture community votes (total_votes) from URL attributes
    const communityVotes = attrs.total_votes
      ? { harmless: attrs.total_votes.harmless ?? 0, malicious: attrs.total_votes.malicious ?? 0 }
      : undefined;

    return parseVTStats(
      attrs.last_analysis_stats,
      attrs.last_analysis_results,
      `https://www.virustotal.com/gui/url/${encoded}`,
      attrs.reputation,
      attrs.categories,
      attrs.tags,
      communityVotes,
    );
  } catch (err) {
    console.error('[VT] URL fetch failed:', err);
    return null;
  }
}

// ─── VirusTotal: File Report ──────────────────────────────────────────────────
export async function vtFileReport(sha256: string): Promise<VTResult | null> {
  if (!VT_API_KEY) { console.warn('[VT] VT_API_KEY missing'); return null; }
  try {
    const res = await fetch(`https://www.virustotal.com/api/v3/files/${sha256}`, {
      headers: { 'x-apikey': VT_API_KEY },
      signal: withTimeout(15000),
    });
    if (res.status === 404) {
      return { notFound: true, malicious: 0, suspicious: 0, clean: 0, undetected: 0, total: 0, score: 0, label: 'CLEAN', vtUrl: `https://www.virustotal.com/gui/file/${sha256}` };
    }
    if (!res.ok) {
      console.error('[VT] File report error:', res.status, await res.text());
      return null;
    }
    const data  = await res.json();
    const attrs = data?.data?.attributes ?? {};

    // FIX #2: capture community votes for files too
    const communityVotes = attrs.total_votes
      ? { harmless: attrs.total_votes.harmless ?? 0, malicious: attrs.total_votes.malicious ?? 0 }
      : undefined;

    return parseVTStats(
      attrs.last_analysis_stats,
      attrs.last_analysis_results,
      `https://www.virustotal.com/gui/file/${sha256}`,
      attrs.reputation,
      attrs.type_tags,
      undefined,
      communityVotes,
    );
  } catch (err) {
    console.error('[VT] File fetch failed:', err);
    return null;
  }
}

// ─── Shared VT stats parser ───────────────────────────────────────────────────
function parseVTStats(
  stats:          any,
  results:        any,
  vtUrl:          string,
  reputation?:    number,
  categories?:    any,
  tags?:          string[],
  communityVotes?: { harmless: number; malicious: number },
): VTResult {
  const malicious  = stats?.malicious   ?? 0;
  const suspicious = stats?.suspicious  ?? 0;
  const harmless   = stats?.harmless    ?? 0;
  const undetected = stats?.undetected  ?? 0;
  const total      = malicious + suspicious + harmless + undetected + (stats?.timeout ?? 0);

  const detections: VTDetection[] = Object.values(results || {})
    .filter((r: any) => r.category === 'malicious' || r.category === 'suspicious')
    .map((r: any) => ({ engine: r.engine_name, category: r.category, result: r.result || r.category }))
    .sort((a: any, b: any) => (a.category === 'malicious' ? -1 : 1) - (b.category === 'malicious' ? -1 : 1));

  // FIX #1 & #2: Accurate scoring that matches VT — use the same thresholds VT uses
  // Don't inflate scores based on suspicion alone; trust VT's vendor count faithfully.
  let score = 0;
  if (malicious >= 10)      score = Math.min(100, 90 + Math.floor(malicious / 5));
  else if (malicious >= 5)  score = Math.min(100, 80 + malicious);
  else if (malicious >= 3)  score = 75;
  else if (malicious === 2) score = 65;
  else if (malicious === 1) score = 50;          // single engine: suspicious, not malicious
  else if (suspicious >= 5) score = 45;
  else if (suspicious >= 2) score = 30;
  else if (suspicious >= 1) score = 15;          // FIX #1: 1 suspicious engine ≠ SUSPICIOUS label
  else if (total > 0)       score = 5;           // all undetected / harmless → low score

  // FIX #1: Label thresholds aligned with VT UI conventions
  const label: VTResult['label'] =
    malicious >= 3                    ? 'MALICIOUS' :
    (malicious >= 1 || suspicious >= 5) ? 'SUSPICIOUS' :
    'CLEAN';

  return {
    malicious, suspicious, clean: harmless, undetected, total,
    score, label, reputation, vtUrl, detections, communityVotes,
    categories: typeof categories === 'object' && !Array.isArray(categories) ? categories : undefined,
    tags: Array.isArray(tags) ? tags : (typeof tags === 'string' ? undefined : undefined),
  };
}

// ─── VirusTotal: Domain Resolutions (Passive DNS) ────────────────────────────
export async function vtDomainResolutions(domain: string): Promise<VTResolution[]> {
  if (!VT_API_KEY) return [];
  try {
    const res = await fetch(`https://www.virustotal.com/api/v3/domains/${domain}/resolutions?limit=10`, {
      headers: { 'x-apikey': VT_API_KEY },
      signal: withTimeout(12000),
    });
    if (!res.ok) return [];
    const data = await res.json();
    if (!Array.isArray(data.data)) return [];

    return data.data.map((item: any) => {
      const attrs   = item.attributes ?? {};
      const ipStats = attrs.ip_address_last_analysis_stats ?? {};
      const total   = Object.values(ipStats).reduce((a: any, b: any) => a + b, 0) as number;
      return {
        date:       attrs.date ? new Date(attrs.date * 1000).toISOString() : null,
        ip:         attrs.ip_address ?? '',
        resolver:   attrs.resolver   ?? 'Unknown',
        detections: ipStats.malicious ?? 0,
        total,
      };
    });
  } catch (err) {
    console.error('[VT] Domain resolutions fetch failed:', err);
    return [];
  }
}

// ─── FIX #3: VirusTotal Relations (contacted IPs, dropped files, etc.) ───────
export async function vtFileRelations(sha256: string): Promise<VTRelation[]> {
  if (!VT_API_KEY) return [];

  const endpoints: { key: string; label: string; type: 'file' | 'url' | 'ip' | 'domain' }[] = [
    { key: 'contacted_ips',        label: 'Contacted IPs',       type: 'ip' },
    { key: 'contacted_domains',    label: 'Contacted Domains',   type: 'domain' },
    { key: 'contacted_urls',       label: 'Contacted URLs',      type: 'url' },
    { key: 'dropped_files',        label: 'Dropped Files',       type: 'file' },
    { key: 'execution_parents',    label: 'Execution Parents',   type: 'file' },
    { key: 'similar_files',        label: 'Similar Files',       type: 'file' },
  ];

  const results: VTRelation[] = [];

  await Promise.all(endpoints.map(async ({ key, label }) => {
    try {
      const res = await fetch(
        `https://www.virustotal.com/api/v3/files/${sha256}/${key}?limit=10`,
        { headers: { 'x-apikey': VT_API_KEY }, signal: withTimeout(10000) }
      );
      if (!res.ok) return;
      const data = await res.json();
      if (!Array.isArray(data.data) || data.data.length === 0) return;

      const items: VTRelationItem[] = data.data.map((item: any) => {
        const attrs = item.attributes ?? {};
        const stats = attrs.last_analysis_stats ?? {};
        return {
          id:         item.id ?? '',
          name:       attrs.meaningful_name ?? attrs.name ?? attrs.url ?? item.id,
          malicious:  stats.malicious  ?? 0,
          suspicious: stats.suspicious ?? 0,
          total:      Object.values(stats).reduce((a: any, b: any) => a + b, 0) as number,
          tags:       Array.isArray(attrs.tags) ? attrs.tags : [],
        };
      });

      if (items.length > 0) results.push({ type: key, label, items });
    } catch {
      // silently skip failed relation endpoints
    }
  }));

  return results;
}

export async function vtUrlRelations(encoded: string): Promise<VTRelation[]> {
  if (!VT_API_KEY) return [];

  const endpoints = [
    { key: 'contacted_ips',     label: 'Contacted IPs' },
    { key: 'contacted_domains', label: 'Contacted Domains' },
    { key: 'redirecting_urls',  label: 'Redirecting URLs' },
    { key: 'redirects_to',      label: 'Redirects To' },
    { key: 'downloaded_files',  label: 'Downloaded Files' },
    { key: 'network_location',  label: 'Network Location' },
  ];

  const results: VTRelation[] = [];

  await Promise.all(endpoints.map(async ({ key, label }) => {
    try {
      const res = await fetch(
        `https://www.virustotal.com/api/v3/urls/${encoded}/${key}?limit=10`,
        { headers: { 'x-apikey': VT_API_KEY }, signal: withTimeout(10000) }
      );
      if (!res.ok) return;
      const data = await res.json();
      if (!Array.isArray(data.data) || data.data.length === 0) return;

      const items: VTRelationItem[] = data.data.map((item: any) => {
        const attrs = item.attributes ?? {};
        const stats = attrs.last_analysis_stats ?? {};
        return {
          id:         item.id ?? '',
          name:       attrs.url ?? attrs.ip_address ?? attrs.domain ?? item.id,
          malicious:  stats.malicious  ?? 0,
          suspicious: stats.suspicious ?? 0,
          total:      Object.values(stats).reduce((a: any, b: any) => a + b, 0) as number,
          tags:       Array.isArray(attrs.tags) ? attrs.tags : [],
        };
      });

      if (items.length > 0) results.push({ type: key, label, items });
    } catch {
      // silently skip
    }
  }));

  return results;
}

// ─── FIX #3: VirusTotal Community Comments ────────────────────────────────────
export async function vtFileComments(sha256: string): Promise<VTComment[]> {
  return vtComments(`https://www.virustotal.com/api/v3/files/${sha256}/comments?limit=10`);
}

export async function vtUrlComments(encoded: string): Promise<VTComment[]> {
  return vtComments(`https://www.virustotal.com/api/v3/urls/${encoded}/comments?limit=10`);
}

async function vtComments(url: string): Promise<VTComment[]> {
  if (!VT_API_KEY) return [];
  try {
    const res = await fetch(url, {
      headers: { 'x-apikey': VT_API_KEY },
      signal: withTimeout(10000),
    });
    if (!res.ok) return [];
    const data = await res.json();
    if (!Array.isArray(data.data)) return [];

    return data.data.map((item: any) => {
      const attrs = item.attributes ?? {};
      return {
        id:     item.id ?? '',
        date:   attrs.date ? new Date(attrs.date * 1000).toISOString() : '',
        author: attrs.author ?? 'Anonymous',
        text:   attrs.text   ?? '',
        votes:  {
          positive: attrs.votes?.positive ?? 0,
          negative: attrs.votes?.negative ?? 0,
          abuse:    attrs.votes?.abuse    ?? 0,
        },
      };
    });
  } catch {
    return [];
  }
}

// ─── AlienVault OTX: File/Domain lookup ──────────────────────────────────────
export interface OTXResult {
  pulseCount:  number;
  malware?:    { name: string }[];
  sections?:   string[];
  otxUrl:      string;
  notFound?:   boolean;
}

export async function otxFileReport(sha256: string): Promise<OTXResult | null> {
  if (!OTX_API_KEY) { console.warn('[OTX] OTX_API_KEY missing'); return null; }
  try {
    const res = await fetch(`https://otx.alienvault.com/api/v1/indicators/file/${sha256}/general`, {
      headers: { 'X-OTX-API-KEY': OTX_API_KEY },
      signal: withTimeout(12000),
    });
    if (res.status === 404) return { notFound: true, pulseCount: 0, otxUrl: `https://otx.alienvault.com/indicator/file/${sha256}` };
    if (!res.ok) { console.error('[OTX] file error:', res.status); return null; }
    const data = await res.json();
    return {
      pulseCount: data?.pulse_info?.count ?? 0,
      otxUrl: `https://otx.alienvault.com/indicator/file/${sha256}`,
    };
  } catch (err) {
    console.error('[OTX] file fetch failed:', err);
    return null;
  }
}

export async function otxDomainReport(domain: string): Promise<OTXResult | null> {
  if (!OTX_API_KEY) { console.warn('[OTX] OTX_API_KEY missing'); return null; }
  try {
    const res = await fetch(`https://otx.alienvault.com/api/v1/indicators/domain/${domain}/general`, {
      headers: { 'X-OTX-API-KEY': OTX_API_KEY },
      signal: withTimeout(12000),
    });
    if (res.status === 404) return { notFound: true, pulseCount: 0, otxUrl: `https://otx.alienvault.com/indicator/domain/${domain}` };
    if (!res.ok) { console.error('[OTX] domain error:', res.status); return null; }
    const data = await res.json();
    return {
      pulseCount: data?.pulse_info?.count ?? 0,
      otxUrl: `https://otx.alienvault.com/indicator/domain/${domain}`,
    };
  } catch (err) {
    console.error('[OTX] domain fetch failed:', err);
    return null;
  }
}

// ─── URLScan.io: Submit Scan ──────────────────────────────────────────────────
export interface URLScanSubmit {
  uuid:          string;
  reportUrl:     string;
  screenshotUrl: string;
}

export async function urlscanSubmit(url: string): Promise<URLScanSubmit | null> {
  if (!URLSCAN_KEY) return null;
  try {
    const res = await fetch('https://urlscan.io/api/v1/scan/', {
      method: 'POST',
      headers: { 'API-Key': URLSCAN_KEY, 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: normaliseUrl(url), visibility: 'public' }),
      signal: withTimeout(12000),
    });
    if (!res.ok) { console.warn('[URLScan] submit failed:', res.status); return null; }
    const data = await res.json();
    if (!data.uuid) return null;
    return {
      uuid:          data.uuid,
      reportUrl:     `https://urlscan.io/result/${data.uuid}/`,
      screenshotUrl: `https://urlscan.io/screenshots/${data.uuid}.png`,
    };
  } catch {
    return null;
  }
}

// ─── URLScan.io: Get Result ────────────────────────────────────────────────────
export interface URLScanResult {
  verdictScore:  number;
  malicious:     boolean;
  tags:          string[];
  screenshotUrl: string;
  reportUrl:     string;
  domain:        string | null;
  ip:            string | null;
  country:       string | null;
  server?:       string | null;
  asn?:          string | null;
  asnName?:      string | null;
  tlsIssuer?:    string | null;
  tlsValidFrom?: string | null;
  tlsValidTo?:   string | null;
  pageTitle?:    string | null;
  links?:        { href: string; text: string }[];
}

export async function urlscanGetResult(uuid: string): Promise<URLScanResult | null> {
  try {
    const res = await fetch(`https://urlscan.io/api/v1/result/${uuid}/`, {
      cache: 'no-store',
      signal: withTimeout(12000),
    });
    if (res.status === 404) return null;
    if (!res.ok) return null;
    const data = await res.json();
    const page = data?.page ?? {};
    const tls  = data?.meta?.processors?.tls?.data?.[0] ?? {};

    return {
      verdictScore:  data?.verdicts?.overall?.score    ?? 0,
      malicious:     data?.verdicts?.overall?.malicious ?? false,
      tags:          data?.verdicts?.overall?.tags      ?? [],
      screenshotUrl: `https://urlscan.io/screenshots/${uuid}.png`,
      reportUrl:     `https://urlscan.io/result/${uuid}/`,
      domain:        page.domain   ?? null,
      ip:            page.ip       ?? null,
      country:       page.country  ?? null,
      server:        page.server   ?? null,
      asn:           page.asn      ?? null,
      asnName:       page.asnname  ?? null,
      pageTitle:     page.title    ?? null,
      tlsIssuer:     tls.issuer    ?? null,
      tlsValidFrom:  tls.validFrom ?? null,
      tlsValidTo:    tls.validTo   ?? null,
      links: (data?.data?.links ?? []).slice(0, 15).map((l: any) => ({ href: l.href, text: l.text })),
    };
  } catch {
    return null;
  }
}

// ─── VirusTotal: IP Address Report ───────────────────────────────────────────
export interface VTIpResult {
  malicious:       number;
  suspicious:      number;
  clean:           number;
  undetected:      number;
  total:           number;
  score:           number;
  label:           'MALICIOUS' | 'SUSPICIOUS' | 'CLEAN';
  country?:        string;
  asOwner?:        string;
  asn?:            number;
  network?:        string;
  reputation?:     number;
  communityVotes?: { harmless: number; malicious: number };
  tags?:           string[];
  vtUrl:           string;
  notFound?:       boolean;
  detections?:     VTDetection[];
  relations?:      VTRelation[];
  comments?:       VTComment[];
  resolutions?:    VTResolution[];
}

export async function vtIpReport(ip: string): Promise<VTIpResult | null> {
  if (!VT_API_KEY) { console.warn('[VT] VT_API_KEY missing'); return null; }
  try {
    const res = await fetch(`https://www.virustotal.com/api/v3/ip_addresses/${ip}`, {
      headers: { 'x-apikey': VT_API_KEY },
      signal: withTimeout(15000),
    });
    if (res.status === 404) {
      return { notFound: true, malicious: 0, suspicious: 0, clean: 0, undetected: 0, total: 0, score: 0, label: 'CLEAN', vtUrl: `https://www.virustotal.com/gui/ip-address/${ip}` };
    }
    if (!res.ok) { console.error('[VT] IP report error:', res.status); return null; }

    const data  = await res.json();
    const attrs = data?.data?.attributes ?? {};
    const stats = attrs.last_analysis_stats ?? {};
    const results = attrs.last_analysis_results ?? {};

    const malicious  = stats.malicious  ?? 0;
    const suspicious = stats.suspicious ?? 0;
    const harmless   = stats.harmless   ?? 0;
    const undetected = stats.undetected ?? 0;
    const total      = malicious + suspicious + harmless + undetected + (stats.timeout ?? 0);

    const detections: VTDetection[] = Object.values(results)
      .filter((r: any) => r.category === 'malicious' || r.category === 'suspicious')
      .map((r: any) => ({ engine: r.engine_name, category: r.category, result: r.result || r.category }));

    let score = 0;
    if (malicious >= 10)      score = Math.min(100, 90 + Math.floor(malicious / 5));
    else if (malicious >= 5)  score = Math.min(100, 80 + malicious);
    else if (malicious >= 3)  score = 75;
    else if (malicious === 2) score = 65;
    else if (malicious === 1) score = 50;
    else if (suspicious >= 5) score = 45;
    else if (suspicious >= 2) score = 30;
    else if (suspicious >= 1) score = 15;
    else if (total > 0)       score = 5;

    const label: VTIpResult['label'] =
      malicious >= 3 ? 'MALICIOUS' :
      (malicious >= 1 || suspicious >= 5) ? 'SUSPICIOUS' : 'CLEAN';

    const communityVotes = attrs.total_votes
      ? { harmless: attrs.total_votes.harmless ?? 0, malicious: attrs.total_votes.malicious ?? 0 }
      : undefined;

    return {
      malicious, suspicious, clean: harmless, undetected, total,
      score, label, detections, communityVotes,
      country:    attrs.country    ?? undefined,
      asOwner:    attrs.as_owner   ?? undefined,
      asn:        attrs.asn        ?? undefined,
      network:    attrs.network    ?? undefined,
      reputation: attrs.reputation ?? undefined,
      tags:       Array.isArray(attrs.tags) ? attrs.tags : undefined,
      vtUrl:      `https://www.virustotal.com/gui/ip-address/${ip}`,
    };
  } catch (err) {
    console.error('[VT] IP fetch failed:', err);
    return null;
  }
}

export async function vtIpRelations(ip: string): Promise<VTRelation[]> {
  if (!VT_API_KEY) return [];
  const endpoints = [
    { key: 'communicating_files', label: 'Communicating Files' },
    { key: 'downloaded_files',    label: 'Downloaded Files' },
    { key: 'referrer_files',      label: 'Referrer Files' },
    { key: 'resolutions',         label: 'Hostname Resolutions' },
  ];
  const results: VTRelation[] = [];
  await Promise.all(endpoints.map(async ({ key, label }) => {
    try {
      const res = await fetch(
        `https://www.virustotal.com/api/v3/ip_addresses/${ip}/${key}?limit=10`,
        { headers: { 'x-apikey': VT_API_KEY }, signal: withTimeout(10000) }
      );
      if (!res.ok) return;
      const data = await res.json();
      if (!Array.isArray(data.data) || data.data.length === 0) return;
      const items: VTRelationItem[] = data.data.map((item: any) => {
        const attrs = item.attributes ?? {};
        const stats = attrs.last_analysis_stats ?? {};
        return {
          id:         item.id ?? '',
          name:       attrs.meaningful_name ?? attrs.name ?? attrs.host_name ?? item.id,
          malicious:  stats.malicious  ?? 0,
          suspicious: stats.suspicious ?? 0,
          total:      Object.values(stats).reduce((a: any, b: any) => a + b, 0) as number,
          tags:       Array.isArray(attrs.tags) ? attrs.tags : [],
        };
      });
      if (items.length > 0) results.push({ type: key, label, items });
    } catch { /* skip */ }
  }));
  return results;
}

export async function vtIpComments(ip: string): Promise<VTComment[]> {
  return vtComments(`https://www.virustotal.com/api/v3/ip_addresses/${ip}/comments?limit=10`);
}

// ─── OTX: IP lookup ──────────────────────────────────────────────────────────
export async function otxIpReport(ip: string): Promise<OTXResult | null> {
  if (!OTX_API_KEY) return null;
  try {
    const res = await fetch(`https://otx.alienvault.com/api/v1/indicators/IPv4/${ip}/general`, {
      headers: { 'X-OTX-API-KEY': OTX_API_KEY },
      signal: withTimeout(12000),
    });
    if (res.status === 404) return { notFound: true, pulseCount: 0, otxUrl: `https://otx.alienvault.com/indicator/ip/${ip}` };
    if (!res.ok) return null;
    const data = await res.json();
    return { pulseCount: data?.pulse_info?.count ?? 0, otxUrl: `https://otx.alienvault.com/indicator/ip/${ip}` };
  } catch { return null; }
}

// ─── Shodan InternetDB: IP lookup ────────────────────────────────────────────
export interface ShodanResult {
  ip:        string;
  ports:     number[];
  cpes:      string[];
  hostnames: string[];
  tags:      string[];
  vulns:     string[];
  notFound?: boolean;
}

export async function shodanInternetDbReport(ip: string): Promise<ShodanResult | null> {
  try {
    const res = await fetch(`https://internetdb.shodan.io/${ip}`, {
      signal: withTimeout(10000),
    });
    if (res.status === 404) return { notFound: true, ip, ports: [], cpes: [], hostnames: [], tags: [], vulns: [] };
    if (!res.ok) return null;
    return await res.json();
  } catch {
    return null;
  }
}

// ─── VirusTotal: WHOIS data for domains ──────────────────────────────────────
export interface WHOISResult {
  registrar?:    string;
  creationDate?: string;
  expiryDate?:   string;
  updatedDate?:  string;
  nameServers?:  string[];
  registrant?:   string;
  rawText?:      string;
}

export async function vtDomainWhois(domain: string): Promise<WHOISResult | null> {
  if (!VT_API_KEY) return null;
  try {
    const res = await fetch(`https://www.virustotal.com/api/v3/domains/${domain}`, {
      headers: { 'x-apikey': VT_API_KEY },
      signal: withTimeout(12000),
    });
    if (!res.ok) return null;
    const data  = await res.json();
    const attrs = data?.data?.attributes ?? {};
    const whois = attrs.whois ?? '';

    // Parse key fields from raw WHOIS text
    const get = (label: string) => {
      const match = whois.match(new RegExp(`${label}[:\\s]+(.+)`, 'i'));
      return match?.[1]?.trim() ?? undefined;
    };

    const nameServers = [...whois.matchAll(/Name Server[:\\s]+(.+)/gi)].map(m => m[1].trim().toLowerCase());

    return {
      registrar:    get('Registrar'),
      creationDate: get('Creation Date') ?? get('Created On') ?? get('Registered'),
      expiryDate:   get('Expir(?:y|ation) Date') ?? get('Registry Expiry Date'),
      updatedDate:  get('Updated Date') ?? get('Last Modified'),
      nameServers:  nameServers.length > 0 ? nameServers : undefined,
      registrant:   get('Registrant Organization') ?? get('Registrant Name'),
      rawText:      whois.slice(0, 1200) || undefined,
    };
  } catch { return null; }
}
