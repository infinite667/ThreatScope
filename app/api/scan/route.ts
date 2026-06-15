import { NextRequest, NextResponse } from 'next/server';
import crypto from 'crypto';
import { prisma } from '@/lib/prisma';
import { sendGuestScanEmail } from '@/lib/email';
import { auth } from '@/auth';
import { checkRateLimit, getIp } from '@/lib/rateLimit';
import {
  extractDomain,
  vtUrlReport, vtFileReport, vtIpReport,
  vtFileRelations, vtUrlRelations, vtIpRelations,
  vtFileComments, vtUrlComments, vtIpComments,
  vtDomainWhois,
  otxFileReport, otxDomainReport, otxIpReport,
  urlscanSubmit, vtDomainResolutions, shodanInternetDbReport,
} from '@/lib/scanners';
import dns from 'dns/promises';

async function fetchShodanForDomain(domain: string) {
  try {
    const ips = await dns.resolve4(domain);
    if (ips.length > 0) return await shodanInternetDbReport(ips[0]);
  } catch {
    return null;
  }
  return null;
}

// ── Constants ─────────────────────────────────────────────────────────────
const MAX_FILE_BYTES = 50 * 1024 * 1024; // 50 MB hard limit

// Rate limits: [maxRequests, windowMs]
const RATE_GUEST      = [5,  60 * 60 * 1000] as const; // 5/hour for guests
const RATE_AUTHED     = [30, 60 * 60 * 1000] as const; // 30/hour for logged-in users

// ── Helpers ──────────────────────────────────────────────────────────────
function computeHashes(buffer: Buffer) {
  return {
    md5:    crypto.createHash('md5').update(buffer).digest('hex'),
    sha1:   crypto.createHash('sha1').update(buffer).digest('hex'),
    sha256: crypto.createHash('sha256').update(buffer).digest('hex'),
  };
}
function computeTextHashes(text: string) { return computeHashes(Buffer.from(text, 'utf-8')); }

function buildOsintUrls(sha256: string) {
  return {
    vtUrl:  `https://www.virustotal.com/gui/file/${sha256}`,
    otxUrl: `https://otx.alienvault.com/indicator/file/${sha256}`,
  };
}

function getMimeType(filename: string): string {
  const ext = filename.split('.').pop()?.toLowerCase() ?? '';
  const map: Record<string, string> = {
    exe: 'application/x-msdownload', dll: 'application/x-msdownload',
    zip: 'application/zip',          rar: 'application/x-rar-compressed',
    pdf: 'application/pdf',          doc: 'application/msword',
    docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    js:  'application/javascript',   sh:  'application/x-sh',
    py:  'text/x-python',            eml: 'message/rfc822',
    msg: 'application/vnd.ms-outlook',
  };
  return map[ext] ?? 'application/octet-stream';
}

function formatBytes(bytes: number) {
  if (bytes < 1024)        return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1024 / 1024).toFixed(2)} MB`;
}

function parseEmail(raw: string) {
  const lines = raw.split(/\r?\n/);
  let from = 'unknown', subject = 'unknown';
  let spf = 'none', dkim = 'none', dmarc = 'none';
  const links: string[] = [];
  for (const line of lines) {
    const lower = line.toLowerCase();
    if (lower.startsWith('from:'))    from    = line.slice(5).trim();
    if (lower.startsWith('subject:')) subject = line.slice(8).trim();
    if (lower.includes('spf=pass'))   spf   = 'pass';
    else if (lower.includes('spf=fail'))   spf   = 'fail';
    if (lower.includes('dkim=pass'))  dkim  = 'pass';
    else if (lower.includes('dkim=fail'))  dkim  = 'fail';
    if (lower.includes('dmarc=pass')) dmarc = 'pass';
    else if (lower.includes('dmarc=fail')) dmarc = 'fail';
    const urlMatches = line.match(/https?:\/\/[^\s"'<>]+/g);
    if (urlMatches) links.push(...urlMatches);
  }
  const spoofingRisk = (spf === 'fail' || dkim === 'fail' || dmarc === 'fail') ? 'High'
    : (spf === 'none' || dkim === 'none') ? 'Medium' : 'Low';
  return { from, subject, spf, dkim, dmarc, links: [...new Set(links)].slice(0, 10), spoofingRisk };
}

// Simple IPv4/IPv6 validator
function isIpAddress(value: string): boolean {
  const ipv4 = /^(\d{1,3}\.){3}\d{1,3}$/;
  const ipv6 = /^[0-9a-fA-F:]{2,39}$/;
  return ipv4.test(value) || ipv6.test(value);
}

// ── Route Handler ─────────────────────────────────────────────────────────
export async function POST(request: NextRequest) {
  try {
    const session = await auth();
    const ip      = getIp(request);

    // ── Rate limiting ──
    const [limit, windowMs] = session?.user ? RATE_AUTHED : RATE_GUEST;
    const rl = checkRateLimit(`scan:${ip}`, limit, windowMs);
    if (!rl.allowed) {
      const resetSecs = Math.ceil(rl.resetInMs / 1000);
      return NextResponse.json(
        { error: `Rate limit exceeded. Try again in ${resetSecs} seconds.` },
        {
          status: 429,
          headers: {
            'Retry-After':         String(resetSecs),
            'X-RateLimit-Limit':   String(limit),
            'X-RateLimit-Remaining': '0',
          },
        }
      );
    }

    const formData   = await request.formData();
    const type       = formData.get('type') as string;
    const guestEmail = (formData.get('guestEmail') as string)?.trim() || null;
    const timestamp  = new Date().toISOString();

    let scanPayload: any = {};
    let dbData: any = {
      type:       type.toUpperCase() as any,
      status:     'DONE',
      userId:     session?.user?.id ?? null,
      guestEmail: session?.user ? null : guestEmail,
    };

    // ── File scan ──
    if (type === 'file') {
      const file = formData.get('file') as File | null;
      if (!file) return NextResponse.json({ error: 'No file provided.' }, { status: 400 });

      // Server-side file size validation
      if (file.size > MAX_FILE_BYTES) {
        return NextResponse.json({ error: `File too large. Maximum size is ${formatBytes(MAX_FILE_BYTES)}.` }, { status: 413 });
      }

      const buffer   = Buffer.from(await file.arrayBuffer());
      const hashes   = computeHashes(buffer);
      const mimeType = getMimeType(file.name);
      const fileSize = formatBytes(buffer.length);

      const [vt, otx, relations, comments] = await Promise.all([
        vtFileReport(hashes.sha256),
        otxFileReport(hashes.sha256),
        vtFileRelations(hashes.sha256),
        vtFileComments(hashes.sha256),
      ]);

      let finalRiskScore = 0;
      let finalRiskLabel = 'CLEAN';

      if (vt && !vt.notFound) {
        finalRiskScore = vt.score;
        finalRiskLabel = vt.label;
        vt.relations = relations;
        vt.comments  = comments;
      } else if (otx && !otx.notFound && otx.pulseCount > 0) {
        finalRiskScore = Math.min(100, 35 + (otx.pulseCount * 10));
        finalRiskLabel = finalRiskScore >= 75 ? 'MALICIOUS' : 'SUSPICIOUS';
      }

      const osint = buildOsintUrls(hashes.sha256);
      scanPayload = { type: 'file', filename: file.name, fileSize, mimeType, ...hashes, riskScore: finalRiskScore, riskLabel: finalRiskLabel, vtResults: vt, otxResults: otx, ...osint, timestamp };
      dbData = { ...dbData, filename: file.name, fileSize, mimeType, ...hashes, riskScore: finalRiskScore, riskLabel: finalRiskLabel as any, analysisJson: JSON.stringify(scanPayload) };
    }

    // ── URL scan ──
    else if (type === 'url') {
      const url = (formData.get('url') as string)?.trim();
      if (!url) return NextResponse.json({ error: 'No URL provided.' }, { status: 400 });

      const domain    = extractDomain(url);
      const hashes    = computeTextHashes(url);
      const urlForVT  = url.startsWith('http') ? url : 'http://' + url;
      const vtEncoded = Buffer.from(urlForVT).toString('base64url').replace(/=+$/, '');

      const [vt, otx, urlscan, resolutions, relations, comments, whois, shodan] = await Promise.all([
        vtUrlReport(url),
        otxDomainReport(domain),
        urlscanSubmit(url),
        vtDomainResolutions(domain),
        vtUrlRelations(vtEncoded),
        vtUrlComments(vtEncoded),
        vtDomainWhois(domain),
        fetchShodanForDomain(domain),
      ]);

      if (vt) {
        vt.resolutions = resolutions;
        vt.relations   = relations;
        vt.comments    = comments;
      }

      let score = vt?.score ?? 0;
      let label = (vt?.label ?? 'CLEAN') as string;
      if (!vt && otx && !otx.notFound && otx.pulseCount > 0) {
        score = Math.min(100, 30 + otx.pulseCount * 8);
        label = score >= 70 ? 'MALICIOUS' : 'SUSPICIOUS';
      }

      const vtUrl  = `https://www.virustotal.com/gui/url/${vtEncoded}`;
      const otxUrl = `https://otx.alienvault.com/indicator/domain/${domain}`;

      scanPayload = { type: 'url', url, domain, ...hashes, riskScore: score, riskLabel: label, vtResults: vt, otxResults: otx, urlscanSubmit: urlscan, whois, shodanResults: shodan, vtUrl, otxUrl, timestamp };
      dbData = { ...dbData, url, ...hashes, riskScore: score, riskLabel: label as any, analysisJson: JSON.stringify(scanPayload) };
    }

    // ── IP scan ──
    else if (type === 'ip') {
      const ipInput = (formData.get('ip') as string)?.trim();
      if (!ipInput) return NextResponse.json({ error: 'No IP address provided.' }, { status: 400 });
      if (!isIpAddress(ipInput)) return NextResponse.json({ error: 'Invalid IP address format.' }, { status: 400 });

      const hashes = computeTextHashes(ipInput);

      const [vt, otx, relations, comments, shodan] = await Promise.all([
        vtIpReport(ipInput),
        otxIpReport(ipInput),
        vtIpRelations(ipInput),
        vtIpComments(ipInput),
        shodanInternetDbReport(ipInput),
      ]);

      if (vt) {
        vt.relations = relations;
        vt.comments  = comments;
      }

      const score = vt?.score ?? 0;
      const label = (vt?.label ?? 'CLEAN') as string;
      const vtUrl  = `https://www.virustotal.com/gui/ip-address/${ipInput}`;
      const otxUrl = `https://otx.alienvault.com/indicator/ip/${ipInput}`;

      scanPayload = { type: 'ip', ip: ipInput, ...hashes, riskScore: score, riskLabel: label, vtResults: vt, otxResults: otx, shodanResults: shodan, vtUrl, otxUrl, timestamp };
      dbData = { ...dbData, url: ipInput, ...hashes, riskScore: score, riskLabel: label as any, analysisJson: JSON.stringify(scanPayload) };
    }

    // ── Hash lookup ──
    else if (type === 'hash') {
      const hash = (formData.get('hash') as string)?.trim().toLowerCase();
      if (!hash) return NextResponse.json({ error: 'No hash provided.' }, { status: 400 });
      if (!/^[0-9a-f]{32}$|^[0-9a-f]{40}$|^[0-9a-f]{64}$/.test(hash)) {
        return NextResponse.json({ error: 'Invalid hash. Provide a valid MD5, SHA-1, or SHA-256.' }, { status: 400 });
      }

      // Always use SHA-256 for VT lookup when possible; for MD5/SHA-1 VT also accepts them
      const [vt, otx, relations, comments] = await Promise.all([
        vtFileReport(hash),
        otxFileReport(hash),
        vtFileRelations(hash),
        vtFileComments(hash),
      ]);

      if (vt) { vt.relations = relations; vt.comments = comments; }

      let score = 0, label = 'CLEAN';
      if (vt && !vt.notFound) { score = vt.score; label = vt.label; }
      else if (otx && !otx.notFound && otx.pulseCount > 0) {
        score = Math.min(100, 35 + otx.pulseCount * 10);
        label = score >= 75 ? 'MALICIOUS' : 'SUSPICIOUS';
      }

      const vtUrl  = `https://www.virustotal.com/gui/file/${hash}`;
      const otxUrl = `https://otx.alienvault.com/indicator/file/${hash}`;

      scanPayload = { type: 'hash', hash, riskScore: score, riskLabel: label, vtResults: vt, otxResults: otx, vtUrl, otxUrl, timestamp };
      dbData = { ...dbData, sha256: hash.length === 64 ? hash : null, riskScore: score, riskLabel: label as any, analysisJson: JSON.stringify(scanPayload) };
    }

    // ── Email scan ──
    else if (type === 'email') {
      const raw = (formData.get('email') as string)?.trim();
      if (!raw) return NextResponse.json({ error: 'No email content provided.' }, { status: 400 });
      const hashes        = computeTextHashes(raw);
      const emailAnalysis = parseEmail(raw);
      const osint         = buildOsintUrls(hashes.sha256);
      const spoofScore    = emailAnalysis.spoofingRisk === 'High' ? 72 : emailAnalysis.spoofingRisk === 'Medium' ? 45 : 15;
      const label         = spoofScore >= 60 ? 'MALICIOUS' : spoofScore >= 40 ? 'SUSPICIOUS' : 'CLEAN';
      scanPayload = { type: 'email', ...hashes, riskScore: spoofScore, riskLabel: label, emailAnalysis, ...osint, timestamp };
      dbData = { ...dbData, ...hashes, riskScore: spoofScore, riskLabel: label as any, analysisJson: JSON.stringify(scanPayload) };
    }

    else {
      return NextResponse.json({ error: 'Invalid scan type.' }, { status: 400 });
    }

    // ── Save to database ──
    try {
      const saved = await prisma.scan.create({ data: dbData });
      scanPayload.id = saved.id;
    } catch (dbErr) {
      console.warn('DB not connected, skipping save:', dbErr);
      scanPayload.id = crypto.randomUUID();
    }

    // ── Send guest email notification ──
    if (!session?.user && guestEmail) {
      try { await sendGuestScanEmail(guestEmail, scanPayload); }
      catch (emailErr) { console.warn('Email sending failed:', emailErr); }
    }

    return NextResponse.json(scanPayload);
  } catch (err: any) {
    console.error('Scan error:', err);
    return NextResponse.json({ error: 'Internal server error.' }, { status: 500 });
  }
}

// ── Get scan history ──────────────────────────────────────────────────────
export async function GET(request: NextRequest) {
  try {
    const session = await auth();
    if (!session?.user) return NextResponse.json({ error: 'Unauthorized.' }, { status: 401 });

    const { searchParams } = new URL(request.url);
    const isAdmin = (session.user as any).role === 'ADMIN';
    const page    = parseInt(searchParams.get('page') ?? '1');
    const limit   = 20;

    // ── Filters ──
    const filterType  = searchParams.get('type')?.toUpperCase();   // FILE | URL | EMAIL | IP
    const filterRisk  = searchParams.get('risk')?.toUpperCase();   // CLEAN | SUSPICIOUS | MALICIOUS
    const filterFrom  = searchParams.get('from');                  // ISO date string
    const filterTo    = searchParams.get('to');

    const where: any = isAdmin ? {} : { userId: session.user.id };
    if (filterType && ['FILE','URL','EMAIL','IP'].includes(filterType)) where.type = filterType;
    if (filterRisk && ['CLEAN','SUSPICIOUS','MALICIOUS'].includes(filterRisk)) where.riskLabel = filterRisk;
    if (filterFrom || filterTo) {
      where.createdAt = {};
      if (filterFrom) where.createdAt.gte = new Date(filterFrom);
      if (filterTo)   where.createdAt.lte = new Date(filterTo);
    }

    const [scans, total] = await Promise.all([
      prisma.scan.findMany({
        where,
        orderBy: { createdAt: 'desc' },
        take:    limit,
        skip:    (page - 1) * limit,
        include: { user: { select: { name: true, email: true } } },
      }),
      prisma.scan.count({ where }),
    ]);

    return NextResponse.json({ scans, total, page, limit });
  } catch (err: any) {
    console.error('History error:', err);
    return NextResponse.json({ error: 'Internal server error.' }, { status: 500 });
  }
}
