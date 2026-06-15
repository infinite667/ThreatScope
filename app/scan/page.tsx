'use client';
import { useState, useRef, useCallback, useEffect } from 'react';
import Navbar from '@/components/Navbar';
import Link from 'next/link';
import { useSession } from 'next-auth/react';

type TabType = 'file' | 'url' | 'email' | 'ip' | 'hash';
type ScanStatus = 'idle' | 'scanning' | 'done' | 'error';
type ResultTab = 'overview' | 'detections' | 'relations' | 'community';

interface VTRelationItem { id: string; name?: string; malicious: number; suspicious: number; total: number; tags?: string[]; }
interface VTRelation     { type: string; label: string; items: VTRelationItem[]; }
interface VTComment      { id: string; date: string; author: string; text: string; votes: { positive: number; negative: number; abuse: number }; }
interface WHOISResult    { registrar?: string; creationDate?: string; expiryDate?: string; updatedDate?: string; nameServers?: string[]; registrant?: string; rawText?: string; }

interface ScanResult {
  id: string;
  type: TabType;
  filename?: string;
  url?: string;
  domain?: string;
  ip?: string;
  hash?: string;
  md5?: string; sha1?: string; sha256?: string;
  fileSize?: string;
  mimeType?: string;
  riskScore: number;
  riskLabel: string;
  vtUrl?: string;
  otxUrl?: string;
  whois?: WHOISResult;
  vtResults?: {
    malicious: number; suspicious: number; clean: number; undetected?: number; total: number;
    score: number; label: string; reputation?: number;
    communityVotes?: { harmless: number; malicious: number };
    categories?: Record<string, string>; tags?: string[];
    country?: string; asOwner?: string; asn?: number; network?: string;
    vtUrl: string; notFound?: boolean;
    detections?: { engine: string; category: string; result: string }[];
    resolutions?: any[];
    relations?: VTRelation[];
    comments?: VTComment[];
  };
  otxResults?: { pulseCount: number; otxUrl: string; notFound?: boolean; };
  shodanResults?: { ip: string; ports: number[]; cpes: string[]; hostnames: string[]; tags: string[]; vulns: string[]; notFound?: boolean; };
  urlscanSubmit?: { uuid: string; reportUrl: string; screenshotUrl: string; };
  emailAnalysis?: { from: string; subject: string; spf: string; dkim: string; dmarc: string; links: string[]; spoofingRisk: string; };
  timestamp: string;
}
const DISPOSABLE_DOMAINS = [
  'mailinator.com', '10minutemail.com', 'guerrillamail.com', 'temp-mail.org', 
  'yopmail.com', 'throwawaymail.com', 'tempmail.com', 'dispostable.com',
  'getairmail.com', 'sharklasers.com', 'maildrop.cc'
];

function isValidGuestEmail(email: string) {
  if (!email) return false;
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return false;
  const domain = email.split('@')[1]?.toLowerCase();
  if (DISPOSABLE_DOMAINS.includes(domain)) return false;
  return true;
}


// ── Helpers ───────────────────────────────────────────────────────────────────
function RiskBadge({ score, label }: { score: number; label: string }) {
  const l   = label?.toUpperCase();
  const cls = l === 'MALICIOUS' ? 'badge-danger' : l === 'SUSPICIOUS' ? 'badge-warning' : l === 'CLEAN' ? 'badge-success' : 'badge-muted';
  const emoji = l === 'MALICIOUS' ? '🔴' : l === 'SUSPICIOUS' ? '🟡' : l === 'CLEAN' ? '🟢' : '⚪';
  return <span className={`badge ${cls}`}>{emoji} {label}</span>;
}

function RiskMeter({ score }: { score: number }) {
  const color = score >= 75 ? 'var(--danger)' : score >= 40 ? 'var(--warning)' : 'var(--success)';
  const label = score >= 75 ? 'High Risk' : score >= 40 ? 'Moderate Risk' : 'Low Risk';
  return (
    <div style={{ textAlign: 'center' }}>
      <div style={{ position: 'relative', width: 120, height: 120, margin: '0 auto 12px' }}>
        <svg width="120" height="120" viewBox="0 0 120 120">
          <circle cx="60" cy="60" r="52" fill="none" stroke="rgba(255,255,255,0.08)" strokeWidth="10" />
          <circle cx="60" cy="60" r="52" fill="none" stroke={color} strokeWidth="10"
            strokeDasharray={`${(score / 100) * 326} 326`} strokeLinecap="round" strokeDashoffset="81.5"
            style={{ transition: 'stroke-dasharray 1s ease', filter: `drop-shadow(0 0 8px ${color})` }} />
        </svg>
        <div style={{ position: 'absolute', inset: 0, display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center' }}>
          <span style={{ fontSize: '1.8rem', fontWeight: 900, color }}>{score}</span>
          <span style={{ fontSize: '0.65rem', color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: '0.05em' }}>/ 100</span>
        </div>
      </div>
      <div style={{ fontSize: '0.85rem', fontWeight: 600, color }}>{label}</div>
    </div>
  );
}

// ── Threat category badges ────────────────────────────────────────────────────
const THREAT_COLORS: Record<string, { bg: string; color: string; border: string }> = {
  malware:     { bg: 'rgba(255,71,87,0.12)',    color: '#ff4757', border: 'rgba(255,71,87,0.3)' },
  phishing:    { bg: 'rgba(255,165,2,0.12)',    color: '#ffa502', border: 'rgba(255,165,2,0.3)' },
  ransomware:  { bg: 'rgba(168,85,247,0.12)',   color: '#a855f7', border: 'rgba(168,85,247,0.3)' },
  trojan:      { bg: 'rgba(255,71,87,0.10)',    color: '#ff6b6b', border: 'rgba(255,71,87,0.25)' },
  spyware:     { bg: 'rgba(255,165,2,0.10)',    color: '#ffbe76', border: 'rgba(255,165,2,0.25)' },
  adware:      { bg: 'rgba(255,255,255,0.06)',  color: '#a0aec0', border: 'rgba(255,255,255,0.15)' },
  spam:        { bg: 'rgba(255,165,2,0.08)',    color: '#ffa502', border: 'rgba(255,165,2,0.2)' },
  botnet:      { bg: 'rgba(255,71,87,0.08)',    color: '#ff4757', border: 'rgba(255,71,87,0.2)' },
};

function ThreatBadges({ tags, categories }: { tags?: string[]; categories?: Record<string, string> }) {
  const allTags = new Set<string>();
  (tags ?? []).forEach(t => allTags.add(t.toLowerCase()));
  Object.values(categories ?? {}).forEach(v => allTags.add(v.toLowerCase()));
  if (allTags.size === 0) return null;

  const threats = [...allTags].filter(t => Object.keys(THREAT_COLORS).some(k => t.includes(k)));
  if (threats.length === 0) return (
    <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
      {[...allTags].slice(0, 5).map((t, i) => (
        <span key={i} style={{ fontSize: '0.76rem', background: 'rgba(138,180,248,0.1)', color: '#8ab4f8', padding: '3px 10px', borderRadius: 20, border: '1px solid rgba(138,180,248,0.2)' }}>{t}</span>
      ))}
    </div>
  );

  return (
    <div>
      <div style={{ fontSize: '0.72rem', color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: '0.06em', marginBottom: 8 }}>⚠️ Threat Categories</div>
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
        {threats.map((t, i) => {
          const style = Object.entries(THREAT_COLORS).find(([k]) => t.includes(k))?.[1] ?? THREAT_COLORS.adware;
          return <span key={i} style={{ fontSize: '0.8rem', fontWeight: 700, background: style.bg, color: style.color, border: `1px solid ${style.border}`, padding: '4px 12px', borderRadius: 20, textTransform: 'capitalize' }}>{t}</span>;
        })}
      </div>
    </div>
  );
}

// ── Relations panel ───────────────────────────────────────────────────────────
function RelationsPanel({ relations }: { relations: VTRelation[] }) {
  const [openGroup, setOpenGroup] = useState<string | null>(relations[0]?.type ?? null);
  if (relations.length === 0) return (
    <div style={{ textAlign: 'center', padding: '32px 0', color: 'var(--text-muted)', fontSize: '0.9rem' }}>🔗 No relation data available.</div>
  );
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      {relations.map(rel => (
        <div key={rel.type} style={{ border: '1px solid rgba(255,255,255,0.08)', borderRadius: 8, overflow: 'hidden' }}>
          <button onClick={() => setOpenGroup(openGroup === rel.type ? null : rel.type)}
            style={{ width: '100%', display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '10px 14px', background: 'rgba(255,255,255,0.03)', border: 'none', cursor: 'pointer', color: 'inherit' }}>
            <span style={{ fontWeight: 600, fontSize: '0.88rem' }}>{rel.label}</span>
            <span style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <span className="badge badge-muted">{rel.items.length}</span>
              <span style={{ opacity: 0.5, fontSize: '0.75rem' }}>{openGroup === rel.type ? '▲' : '▼'}</span>
            </span>
          </button>
          {openGroup === rel.type && (
            <div style={{ padding: '0 14px 12px' }}>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 6, marginTop: 10 }}>
                {rel.items.map((item, i) => (
                  <div key={i} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '7px 10px', borderRadius: 6, fontSize: '0.8rem', background: item.malicious > 0 ? 'rgba(255,71,87,0.06)' : 'rgba(255,255,255,0.03)', border: `1px solid ${item.malicious > 0 ? 'rgba(255,71,87,0.15)' : 'rgba(255,255,255,0.06)'}` }}>
                    <code style={{ fontFamily: 'JetBrains Mono, monospace', fontSize: '0.78rem', wordBreak: 'break-all', flex: 1, paddingRight: 10 }}>{item.name || item.id}</code>
                    <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexShrink: 0 }}>
                      {item.malicious > 0 ? <span style={{ color: '#ff4757', fontWeight: 700, fontSize: '0.75rem' }}>{item.malicious}/{item.total} ⚠️</span>
                        : item.total > 0 ? <span style={{ color: 'var(--text-muted)', fontSize: '0.75rem' }}>0/{item.total} ✅</span> : null}
                      {item.tags?.slice(0, 2).map((t, ti) => (
                        <span key={ti} style={{ fontSize: '0.68rem', background: 'rgba(255,255,255,0.07)', padding: '2px 6px', borderRadius: 10 }}>{t}</span>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      ))}
    </div>
  );
}

// ── Community panel ───────────────────────────────────────────────────────────
function CommunityPanel({ comments, communityVotes }: { comments: VTComment[]; communityVotes?: { harmless: number; malicious: number } }) {
  return (
    <div>
      {communityVotes && (
        <div style={{ display: 'flex', gap: 12, marginBottom: 20 }}>
          <div style={{ flex: 1, textAlign: 'center', padding: '14px 10px', borderRadius: 8, background: 'rgba(46,213,115,0.08)', border: '1px solid rgba(46,213,115,0.2)' }}>
            <div style={{ fontSize: '1.5rem', fontWeight: 900, color: '#2ed573' }}>{communityVotes.harmless}</div>
            <div style={{ fontSize: '0.7rem', textTransform: 'uppercase', letterSpacing: '0.06em', color: '#2ed573', marginTop: 2 }}>Harmless Votes</div>
          </div>
          <div style={{ flex: 1, textAlign: 'center', padding: '14px 10px', borderRadius: 8, background: 'rgba(255,71,87,0.08)', border: '1px solid rgba(255,71,87,0.2)' }}>
            <div style={{ fontSize: '1.5rem', fontWeight: 900, color: '#ff4757' }}>{communityVotes.malicious}</div>
            <div style={{ fontSize: '0.7rem', textTransform: 'uppercase', letterSpacing: '0.06em', color: '#ff4757', marginTop: 2 }}>Malicious Votes</div>
          </div>
        </div>
      )}
      {comments.length === 0 ? (
        <div style={{ textAlign: 'center', padding: '28px 0', color: 'var(--text-muted)', fontSize: '0.9rem' }}>💬 No community comments.</div>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          {comments.map((c, i) => (
            <div key={i} style={{ padding: '12px 14px', borderRadius: 8, background: 'rgba(255,255,255,0.03)', border: '1px solid rgba(255,255,255,0.07)' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <span style={{ fontWeight: 600, fontSize: '0.85rem' }}>{c.author}</span>
                  {c.votes.positive > 0 && <span style={{ fontSize: '0.72rem', color: '#2ed573' }}>👍 {c.votes.positive}</span>}
                  {c.votes.negative > 0 && <span style={{ fontSize: '0.72rem', color: '#ff4757' }}>👎 {c.votes.negative}</span>}
                </div>
                <span style={{ fontSize: '0.72rem', color: 'var(--text-muted)' }}>
                  {c.date ? new Date(c.date).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' }) : ''}
                </span>
              </div>
              <p style={{ fontSize: '0.83rem', color: 'var(--text-secondary)', lineHeight: 1.55, margin: 0, whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>{c.text}</p>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

// ── WHOIS panel ───────────────────────────────────────────────────────────────
function WhoisPanel({ whois }: { whois: WHOISResult }) {
  const [showRaw, setShowRaw] = useState(false);
  const fields = [
    ['Registrar',      whois.registrar],
    ['Registrant',     whois.registrant],
    ['Created',        whois.creationDate],
    ['Expires',        whois.expiryDate],
    ['Updated',        whois.updatedDate],
    ['Name Servers',   whois.nameServers?.join(', ')],
  ].filter(([, v]) => v) as [string, string][];

  if (fields.length === 0 && !whois.rawText) return (
    <div style={{ textAlign: 'center', padding: '20px 0', color: 'var(--text-muted)', fontSize: '0.9rem' }}>No WHOIS data available.</div>
  );

  return (
    <div>
      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10, marginBottom: 16 }}>
        {fields.map(([k, v]) => (
          <div key={k} style={{ padding: '10px 14px', borderRadius: 8, background: 'rgba(255,255,255,0.03)', border: '1px solid rgba(255,255,255,0.06)' }}>
            <div style={{ fontSize: '0.68rem', color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: '0.06em', marginBottom: 4 }}>{k}</div>
            <div style={{ fontSize: '0.83rem', fontWeight: 600, wordBreak: 'break-word' }}>{v}</div>
          </div>
        ))}
      </div>
      {whois.rawText && (
        <div>
          <button onClick={() => setShowRaw(!showRaw)} className="btn btn-ghost btn-sm" style={{ marginBottom: 8 }}>
            {showRaw ? '▲ Hide' : '▼ Show'} Raw WHOIS
          </button>
          {showRaw && (
            <pre style={{ fontSize: '0.72rem', fontFamily: 'JetBrains Mono, monospace', background: 'rgba(255,255,255,0.03)', padding: 14, borderRadius: 8, overflowX: 'auto', whiteSpace: 'pre-wrap', wordBreak: 'break-word', color: 'var(--text-secondary)', maxHeight: 300, overflowY: 'auto' }}>
              {whois.rawText}
            </pre>
          )}
        </div>
      )}
    </div>
  );
}

// ── PDF Export ────────────────────────────────────────────────────────────────
function buildPdfHtml(result: ScanResult): string {
  const riskColor = result.riskLabel === 'MALICIOUS' ? '#ff4757' : result.riskLabel === 'SUSPICIOUS' ? '#ffa502' : result.riskLabel === 'CLEAN' ? '#2ed573' : '#7a8394';
  const ts = new Date(result.timestamp).toLocaleString();

  const detectionRows = result.vtResults?.detections?.map(d =>
    `<tr><td>${d.engine}</td><td><span class="badge ${d.category === 'malicious' ? 'danger' : d.category === 'suspicious' ? 'warn' : 'ok'}">${d.category}</span></td><td>${d.result}</td></tr>`
  ).join('') ?? '';

  return `<!DOCTYPE html><html><head><meta charset="utf-8"><title>ThreatScope Report — ${result.id.slice(0,8)}</title>
<style>
  @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700;800&family=JetBrains+Mono:wght@400;600&display=swap');
  *{box-sizing:border-box;margin:0;padding:0}
  body{font-family:'Inter',sans-serif;background:#fff;color:#1a202c;padding:0;font-size:13px;line-height:1.6}
  .page{max-width:780px;margin:0 auto;padding:40px 48px}
  .header{display:flex;justify-content:space-between;align-items:flex-start;padding-bottom:24px;border-bottom:2px solid #e2e8f0;margin-bottom:28px}
  .logo{font-size:1.3rem;font-weight:800;color:#0f172a;letter-spacing:-0.02em}
  .logo span{color:#00d4ff}
  .meta{text-align:right;font-size:0.78rem;color:#64748b}
  .verdict-banner{border-radius:12px;padding:20px 24px;margin-bottom:28px;display:flex;align-items:center;gap:20px}
  .score-circle{width:64px;height:64px;border-radius:50%;display:flex;align-items:center;justify-content:center;font-size:1.4rem;font-weight:800;flex-shrink:0;border:3px solid currentColor}
  .section{margin-bottom:24px}
  .section-title{font-size:0.7rem;font-weight:700;text-transform:uppercase;letter-spacing:0.1em;color:#94a3b8;margin-bottom:10px;padding-bottom:6px;border-bottom:1px solid #e2e8f0}
  .grid{display:grid;grid-template-columns:1fr 1fr;gap:12px}
  .field{background:#f8fafc;border-radius:8px;padding:10px 14px}
  .field-label{font-size:0.68rem;text-transform:uppercase;letter-spacing:0.08em;color:#94a3b8;margin-bottom:3px}
  .field-val{font-weight:600;color:#0f172a;word-break:break-all;font-size:0.85rem}
  .field-val.mono{font-family:'JetBrains Mono',monospace;font-size:0.78rem}
  table{width:100%;border-collapse:collapse;font-size:0.82rem}
  th{text-align:left;padding:8px 10px;background:#f1f5f9;font-weight:600;font-size:0.72rem;text-transform:uppercase;letter-spacing:0.06em;color:#64748b}
  td{padding:8px 10px;border-bottom:1px solid #f1f5f9;color:#374151}
  tr:last-child td{border-bottom:none}
  .badge{display:inline-block;padding:2px 8px;border-radius:20px;font-size:0.7rem;font-weight:700;text-transform:uppercase}
  .badge.danger{background:#fee2e2;color:#dc2626}
  .badge.warn{background:#fef3c7;color:#d97706}
  .badge.ok{background:#dcfce7;color:#16a34a}
  .stat-row{display:flex;gap:16px;margin-bottom:12px}
  .stat{flex:1;background:#f8fafc;border-radius:8px;padding:12px;text-align:center}
  .stat-val{font-size:1.5rem;font-weight:800}
  .stat-val.red{color:#dc2626}.stat-val.orange{color:#d97706}.stat-val.green{color:#16a34a}
  .stat-label{font-size:0.7rem;color:#94a3b8;text-transform:uppercase;letter-spacing:0.06em}
  .footer{margin-top:32px;padding-top:16px;border-top:1px solid #e2e8f0;display:flex;justify-content:space-between;align-items:center;font-size:0.72rem;color:#94a3b8}
  @media print{body{padding:0}@page{margin:20mm}}
</style></head>
<body><div class="page">
  <div class="header">
    <div>
      <div class="logo">🛡 <span>ThreatScope</span></div>
      <div style="font-size:0.75rem;color:#64748b;margin-top:4px">Threat Intelligence Report</div>
    </div>
    <div class="meta">
      <div><strong>Report ID:</strong> ${result.id.slice(0,8).toUpperCase()}</div>
      <div><strong>Generated:</strong> ${ts}</div>
      <div><strong>Scan Type:</strong> ${result.type.toUpperCase()}</div>
    </div>
  </div>

  <div class="verdict-banner" style="background:${riskColor}15;border:1.5px solid ${riskColor}40">
    <div class="score-circle" style="color:${riskColor};background:${riskColor}15">${result.riskScore}</div>
    <div>
      <div style="font-size:1.3rem;font-weight:800;color:${riskColor}">${result.riskLabel}</div>
      <div style="font-size:0.85rem;color:#475569;margin-top:2px">Risk score: ${result.riskScore}/100 · Scanned ${ts}</div>
    </div>
  </div>

  <div class="section">
    <div class="section-title">Indicator Details</div>
    <div class="grid">
      ${result.filename ? `<div class="field"><div class="field-label">Filename</div><div class="field-val">${result.filename}</div></div>` : ''}
      ${result.url      ? `<div class="field" style="grid-column:1/-1"><div class="field-label">URL</div><div class="field-val mono">${result.url}</div></div>` : ''}
      ${result.ip       ? `<div class="field"><div class="field-label">IP Address</div><div class="field-val mono">${result.ip}</div></div>` : ''}
      ${result.hash     ? `<div class="field" style="grid-column:1/-1"><div class="field-label">Hash</div><div class="field-val mono">${result.hash}</div></div>` : ''}
      ${result.md5      ? `<div class="field" style="grid-column:1/-1"><div class="field-label">MD5</div><div class="field-val mono">${result.md5}</div></div>` : ''}
      ${result.sha1     ? `<div class="field" style="grid-column:1/-1"><div class="field-label">SHA-1</div><div class="field-val mono">${result.sha1}</div></div>` : ''}
      ${result.sha256   ? `<div class="field" style="grid-column:1/-1"><div class="field-label">SHA-256</div><div class="field-val mono">${result.sha256}</div></div>` : ''}
      ${result.fileSize ? `<div class="field"><div class="field-label">File Size</div><div class="field-val">${result.fileSize}</div></div>` : ''}
      ${result.mimeType ? `<div class="field"><div class="field-label">MIME Type</div><div class="field-val mono">${result.mimeType}</div></div>` : ''}
    </div>
  </div>

  ${result.vtResults && !result.vtResults.notFound ? `
  <div class="section">
    <div class="section-title">VirusTotal Analysis</div>
    <div class="stat-row">
      <div class="stat"><div class="stat-val red">${result.vtResults.malicious}</div><div class="stat-label">Malicious</div></div>
      <div class="stat"><div class="stat-val orange">${result.vtResults.suspicious}</div><div class="stat-label">Suspicious</div></div>
      <div class="stat"><div class="stat-val green">${result.vtResults.clean}</div><div class="stat-label">Harmless</div></div>
      <div class="stat"><div class="stat-val" style="color:#475569">${result.vtResults.total}</div><div class="stat-label">Total Engines</div></div>
    </div>
    ${detectionRows ? `
    <table>
      <thead><tr><th>Engine</th><th>Category</th><th>Detection</th></tr></thead>
      <tbody>${detectionRows}</tbody>
    </table>` : ''}
  </div>` : ''}

  ${result.otxResults ? `
  <div class="section">
    <div class="section-title">AlienVault OTX</div>
    <div class="grid">
      <div class="field"><div class="field-label">Threat Pulses</div><div class="field-val">${result.otxResults.pulseCount}</div></div>
    </div>
  </div>` : ''}

  ${result.whois ? `
  <div class="section">
    <div class="section-title">WHOIS Data</div>
    <div class="grid">
      ${result.whois.registrar    ? `<div class="field"><div class="field-label">Registrar</div><div class="field-val">${result.whois.registrar}</div></div>` : ''}
      ${result.whois.creationDate ? `<div class="field"><div class="field-label">Created</div><div class="field-val">${result.whois.creationDate}</div></div>` : ''}
      ${result.whois.expiryDate   ? `<div class="field"><div class="field-label">Expires</div><div class="field-val">${result.whois.expiryDate}</div></div>` : ''}
      ${result.whois.updatedDate  ? `<div class="field"><div class="field-label">Last Updated</div><div class="field-val">${result.whois.updatedDate}</div></div>` : ''}
    </div>
  </div>` : ''}

  ${result.emailAnalysis ? `
  <div class="section">
    <div class="section-title">Email Analysis</div>
    <div class="grid">
      <div class="field"><div class="field-label">From</div><div class="field-val">${result.emailAnalysis.from}</div></div>
      <div class="field"><div class="field-label">Subject</div><div class="field-val">${result.emailAnalysis.subject}</div></div>
      <div class="field"><div class="field-label">SPF</div><div class="field-val">${result.emailAnalysis.spf}</div></div>
      <div class="field"><div class="field-label">DKIM</div><div class="field-val">${result.emailAnalysis.dkim}</div></div>
      <div class="field"><div class="field-label">DMARC</div><div class="field-val">${result.emailAnalysis.dmarc}</div></div>
      <div class="field"><div class="field-label">Spoofing Risk</div><div class="field-val">${result.emailAnalysis.spoofingRisk}</div></div>
    </div>
  </div>` : ''}

  <div class="footer">
    <div>Generated by ThreatScope · threatscope.io</div>
    <div>Report ID: ${result.id}</div>
  </div>
</div>
<script>window.onload=()=>{window.print();}</script>
</body></html>`;
}

function exportToPdf(result: ScanResult) {
  const html = buildPdfHtml(result);
  const blob = new Blob([html], { type: 'text/html;charset=utf-8' });
  const url  = URL.createObjectURL(blob);
  const win  = window.open(url, '_blank');
  if (!win) {
    // Fallback: direct download
    const a    = document.createElement('a');
    a.href     = url;
    a.download = `threatscope-${result.id.slice(0, 8)}.html`;
    a.click();
  }
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}

// ── Copy share link ───────────────────────────────────────────────────────────
function copyShareLink(id: string, setCopied: (v: boolean) => void) {
  const url = `${window.location.origin}/scan/share?id=${id}`;
  navigator.clipboard.writeText(url).then(() => {
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  });
}

// ── Main Page ─────────────────────────────────────────────────────────────────
export default function ScanPage() {
  const [activeTab,    setActiveTab]    = useState<TabType>('file');
  const [status,       setStatus]       = useState<ScanStatus>('idle');
  const [result,       setResult]       = useState<ScanResult | null>(null);
  const [urlscanResult,setUrlscanResult]= useState<any | null>(null);
  const [urlscanStatus,setUrlscanStatus]= useState<'idle' | 'polling' | 'done'>('idle');
  const [error,        setError]        = useState('');
  const [dragging,     setDragging]     = useState(false);
  const [guestEmail,   setGuestEmail]   = useState('');
  const [urlInput,     setUrlInput]     = useState('');
  const [ipInput,      setIpInput]      = useState('');
  const [hashInput,    setHashInput]    = useState('');
  const [emailInput,   setEmailInput]   = useState('');
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [resultTab,    setResultTab]    = useState<ResultTab>('overview');
  const [linkCopied,   setLinkCopied]   = useState(false);
  const [theme,        setTheme]        = useState<'dark' | 'light'>('dark');
  const { data: session } = useSession();
  const isGuest  = !session?.user;
  const fileInputRef = useRef<HTMLInputElement>(null);

  // ── Theme ──
  useEffect(() => {
    const saved = localStorage.getItem('ts-theme') as 'dark' | 'light' | null;
    if (saved) setTheme(saved);
  }, []);

  useEffect(() => {
    localStorage.setItem('ts-theme', theme);
    document.documentElement.setAttribute('data-theme', theme);
  }, [theme]);

  // ── URLScan polling ──
  useEffect(() => {
    let interval: any;
    if (result?.urlscanSubmit?.uuid && urlscanStatus !== 'done') {
      setUrlscanStatus('polling');
      interval = setInterval(async () => {
        try {
          const res = await fetch(`/api/scan/urlscan?uuid=${result.urlscanSubmit!.uuid}`);
          if (res.status === 202) return;
          const data = await res.json();
          if (data.status === 'done') { setUrlscanResult(data.result); setUrlscanStatus('done'); clearInterval(interval); }
        } catch {}
      }, 5000);
    }
    return () => clearInterval(interval);
  }, [result?.urlscanSubmit?.uuid, urlscanStatus]);

  const handleDrop = useCallback((e: React.DragEvent) => {
    e.preventDefault(); setDragging(false);
    const file = e.dataTransfer.files[0];
    if (file) setSelectedFile(file);
  }, []);

  const handleSubmit = async () => {
    setError(''); setResult(null); setUrlscanResult(null); setUrlscanStatus('idle'); setResultTab('overview'); setStatus('scanning');
    try {
      const formData = new FormData();
      formData.append('type', activeTab);
      if (activeTab === 'file'  && selectedFile) formData.append('file', selectedFile);
      if (activeTab === 'url')  formData.append('url', urlInput);
      if (activeTab === 'ip')   formData.append('ip', ipInput);
      if (activeTab === 'hash') formData.append('hash', hashInput);
      if (activeTab === 'email') formData.append('email', emailInput);
      if (isGuest && guestEmail) formData.append('guestEmail', guestEmail);

      const res  = await fetch('/api/scan', { method: 'POST', body: formData });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Scan failed');
      setResult(data); setStatus('done');
    } catch (e: any) { setError(e.message); setStatus('error'); }
  };

  const canSubmit = () => {
    if (status === 'scanning') return false;
    if (activeTab === 'file')  return !!selectedFile;
    if (activeTab === 'url')   return urlInput.trim().length > 0;
    if (activeTab === 'ip')    return ipInput.trim().length > 0;
    if (activeTab === 'hash')  return hashInput.trim().length > 0;
    if (activeTab === 'email') return emailInput.trim().length > 0;
    return false;
  };

  const hasRelations    = (result?.vtResults?.relations  ?? []).length > 0;
  const hasComments     = (result?.vtResults?.comments   ?? []).length > 0;
  const hasCommunityVotes = !!result?.vtResults?.communityVotes;
  const showRelationsTab  = hasRelations;
  const showCommunityTab  = hasComments || hasCommunityVotes;

  // ── Tab labels ──
  const inputTabs: [TabType, string, string][] = [
    ['file',  '📁', 'File'],
    ['url',   '🌐', 'URL'],
    ['ip',    '🖥', 'IP Address'],
    ['hash',  '#',  'Hash Lookup'],
    ['email', '📧', 'Email'],
  ];

  return (
    <div>
      <Navbar />
      <div className="page-wrap">
        <div className="container-sm" style={{ paddingTop: 60, paddingBottom: 80 }}>

          {/* Header with theme toggle */}
          <div style={{ textAlign: 'center', marginBottom: 40, position: 'relative' }}>
            <div className="hero-eyebrow" style={{ margin: '0 auto 16px' }}>
              <span>🔍</span> Submit for Analysis
            </div>
            <h1 style={{ fontSize: '2rem', marginBottom: 10 }}>New Scan</h1>
            <p>Upload a file, enter a URL, IP, hash, or paste an email for comprehensive threat analysis.</p>
          </div>

          {/* Input tabs */}
          <div className="tabs" style={{ marginBottom: 28, flexWrap: 'wrap' }}>
            {inputTabs.map(([id, icon, label]) => (
              <button key={id} className={`tab ${activeTab === id ? 'active' : ''}`}
                onClick={() => { setActiveTab(id); setResult(null); setError(''); setStatus('idle'); }}>
                {icon} {label}
              </button>
            ))}
          </div>

          {/* Input area */}
          <div className="card" style={{ marginBottom: 20 }}>
            {activeTab === 'file' && (
              <div
                id="file-drop-zone"
                className={`upload-zone ${dragging ? 'dragging' : ''}`}
                onClick={() => fileInputRef.current?.click()}
                onDragOver={(e) => { e.preventDefault(); setDragging(true); }}
                onDragLeave={() => setDragging(false)}
                onDrop={handleDrop}
              >
                {selectedFile ? (
                  <><div className="upload-zone-icon">📄</div><div className="upload-zone-title">{selectedFile.name}</div><div className="upload-zone-sub">{(selectedFile.size / 1024).toFixed(1)} KB · Click to change</div></>
                ) : (
                  <><div className="upload-zone-icon">📤</div><div className="upload-zone-title">Drop file here or click to browse</div><div className="upload-zone-sub">PDF, EXE, ZIP, DOC, DLL, EML, MSG · Max 50MB</div></>
                )}
                <input ref={fileInputRef} type="file" style={{ display: 'none' }} onChange={(e) => e.target.files?.[0] && setSelectedFile(e.target.files[0])} />
              </div>
            )}

            {activeTab === 'url' && (
              <div className="form-group">
                <label className="form-label">Suspicious URL</label>
                <input className="input" placeholder="https://example-malicious-site.com/payload.exe" value={urlInput} onChange={(e) => setUrlInput(e.target.value)} />
                <span className="form-hint">Enter the full URL including protocol</span>
              </div>
            )}

            {activeTab === 'ip' && (
              <div className="form-group">
                <label className="form-label">IP Address</label>
                <input className="input" placeholder="e.g. 185.220.101.47 or 2a06:98c1:3120::3" value={ipInput} onChange={(e) => setIpInput(e.target.value)} />
                <span className="form-hint">IPv4 or IPv6 address to look up across VT, OTX and more</span>
              </div>
            )}

            {activeTab === 'hash' && (
              <div className="form-group">
                <label className="form-label">File Hash</label>
                <input className="input" placeholder="MD5, SHA-1, or SHA-256 hash" value={hashInput} onChange={(e) => setHashInput(e.target.value)} style={{ fontFamily: 'JetBrains Mono, monospace', fontSize: '0.88rem' }} />
                <span className="form-hint">Paste any known hash to check it against threat intelligence without uploading the file</span>
              </div>
            )}

            {activeTab === 'email' && (
              <div className="form-group">
                <label className="form-label">Raw Email Content</label>
                <textarea className="textarea" style={{ minHeight: 200, fontFamily: 'JetBrains Mono, monospace', fontSize: '0.82rem' }}
                  placeholder={"Received: from mail.example.com...\nFrom: sender@example.com\nSubject: Urgent: Update your password\n\n[Paste full raw email here]"}
                  value={emailInput} onChange={(e) => setEmailInput(e.target.value)} />
                <span className="form-hint">Paste the complete raw email source including all headers.</span>
              </div>
            )}
          </div>

          {/* Guest prompt */}
          {isGuest && (
            <div className="card card-sm" style={{ marginBottom: 20, border: '1px solid rgba(255,165,2,0.25)', background: 'rgba(255,165,2,0.04)' }}>
              <div className="flex gap-12" style={{ alignItems: 'flex-start' }}>
                <span style={{ fontSize: '1.3rem' }}>📬</span>
                <div style={{ flex: 1 }}>
                  <div style={{ fontWeight: 700, marginBottom: 4, fontSize: '0.9rem' }}>Guest Submission</div>
                  <p style={{ fontSize: '0.82rem', marginBottom: 12 }}>Enter your email to receive scan results. <Link href="/auth/register">Create a free account</Link> for a full dashboard.</p>
                  <input type="email" className="input" placeholder="your@email.com" value={guestEmail} onChange={(e) => setGuestEmail(e.target.value)} style={{ maxWidth: 360, borderColor: guestEmail && !isValidGuestEmail(guestEmail) ? 'var(--danger)' : undefined }} />
                  {guestEmail && !isValidGuestEmail(guestEmail) && (
                    <div style={{ color: 'var(--danger)', fontSize: '0.75rem', marginTop: 6, fontWeight: 600 }}>
                      Please enter a valid, non-disposable email address.
                    </div>
                  )}
                </div>
              </div>
            </div>
          )}

          {/* Submit */}
          <button className="btn btn-primary" style={{ width: '100%', justifyContent: 'center', padding: '16px' }}
            onClick={handleSubmit} disabled={!canSubmit() || (isGuest && !isValidGuestEmail(guestEmail))}>
            {status === 'scanning' ? <><div className="spinner" /> Analyzing…</> : <>🔍 Run Analysis</>}
          </button>

          {status === 'error' && <div className="alert alert-danger" style={{ marginTop: 20 }}>⚠️ {error}</div>}

          {status === 'scanning' && (
            <div className="scan-container" style={{ marginTop: 28, padding: 24, textAlign: 'center' }}>
              <div className="scan-line" />
              <div className="animate-pulse" style={{ color: 'var(--accent)', fontWeight: 600, fontSize: '0.9rem', marginBottom: 8 }}>🔬 Running multi-engine analysis…</div>
              <p style={{ fontSize: '0.82rem' }}>Computing hashes · Querying VT, OTX · Fetching relations & community</p>
            </div>
          )}

          {/* ── Results ── */}
          {status === 'done' && result && (
            <div style={{ marginTop: 32 }}>
              <div className="divider" />

              {/* Report header + actions */}
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 24, flexWrap: 'wrap', gap: 12 }}>
                <h2 style={{ margin: 0 }}>📊 Analysis Report</h2>
                <div style={{ display: 'flex', gap: 8 }}>
                  <button className="btn btn-secondary btn-sm" onClick={() => exportToPdf(result)}>📄 Export PDF</button>
                  <button className="btn btn-secondary btn-sm" onClick={() => copyShareLink(result.id, setLinkCopied)}>
                    {linkCopied ? '✅ Copied!' : '🔗 Share'}
                  </button>
                </div>
              </div>

              {/* Risk Overview */}
              <div className="card card-glow" style={{ marginBottom: 20 }}>
                <div className="grid-2" style={{ alignItems: 'center', gap: 32 }}>
                  <div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 12, marginBottom: 12 }}>
                      <h3>Risk Assessment</h3>
                      <RiskBadge score={result.riskScore} label={result.riskLabel} />
                    </div>
                    {/* Threat category badges */}
                    {result.vtResults && !result.vtResults.notFound && (
                      <div style={{ marginBottom: 14 }}>
                        <ThreatBadges tags={result.vtResults.tags} categories={result.vtResults.categories} />
                      </div>
                    )}
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                      {result.url      && <div><span style={{ color: 'var(--text-muted)', fontSize: '0.8rem' }}>URL</span><div style={{ fontWeight: 600, wordBreak: 'break-all' }}>{result.url}</div></div>}
                      {result.domain   && <div><span style={{ color: 'var(--text-muted)', fontSize: '0.8rem' }}>DOMAIN</span><div style={{ fontWeight: 600 }}>{result.domain}</div></div>}
                      {result.ip       && <div><span style={{ color: 'var(--text-muted)', fontSize: '0.8rem' }}>IP ADDRESS</span><div style={{ fontWeight: 600 }}>{result.ip}</div></div>}
                      {result.hash     && <div><span style={{ color: 'var(--text-muted)', fontSize: '0.8rem' }}>HASH</span><code style={{ fontSize: '0.78rem', wordBreak: 'break-all' }}>{result.hash}</code></div>}
                      {result.filename && <div><span style={{ color: 'var(--text-muted)', fontSize: '0.8rem' }}>FILENAME</span><div style={{ fontWeight: 600 }}>{result.filename}</div></div>}
                      {result.mimeType && <div><span style={{ color: 'var(--text-muted)', fontSize: '0.8rem' }}>TYPE</span><div style={{ fontWeight: 600 }}>{result.mimeType}</div></div>}
                      {result.fileSize && <div><span style={{ color: 'var(--text-muted)', fontSize: '0.8rem' }}>SIZE</span><div style={{ fontWeight: 600 }}>{result.fileSize}</div></div>}
                      {result.vtResults?.country  && <div><span style={{ color: 'var(--text-muted)', fontSize: '0.8rem' }}>COUNTRY</span><div style={{ fontWeight: 600 }}>{result.vtResults.country}</div></div>}
                      {result.vtResults?.asOwner  && <div><span style={{ color: 'var(--text-muted)', fontSize: '0.8rem' }}>AS OWNER</span><div style={{ fontWeight: 600 }}>{result.vtResults.asOwner}</div></div>}
                    </div>
                  </div>
                  <RiskMeter score={result.riskScore} />
                </div>
              </div>

              {isGuest ? (
                <div className="card" style={{ marginBottom: 20, textAlign: 'center', padding: 30 }}>
                  <div style={{ fontSize: '2rem', marginBottom: 16 }}>🔒</div>
                  <h4 style={{ marginBottom: 12 }}>Detailed Report Protected</h4>
                  <p style={{ color: 'var(--text-muted)', fontSize: '0.9rem', marginBottom: 20 }}>As a guest, you only see the high-level risk score. The full threat intelligence report has been emailed to you.</p>
                  <Link href="/auth/register" className="btn btn-primary">Create a Free Account</Link>
                </div>
              ) : (
                <>
                  {/* Result sub-tabs */}
                  {result.vtResults && !result.vtResults.notFound && (
                    <div className="tabs" style={{ marginBottom: 4, flexWrap: 'wrap' }}>
                      {([
                        ['overview',   '📋', 'Overview',   undefined],
                        ['detections', '🧬', 'Detections', result.vtResults.detections?.length ?? 0],
                        ...(showRelationsTab ? [['relations', '🔗', 'Relations', (result.vtResults.relations ?? []).reduce((s: number, r: VTRelation) => s + r.items.length, 0)] as const] : []),
                        ...(showCommunityTab ? [['community', '💬', 'Community', undefined] as const] : []),
                      ] as [ResultTab, string, string, number | undefined][]).map(([id, icon, label, count]) => (
                        <button key={id} className={`tab ${resultTab === id ? 'active' : ''}`} onClick={() => setResultTab(id)}>
                          {icon} {label}
                          {count !== undefined && count > 0 && (
                            <span style={{ marginLeft: 6, fontSize: '0.7rem', background: 'rgba(255,255,255,0.12)', borderRadius: 10, padding: '1px 6px' }}>{count}</span>
                          )}
                        </button>
                      ))}
                    </div>
                  )}

                  {/* ── Overview ── */}
                  {(resultTab === 'overview' || !result.vtResults || result.vtResults.notFound) && (
                    <>
                      {/* VT stats */}
                      {result.vtResults && (
                        <div className="card" style={{ marginBottom: 20 }}>
                          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 16 }}>
                            <h4 style={{ margin: 0 }}>🧬 VirusTotal Analysis</h4>
                            {result.vtResults.notFound
                              ? <span className="badge badge-muted">Not in Database</span>
                              : <span className="badge badge-secondary">{result.vtResults.total} Engines Scanned</span>}
                          </div>
                          {!result.vtResults.notFound && (
                            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: 10 }}>
                              {([
                                { label: 'Malicious',  val: result.vtResults.malicious,  bg: 'rgba(255,71,87,0.12)',   color: '#ff4757' },
                                { label: 'Suspicious', val: result.vtResults.suspicious, bg: 'rgba(255,165,2,0.12)',   color: '#ffa502' },
                                { label: 'Harmless',   val: result.vtResults.clean,      bg: 'rgba(46,213,115,0.12)', color: '#2ed573' },
                                { label: 'Undetected', val: result.vtResults.undetected ?? 0, bg: 'rgba(255,255,255,0.05)', color: 'var(--text-muted)' },
                              ]).map(s => (
                                <div key={s.label} style={{ textAlign: 'center', background: s.bg, borderRadius: 8, padding: '12px 6px' }}>
                                  <div style={{ fontSize: '1.6rem', fontWeight: 900, color: s.color }}>{s.val}</div>
                                  <div style={{ fontSize: '0.65rem', textTransform: 'uppercase', letterSpacing: '0.06em', color: s.color, marginTop: 2 }}>{s.label}</div>
                                </div>
                              ))}
                            </div>
                          )}
                        </div>
                      )}

                      {/* AlienVault OTX */}
                      {result.otxResults && (
                        <div className="card" style={{ marginBottom: 20 }}>
                          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 14 }}>
                            <h4 style={{ margin: 0 }}>👾 AlienVault OTX</h4>
                            <span className={`badge ${result.otxResults.pulseCount > 0 ? 'badge-danger' : result.otxResults.notFound ? 'badge-muted' : 'badge-success'}`}>
                              {result.otxResults.notFound ? 'Not Found' : `${result.otxResults.pulseCount} Pulse${result.otxResults.pulseCount !== 1 ? 's' : ''}`}
                            </span>
                          </div>
                          <div style={{ display: 'flex', gap: 16, alignItems: 'center', padding: '14px 16px', background: result.otxResults.pulseCount > 0 ? 'rgba(255,71,87,0.06)' : 'rgba(46,213,115,0.06)', borderRadius: 8, border: `1px solid ${result.otxResults.pulseCount > 0 ? 'rgba(255,71,87,0.2)' : 'rgba(46,213,115,0.2)'}` }}>
                            <div style={{ fontSize: '2rem' }}>{result.otxResults.pulseCount > 0 ? '🚨' : '✅'}</div>
                            <div>
                              <div style={{ fontWeight: 600, marginBottom: 4 }}>
                                {result.otxResults.pulseCount > 0 ? `Flagged in ${result.otxResults.pulseCount} threat pulse${result.otxResults.pulseCount !== 1 ? 's' : ''}` : 'No community threat pulses found'}
                              </div>
                              <div style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>
                                {result.otxResults.pulseCount > 0 ? 'This indicator was reported by the security community.' : 'Not reported in any public threat intelligence feeds.'}
                              </div>
                            </div>
                          </div>
                        </div>
                      )}

                      {/* Shodan InternetDB */}
                      {result.shodanResults && !result.shodanResults.notFound && (
                        <div className="card" style={{ marginBottom: 20 }}>
                          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 14 }}>
                            <h4 style={{ margin: 0 }}>👁️ Shodan InternetDB</h4>
                            <span className="badge badge-secondary">{result.shodanResults.ip}</span>
                          </div>
                          
                          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 16 }}>
                            <div>
                              <div style={{ fontSize: '0.75rem', fontWeight: 700, color: 'var(--text-muted)', textTransform: 'uppercase', marginBottom: 8 }}>Open Ports</div>
                              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                                {result.shodanResults.ports?.length > 0 ? result.shodanResults.ports.map(p => (
                                  <span key={p} className="badge badge-muted" style={{ fontFamily: 'monospace' }}>{p}</span>
                                )) : <span style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>No open ports found</span>}
                              </div>
                            </div>
                            
                            <div>
                              <div style={{ fontSize: '0.75rem', fontWeight: 700, color: 'var(--text-muted)', textTransform: 'uppercase', marginBottom: 8 }}>Tags & Hostnames</div>
                              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                                {result.shodanResults.tags?.map(t => (
                                  <span key={t} className="badge badge-success">{t}</span>
                                ))}
                                {result.shodanResults.hostnames?.map(h => (
                                  <span key={h} className="badge badge-secondary">{h}</span>
                                ))}
                                {(!result.shodanResults.tags?.length && !result.shodanResults.hostnames?.length) && (
                                  <span style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>None</span>
                                )}
                              </div>
                            </div>
                          </div>

                          {result.shodanResults.vulns?.length > 0 && (
                            <div style={{ marginTop: 16, paddingTop: 16, borderTop: '1px solid rgba(255,255,255,0.08)' }}>
                              <div style={{ fontSize: '0.75rem', fontWeight: 700, color: '#ff4757', textTransform: 'uppercase', marginBottom: 8 }}>⚠️ Known Vulnerabilities ({result.shodanResults.vulns.length})</div>
                              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                                {result.shodanResults.vulns.map(v => (
                                  <span key={v} className="badge badge-danger" style={{ fontFamily: 'monospace' }}>{v}</span>
                                ))}
                              </div>
                            </div>
                          )}
                        </div>
                      )}

                      {/* URLScan.io */}
                      {result.urlscanSubmit && (
                        <div className="card" style={{ marginBottom: 20 }}>
                          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 14 }}>
                            <h4 style={{ margin: 0 }}>🌐 URLScan.io Browser Scan</h4>
                            {urlscanStatus === 'polling' && <span className="badge badge-warning">Scanning… <div className="spinner" style={{ width: 10, height: 10, marginLeft: 6, borderWidth: 2 }} /></span>}
                            {urlscanStatus === 'done'    && <span className={`badge ${urlscanResult?.malicious ? 'badge-danger' : 'badge-success'}`}>{urlscanResult?.malicious ? 'Malicious' : 'Benign'}</span>}
                          </div>
                          {urlscanStatus === 'polling' && (
                            <div style={{ textAlign: 'center', padding: '20px 0', color: 'var(--text-muted)' }}>
                              <div className="spinner" style={{ margin: '0 auto 12px' }} />
                              <p style={{ fontSize: '0.85rem' }}>Automated browser scan running… (~30 seconds)</p>
                            </div>
                          )}
                          {urlscanStatus === 'done' && urlscanResult && (
                            <div>
                              <div style={{ display: 'flex', gap: 16, marginBottom: 16 }}>
                                <img src={urlscanResult.screenshotUrl} alt="Screenshot" style={{ width: 160, height: 110, objectFit: 'cover', borderRadius: 8, border: '1px solid rgba(255,255,255,0.1)', flexShrink: 0 }} />
                                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8, flex: 1, alignContent: 'start' }}>
                                  {([['Verdict', urlscanResult.malicious ? '⚠️ Malicious' : '✅ Benign'], ['Score', String(urlscanResult.verdictScore ?? 'N/A')], ['IP', urlscanResult.ip ?? 'N/A'], ['Country', urlscanResult.country ?? 'N/A'], ['Server', urlscanResult.server ?? 'N/A'], ['ASN', urlscanResult.asn ?? 'N/A']] as [string,string][]).map(([k,v]) => (
                                    <div key={k} style={{ fontSize: '0.8rem' }}>
                                      <span style={{ color: 'var(--text-muted)', display: 'block', fontSize: '0.7rem', textTransform: 'uppercase' }}>{k}</span>
                                      <span style={{ fontWeight: 600 }}>{v}</span>
                                    </div>
                                  ))}
                                </div>
                              </div>
                              {urlscanResult.pageTitle && <div style={{ marginBottom: 10, fontSize: '0.85rem' }}><span style={{ color: 'var(--text-muted)' }}>Page title: </span><span style={{ fontWeight: 600 }}>{urlscanResult.pageTitle}</span></div>}
                            </div>
                          )}
                        </div>
                      )}

                      {/* WHOIS */}
                      {result.whois && (result.whois.registrar || result.whois.creationDate || result.whois.rawText) && (
                        <div className="card" style={{ marginBottom: 20 }}>
                          <h4 style={{ marginBottom: 16 }}>📋 WHOIS Information</h4>
                          <WhoisPanel whois={result.whois} />
                        </div>
                      )}

                      {/* Passive DNS */}
                      {result.vtResults?.resolutions && result.vtResults.resolutions.length > 0 && (
                        <div className="card" style={{ marginBottom: 20 }}>
                          <h4 style={{ marginBottom: 16 }}>🔗 Passive DNS ({result.vtResults.resolutions.length})</h4>
                          <div className="table-wrap">
                            <table>
                              <thead><tr><th>Date</th><th>IP Detections</th><th>Resolver</th><th>IP Address</th></tr></thead>
                              <tbody>
                                {result.vtResults.resolutions.map((res: any, idx: number) => (
                                  <tr key={idx}>
                                    <td className="td-mono">{res.date ? new Date(res.date).toLocaleDateString() : 'N/A'}</td>
                                    <td style={{ color: res.detections > 0 ? 'var(--danger)' : 'var(--success)', fontWeight: 700 }}>{res.detections} / {res.total}</td>
                                    <td>{res.resolver}</td>
                                    <td className="td-mono">{res.ip}</td>
                                  </tr>
                                ))}
                              </tbody>
                            </table>
                          </div>
                        </div>
                      )}

                      {/* File Hashes */}
                      {(result.type === 'file' || result.type === 'hash') && (result.md5 || result.sha256) && (
                        <div className="card" style={{ marginBottom: 20 }}>
                          <h4 style={{ marginBottom: 16 }}>🔑 Hashes</h4>
                          <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                            {([['MD5', result.md5], ['SHA-1', result.sha1], ['SHA-256', result.sha256]] as [string, string | undefined][]).filter(([,v]) => v).map(([label, val]) => (
                              <div key={label} style={{ display: 'flex', gap: 12, alignItems: 'center', background: 'rgba(255,255,255,0.03)', borderRadius: 8, padding: '10px 14px' }}>
                                <span className="badge badge-muted" style={{ minWidth: 56, justifyContent: 'center', flexShrink: 0 }}>{label}</span>
                                <code style={{ fontFamily: 'JetBrains Mono, monospace', fontSize: '0.78rem', color: 'var(--text-secondary)', wordBreak: 'break-all', flex: 1 }}>{val}</code>
                              </div>
                            ))}
                          </div>
                        </div>
                      )}

                      {/* Email Analysis */}
                      {result.emailAnalysis && (
                        <div className="card" style={{ marginBottom: 20 }}>
                          <h4 style={{ marginBottom: 16 }}>📧 Email Header Analysis</h4>
                          <div className="grid-2" style={{ gap: 12, marginBottom: 16 }}>
                            {([['From', result.emailAnalysis.from], ['Subject', result.emailAnalysis.subject]] as [string,string][]).map(([k,v]) => (
                              <div key={k} style={{ background: 'rgba(255,255,255,0.03)', borderRadius: 8, padding: '10px 14px' }}>
                                <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)', textTransform: 'uppercase', marginBottom: 4 }}>{k}</div>
                                <div style={{ fontWeight: 600, fontSize: '0.9rem', wordBreak: 'break-all' }}>{v}</div>
                              </div>
                            ))}
                          </div>
                          <div className="grid-3" style={{ gap: 12, marginBottom: 16 }}>
                            {([['SPF', result.emailAnalysis.spf], ['DKIM', result.emailAnalysis.dkim], ['DMARC', result.emailAnalysis.dmarc]] as [string,string][]).map(([k,v]) => (
                              <div key={k} style={{ textAlign: 'center', background: 'rgba(255,255,255,0.03)', borderRadius: 8, padding: '14px' }}>
                                <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)', marginBottom: 6 }}>{k}</div>
                                <span className={`badge ${v === 'pass' ? 'badge-success' : v === 'fail' ? 'badge-danger' : 'badge-warning'}`}>{v === 'pass' ? '✓' : v === 'fail' ? '✗' : '?'} {v}</span>
                              </div>
                            ))}
                          </div>
                          <div style={{ marginBottom: 16, fontSize: '0.85rem' }}>
                            SPOOFING RISK: <span style={{ fontWeight: 700, color: result.emailAnalysis.spoofingRisk === 'High' ? 'var(--danger)' : result.emailAnalysis.spoofingRisk === 'Medium' ? 'var(--warning)' : 'var(--success)' }}>{result.emailAnalysis.spoofingRisk}</span>
                          </div>
                          {result.emailAnalysis.links.length > 0 && (
                            <div>
                              <div style={{ fontSize: '0.8rem', color: 'var(--text-muted)', marginBottom: 10 }}>EMBEDDED LINKS — click to scan instantly</div>
                              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                                {result.emailAnalysis.links.map((l, i) => (
                                  <div key={i} style={{ display: 'flex', alignItems: 'center', gap: 8, background: 'rgba(255,255,255,0.03)', padding: '8px 12px', borderRadius: 8 }}>
                                    <code style={{ fontSize: '0.78rem', flex: 1, wordBreak: 'break-all', color: 'var(--text-secondary)' }}>{l}</code>
                                    <button
                                      className="btn btn-secondary btn-sm"
                                      style={{ flexShrink: 0, fontSize: '0.72rem', padding: '5px 10px' }}
                                      onClick={() => { setActiveTab('url'); setUrlInput(l); setResult(null); setStatus('idle'); window.scrollTo({ top: 0, behavior: 'smooth' }); }}
                                    >
                                      🔍 Scan
                                    </button>
                                  </div>
                                ))}
                              </div>
                            </div>
                          )}
                        </div>
                      )}
                    </>
                  )}

                  {/* ── Detections tab ── */}
                  {resultTab === 'detections' && result.vtResults && !result.vtResults.notFound && (
                    <div className="card" style={{ marginBottom: 20 }}>
                      <h4 style={{ marginBottom: 16 }}>🧬 Security Vendor Detections</h4>
                      {result.vtResults.detections && result.vtResults.detections.length > 0 ? (
                        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 6 }}>
                          {result.vtResults.detections.map((det, i) => (
                            <div key={i} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontSize: '0.82rem', padding: '6px 10px', background: det.category === 'malicious' ? 'rgba(255,71,87,0.06)' : 'rgba(255,165,2,0.06)', borderRadius: 6, border: `1px solid ${det.category === 'malicious' ? 'rgba(255,71,87,0.15)' : 'rgba(255,165,2,0.15)'}` }}>
                              <span style={{ fontWeight: 500 }}>{det.engine}</span>
                              <span style={{ color: det.category === 'malicious' ? '#ff4757' : '#ffa502', fontWeight: 700, fontSize: '0.75rem', textTransform: 'uppercase' }}>{det.result || det.category}</span>
                            </div>
                          ))}
                        </div>
                      ) : (
                        <div style={{ fontSize: '0.85rem', color: 'var(--text-muted)', textAlign: 'center', padding: '24px 0' }}>✅ No security vendors flagged this item.</div>
                      )}
                    </div>
                  )}

                  {/* ── Relations tab ── */}
                  {resultTab === 'relations' && result.vtResults && (
                    <div className="card" style={{ marginBottom: 20 }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 16 }}>
                        <h4 style={{ margin: 0 }}>🔗 Relations</h4>
                        <span className="badge badge-muted">VirusTotal</span>
                      </div>
                      <RelationsPanel relations={result.vtResults.relations ?? []} />
                    </div>
                  )}

                  {/* ── Community tab ── */}
                  {resultTab === 'community' && result.vtResults && (
                    <div className="card" style={{ marginBottom: 20 }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 16 }}>
                        <h4 style={{ margin: 0 }}>💬 Community</h4>
                        <span className="badge badge-muted">VirusTotal Community</span>
                      </div>
                      <CommunityPanel comments={result.vtResults.comments ?? []} communityVotes={result.vtResults.communityVotes} />
                    </div>
                  )}
                </>
              )}

              {/* Scan Again */}
              <div style={{ textAlign: 'center', marginTop: 32 }}>
                <button className="btn btn-secondary" onClick={() => { setStatus('idle'); setResult(null); setUrlscanResult(null); setUrlscanStatus('idle'); setSelectedFile(null); setUrlInput(''); setIpInput(''); setHashInput(''); setEmailInput(''); setResultTab('overview'); }}>
                  ← Run Another Scan
                </button>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
