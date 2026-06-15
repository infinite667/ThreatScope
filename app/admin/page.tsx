'use client';
import Navbar from '@/components/Navbar';
import Link from 'next/link';
import { useState, useEffect } from 'react';
import { useSession } from 'next-auth/react';
import { useRouter } from 'next/navigation';

function buildScanPdfHtml(s: any): string {
  const riskColor = s.riskLabel === 'MALICIOUS' ? '#ff4757' : s.riskLabel === 'SUSPICIOUS' ? '#ffa502' : s.riskLabel === 'CLEAN' ? '#2ed573' : '#7a8394';
  const ts = new Date(s.createdAt).toLocaleString();
  let analysis: any = null;
  try { if (s.analysisJson) analysis = JSON.parse(s.analysisJson); } catch {}
  const vt = analysis?.vtResults;
  const otx = analysis?.otxResults;
  const whois = analysis?.whois;
  const email = analysis?.emailAnalysis;
  const detectionRows = vt?.detections?.map((d: any) =>
    `<tr><td>${d.engine}</td><td><span class="badge ${d.category === 'malicious' ? 'danger' : d.category === 'suspicious' ? 'warn' : 'ok'}">${d.category}</span></td><td>${d.result}</td></tr>`
  ).join('') ?? '';
  return `<!DOCTYPE html><html><head><meta charset="utf-8"><title>ThreatScope Admin Report — ${s.id.slice(0,8)}</title>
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
      <div style="font-size:0.75rem;color:#64748b;margin-top:4px">Admin — Threat Intelligence Report</div>
    </div>
    <div class="meta">
      <div><strong>Scan ID:</strong> ${s.id.slice(0,8).toUpperCase()}</div>
      <div><strong>Scanned:</strong> ${ts}</div>
      <div><strong>Type:</strong> ${s.type}</div>
      <div><strong>User:</strong> ${s.user?.email || s.guestEmail || 'Guest'}</div>
    </div>
  </div>
  <div class="verdict-banner" style="background:${riskColor}15;border:1.5px solid ${riskColor}40">
    <div class="score-circle" style="color:${riskColor};background:${riskColor}15">${s.riskScore}</div>
    <div>
      <div style="font-size:1.3rem;font-weight:800;color:${riskColor}">${s.riskLabel}</div>
      <div style="font-size:0.85rem;color:#475569;margin-top:2px">Risk score: ${s.riskScore}/100</div>
    </div>
  </div>
  <div class="section">
    <div class="section-title">Indicator Details</div>
    <div class="grid">
      ${s.filename ? `<div class="field"><div class="field-label">Filename</div><div class="field-val">${s.filename}</div></div>` : ''}
      ${s.url      ? `<div class="field" style="grid-column:1/-1"><div class="field-label">URL</div><div class="field-val mono">${s.url}</div></div>` : ''}
      ${s.md5      ? `<div class="field" style="grid-column:1/-1"><div class="field-label">MD5</div><div class="field-val mono">${s.md5}</div></div>` : ''}
      ${s.sha1     ? `<div class="field" style="grid-column:1/-1"><div class="field-label">SHA-1</div><div class="field-val mono">${s.sha1}</div></div>` : ''}
      ${s.sha256   ? `<div class="field" style="grid-column:1/-1"><div class="field-label">SHA-256</div><div class="field-val mono">${s.sha256}</div></div>` : ''}
      ${s.fileSize ? `<div class="field"><div class="field-label">File Size</div><div class="field-val">${s.fileSize}</div></div>` : ''}
      ${s.mimeType ? `<div class="field"><div class="field-label">MIME Type</div><div class="field-val mono">${s.mimeType}</div></div>` : ''}
    </div>
  </div>
  ${vt && !vt.notFound ? `<div class="section"><div class="section-title">VirusTotal</div>
    <div class="stat-row">
      <div class="stat"><div class="stat-val red">${vt.malicious}</div><div class="stat-label">Malicious</div></div>
      <div class="stat"><div class="stat-val orange">${vt.suspicious}</div><div class="stat-label">Suspicious</div></div>
      <div class="stat"><div class="stat-val green">${vt.clean}</div><div class="stat-label">Harmless</div></div>
      <div class="stat"><div class="stat-val" style="color:#475569">${vt.total}</div><div class="stat-label">Total</div></div>
    </div>
    ${detectionRows ? `<table><thead><tr><th>Engine</th><th>Category</th><th>Detection</th></tr></thead><tbody>${detectionRows}</tbody></table>` : ''}
  </div>` : ''}
  ${otx ? `<div class="section"><div class="section-title">AlienVault OTX</div><div class="grid"><div class="field"><div class="field-label">Threat Pulses</div><div class="field-val">${otx.pulseCount}</div></div></div></div>` : ''}
  ${whois ? `<div class="section"><div class="section-title">WHOIS</div><div class="grid">${whois.registrar?`<div class="field"><div class="field-label">Registrar</div><div class="field-val">${whois.registrar}</div></div>`:''}${whois.creationDate?`<div class="field"><div class="field-label">Created</div><div class="field-val">${whois.creationDate}</div></div>`:''}${whois.expiryDate?`<div class="field"><div class="field-label">Expires</div><div class="field-val">${whois.expiryDate}</div></div>`:''}</div></div>` : ''}
  ${email ? `<div class="section"><div class="section-title">Email Analysis</div><div class="grid"><div class="field"><div class="field-label">From</div><div class="field-val">${email.from}</div></div><div class="field"><div class="field-label">SPF</div><div class="field-val">${email.spf}</div></div><div class="field"><div class="field-label">DKIM</div><div class="field-val">${email.dkim}</div></div><div class="field"><div class="field-label">DMARC</div><div class="field-val">${email.dmarc}</div></div></div></div>` : ''}
  <div class="footer"><div>Generated by ThreatScope · Admin Report</div><div>Scan ID: ${s.id}</div></div>
</div><script>window.onload=()=>{window.print();}</script></body></html>`;
}

function downloadScanPdf(s: any) {
  const html = buildScanPdfHtml(s);
  const blob = new Blob([html], { type: 'text/html;charset=utf-8' });
  const url  = URL.createObjectURL(blob);
  const win  = window.open(url, '_blank');
  if (!win) {
    const a = document.createElement('a');
    a.href  = url;
    a.download = `threatscope-admin-${s.id.slice(0,8)}.html`;
    a.click();
  }
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}

function RiskBadge({ label }: { label: string }) {
  const cls = label === 'MALICIOUS' ? 'badge-danger' : label === 'SUSPICIOUS' ? 'badge-warning' : 'badge-success';
  const emoji = label === 'MALICIOUS' ? '🔴' : label === 'SUSPICIOUS' ? '🟡' : '🟢';
  return <span className={`badge ${cls}`}>{emoji} {label}</span>;
}

function RoleBadge({ role }: { role: string }) {
  const cls = role === 'ADMIN' ? 'badge-purple' : role === 'GUEST' ? 'badge-warning' : 'badge-accent';
  return <span className={`badge ${cls}`}>{role}</span>;
}

export default function AdminPage() {
  const { data: session, status } = useSession();
  const router = useRouter();
  const [activeView, setActiveView] = useState<'overview' | 'users' | 'scans'>('overview');
  
  const [loading, setLoading] = useState(true);
  const [data, setData] = useState<any>(null);

  useEffect(() => {
    if (status === 'unauthenticated') router.push('/auth/login');
    if (status === 'authenticated' && (session?.user as any)?.role !== 'ADMIN') {
      router.push('/');
    }
  }, [status, session, router]);

  useEffect(() => {
    if (status === 'authenticated' && (session?.user as any)?.role === 'ADMIN') {
      fetch('/api/admin')
        .then(res => res.json())
        .then(d => {
          setData(d);
          setLoading(false);
        })
        .catch(err => {
          console.error(err);
          setLoading(false);
        });
    }
  }, [status, session]);

  if (status === 'loading' || loading) {
    return <div><Navbar /><div style={{ textAlign: 'center', marginTop: 100 }}><div className="spinner" /> Loading Admin Dashboard...</div></div>;
  }

  if (!data || data.error) {
    return <div><Navbar /><div className="container" style={{ marginTop: 60 }}><div className="alert alert-danger">Error loading admin data: {data?.error || 'Unknown error'}</div></div></div>;
  }

  const { users, scans, maliciousCount, suspiciousCount } = data;
  const totalScansCount = scans.length; // From the 50 limit
  const cleanCount = Math.max(0, totalScansCount - maliciousCount - suspiciousCount);
  const userCount = users.filter((u:any) => u.role === 'USER').length;
  const guestCount = users.filter((u:any) => u.role === 'GUEST').length;

  return (
    <div>
      <Navbar />
      <div className="page-wrap">
        <div className="container" style={{ paddingTop: 60, paddingBottom: 80 }}>

          {/* Header */}
          <div className="flex-between" style={{ marginBottom: 40, flexWrap: 'wrap', gap: 16 }}>
            <div>
              <div className="hero-eyebrow" style={{ marginBottom: 12 }}>
                <span>🔑</span> Admin Panel
              </div>
              <h1 style={{ fontSize: '2rem', marginBottom: 6 }}>Platform Management</h1>
              <p>Monitor all users, scans, and platform activity.</p>
            </div>
            <span className="badge badge-purple" style={{ fontSize: '0.85rem', padding: '8px 16px' }}>🔑 Administrator</span>
          </div>

          {/* Sub-nav */}
          <div className="tabs" style={{ marginBottom: 32, maxWidth: 480 }}>
            {([['overview', '📊', 'Overview'], ['users', '👥', 'Users'], ['scans', '🔍', 'All Scans']] as const).map(([id, icon, label]) => (
              <button key={id} className={`tab ${activeView === id ? 'active' : ''}`} onClick={() => setActiveView(id)}>
                {icon} {label}
              </button>
            ))}
          </div>

          {/* ── Overview ── */}
          {activeView === 'overview' && (
            <div>
              <div className="grid-4" style={{ marginBottom: 32 }}>
                {[
                  { label: 'Recent Scans', value: totalScansCount, color: 'var(--accent)', icon: '🔍' },
                  { label: 'Threats Found', value: maliciousCount, color: 'var(--danger)', icon: '🔴' },
                  { label: 'Registered Users', value: userCount, color: 'var(--purple)', icon: '👤' },
                  { label: 'Guest Users', value: guestCount, color: 'var(--warning)', icon: '👻' },
                ].map(s => (
                  <div key={s.label} className="card" style={{ textAlign: 'center' }}>
                    <div style={{ fontSize: '1.8rem', marginBottom: 8 }}>{s.icon}</div>
                    <div style={{ fontSize: '2rem', fontWeight: 900, color: s.color }}>{s.value}</div>
                    <div style={{ fontSize: '0.78rem', color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: '0.06em' }}>{s.label}</div>
                  </div>
                ))}
              </div>

              <div className="grid-2" style={{ alignItems: 'start' }}>
                {/* Risk breakdown */}
                <div className="card">
                  <h4 style={{ marginBottom: 20 }}>Risk Distribution (Recent)</h4>
                  {[
                    { label: 'Malicious', count: maliciousCount, total: totalScansCount || 1, color: 'var(--danger)' },
                    { label: 'Suspicious', count: suspiciousCount, total: totalScansCount || 1, color: 'var(--warning)' },
                    { label: 'Clean', count: cleanCount, total: totalScansCount || 1, color: 'var(--success)' },
                  ].map(r => (
                    <div key={r.label} style={{ marginBottom: 16 }}>
                      <div className="flex-between" style={{ marginBottom: 6 }}>
                        <span style={{ fontSize: '0.875rem', fontWeight: 600 }}>{r.label}</span>
                        <span style={{ fontSize: '0.875rem', color: r.color, fontWeight: 700 }}>{r.count}</span>
                      </div>
                      <div className="progress">
                        <div className="progress-bar" style={{ width: `${(r.count / r.total) * 100}%`, background: r.color }} />
                      </div>
                    </div>
                  ))}
                </div>

                {/* Recent Alerts */}
                <div className="card">
                  <h4 style={{ marginBottom: 20 }}>⚠️ Recent Threats</h4>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                    {scans.filter((s:any) => s.riskLabel !== 'CLEAN').slice(0, 5).map((s:any) => (
                      <div key={s.id} style={{ background: 'rgba(255,255,255,0.03)', borderRadius: 'var(--radius-sm)', padding: '12px 14px', border: `1px solid ${s.riskLabel === 'MALICIOUS' ? 'rgba(255,71,87,0.2)' : 'rgba(255,165,2,0.2)'}` }}>
                        <div className="flex-between">
                          <div style={{ fontWeight: 600, fontSize: '0.875rem' }}>{s.filename || s.url || s.sha256?.slice(0,16)}</div>
                          <RiskBadge label={s.riskLabel} />
                        </div>
                        <div style={{ fontSize: '0.78rem', color: 'var(--text-muted)', marginTop: 4 }}>
                          {s.user?.email || s.guestEmail || 'Guest'} · {new Date(s.createdAt).toLocaleDateString()}
                        </div>
                      </div>
                    ))}
                    {scans.filter((s:any) => s.riskLabel !== 'CLEAN').length === 0 && (
                      <div style={{ fontSize: '0.85rem', color: 'var(--text-muted)' }}>No recent threats found.</div>
                    )}
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* ── Users ── */}
          {activeView === 'users' && (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Name</th>
                    <th>Email</th>
                    <th>Role</th>
                    <th>Scans</th>
                    <th>Joined</th>
                  </tr>
                </thead>
                <tbody>
                  {users.map((u:any) => (
                    <tr key={u.id}>
                      <td style={{ fontWeight: 600 }}>{u.name || 'Anonymous'}</td>
                      <td className="td-mono">{u.email}</td>
                      <td><RoleBadge role={u.role} /></td>
                      <td style={{ fontWeight: 700, color: 'var(--accent)' }}>{u._count.scans}</td>
                      <td className="td-mono">{new Date(u.createdAt).toLocaleDateString()}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {/* ── All Scans ── */}
          {activeView === 'scans' && (
            <div>
              <div className="flex-between" style={{ marginBottom: 16 }}>
                <h3 style={{ margin: 0 }}>Scan History Logs</h3>
                <button 
                  className="btn btn-danger btn-sm" 
                  onClick={async () => {
                    if (confirm('Are you sure you want to permanently delete all scan history? This action cannot be undone.')) {
                      setLoading(true);
                      await fetch('/api/admin', {
                        method: 'DELETE',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ action: 'clear_scans' })
                      });
                      window.location.reload();
                    }
                  }}
                >
                  🗑 Clear All Scans
                </button>
              </div>
              <div className="table-wrap">
                <table>
                  <thead>
                  <tr>
                    <th>Type</th>
                    <th>Sample</th>
                    <th>Submitted By</th>
                    <th>Risk</th>
                    <th>Score</th>
                    <th>Date</th>
                    <th>PDF</th>
                  </tr>
                </thead>
                <tbody>
                  {scans.map((s:any) => (
                    <tr key={s.id}>
                      <td>{s.type === 'FILE' ? '📁' : s.type === 'URL' ? '🌐' : '📧'}</td>
                      <td style={{ fontWeight: 600, maxWidth: 260 }}>
                        <div style={{ whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis', maxWidth: 240 }}>{s.filename || s.url || s.sha256?.slice(0,16)}</div>
                      </td>
                      <td className="td-mono">{s.user?.email || s.guestEmail || 'Guest'}</td>
                      <td><RiskBadge label={s.riskLabel} /></td>
                      <td>
                        <div className="flex gap-8" style={{ alignItems: 'center' }}>
                          <div className="progress" style={{ width: 60 }}>
                            <div className="progress-bar" style={{ width: `${s.riskScore}%`, background: s.riskScore >= 75 ? 'var(--danger)' : s.riskScore >= 40 ? 'var(--warning)' : 'var(--success)' }} />
                          </div>
                          <span style={{ fontWeight: 700, fontSize: '0.85rem' }}>{s.riskScore}</span>
                        </div>
                      </td>
                      <td className="td-mono">{new Date(s.createdAt).toLocaleString()}</td>
                      <td>
                        <button
                          className="btn btn-ghost btn-sm"
                          title="Download PDF report"
                          style={{ fontSize: '0.8rem', padding: '4px 10px' }}
                          onClick={() => downloadScanPdf(s)}
                        >
                          📄
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
          )}

        </div>
      </div>
    </div>
  );
}
