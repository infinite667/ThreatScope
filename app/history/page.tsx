'use client';
import Navbar from '@/components/Navbar';
import Link from 'next/link';
import { useState, useEffect, useCallback } from 'react';
import { useSession } from 'next-auth/react';
import { useRouter } from 'next/navigation';

function RiskBadge({ label }: { label: string }) {
  const l   = label?.toUpperCase();
  const cls = l === 'MALICIOUS' ? 'badge-danger' : l === 'SUSPICIOUS' ? 'badge-warning' : l === 'CLEAN' ? 'badge-success' : 'badge-muted';
  const emoji = l === 'MALICIOUS' ? '🔴' : l === 'SUSPICIOUS' ? '🟡' : l === 'CLEAN' ? '🟢' : '⚪';
  return <span className={`badge ${cls}`}>{emoji} {l}</span>;
}

function TypeIcon({ type }: { type: string }) {
  const map: Record<string, string> = { FILE: '📁', URL: '🌐', EMAIL: '📧', IP: '🖥', HASH: '#' };
  return <span title={type}>{map[type] ?? '🔍'}</span>;
}

export default function HistoryPage() {
  const { data: session, status: authStatus } = useSession();
  const router = useRouter();

  const [loading,     setLoading]     = useState(true);
  const [data,        setData]        = useState<any>(null);
  const [page,        setPage]        = useState(1);
  const [filterType,  setFilterType]  = useState('');
  const [filterRisk,  setFilterRisk]  = useState('');
  const [filterFrom,  setFilterFrom]  = useState('');
  const [filterTo,    setFilterTo]    = useState('');
  const [rescanId,    setRescanId]    = useState<string | null>(null);

  useEffect(() => {
    if (authStatus === 'unauthenticated') router.push('/auth/login');
  }, [authStatus, router]);

  const fetchHistory = useCallback(() => {
    if (authStatus !== 'authenticated') return;
    setLoading(true);
    const params = new URLSearchParams({ page: String(page) });
    if (filterType) params.set('type', filterType);
    if (filterRisk) params.set('risk', filterRisk);
    if (filterFrom) params.set('from', filterFrom);
    if (filterTo)   params.set('to', filterTo);
    fetch(`/api/scan?${params}`)
      .then(r => r.json())
      .then(d => { setData(d); setLoading(false); })
      .catch(() => setLoading(false));
  }, [authStatus, page, filterType, filterRisk, filterFrom, filterTo]);

  useEffect(() => { fetchHistory(); }, [fetchHistory]);

  const handleRescan = async (scan: any) => {
    setRescanId(scan.id);
    try {
      const formData = new FormData();
      const type = scan.type.toLowerCase();
      formData.append('type', type === 'hash' ? 'hash' : type);
      if (type === 'url'   && scan.url)      formData.append('url',  scan.url);
      if (type === 'ip'    && scan.url)      formData.append('ip',   scan.url);
      if (type === 'hash'  && scan.sha256)   formData.append('hash', scan.sha256);
      if (type === 'file'  && scan.sha256)   { formData.append('type', 'hash'); formData.append('hash', scan.sha256); }
      const res = await fetch('/api/scan', { method: 'POST', body: formData });
      if (res.ok) fetchHistory();
    } catch {}
    setRescanId(null);
  };

  const copyShareLink = (id: string) => {
    const url = `${window.location.origin}/scan/share?id=${id}`;
    navigator.clipboard.writeText(url);
  };

  if (authStatus === 'loading' || (loading && !data)) {
    return <div><Navbar /><div style={{ textAlign: 'center', marginTop: 100 }}><div className="spinner" style={{ margin: '0 auto 16px' }} /> Loading history…</div></div>;
  }

  const scans = data?.scans ?? [];
  const total = data?.total ?? 0;
  const totalPages = Math.ceil(total / 20);

  return (
    <div>
      <Navbar />
      <div className="page-wrap">
        <div className="container" style={{ paddingTop: 60, paddingBottom: 80 }}>

          {/* Header */}
          <div className="flex-between" style={{ marginBottom: 32, flexWrap: 'wrap', gap: 16 }}>
            <div>
              <div className="hero-eyebrow" style={{ marginBottom: 12 }}><span>🗂</span> Scan History</div>
              <h1 style={{ fontSize: '2rem', marginBottom: 6 }}>Recent Scans</h1>
              <p>Your submission history and analysis results.</p>
            </div>
            <Link href="/scan" className="btn btn-primary">+ New Scan</Link>
          </div>

          {/* Stats row */}
          <div className="grid-4" style={{ marginBottom: 28 }}>
            {[
              { label: 'Total Scans', value: total,                                           color: 'var(--accent)',   icon: '🔍' },
              { label: 'Malicious',   value: scans.filter((s:any) => s.riskLabel === 'MALICIOUS').length,  color: 'var(--danger)',   icon: '🔴' },
              { label: 'Suspicious',  value: scans.filter((s:any) => s.riskLabel === 'SUSPICIOUS').length, color: 'var(--warning)',  icon: '🟡' },
              { label: 'Clean',       value: scans.filter((s:any) => s.riskLabel === 'CLEAN').length,      color: 'var(--success)',  icon: '🟢' },
            ].map(stat => (
              <div key={stat.label} className="card card-sm" style={{ textAlign: 'center' }}>
                <div style={{ fontSize: '1.8rem', marginBottom: 6 }}>{stat.icon}</div>
                <div style={{ fontSize: '1.8rem', fontWeight: 900, color: stat.color }}>{stat.value}</div>
                <div style={{ fontSize: '0.78rem', color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: '0.06em' }}>{stat.label}</div>
              </div>
            ))}
          </div>

          {/* Filters */}
          <div className="card card-sm" style={{ marginBottom: 20 }}>
            <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap', alignItems: 'flex-end' }}>
              <div className="form-group" style={{ flex: '1 1 140px', minWidth: 120 }}>
                <label className="form-label" style={{ fontSize: '0.75rem' }}>Type</label>
                <select className="select" style={{ padding: '10px 14px', fontSize: '0.85rem' }} value={filterType} onChange={e => { setFilterType(e.target.value); setPage(1); }}>
                  <option value="">All Types</option>
                  <option value="FILE">📁 File</option>
                  <option value="URL">🌐 URL</option>
                  <option value="IP">🖥 IP</option>
                  <option value="EMAIL">📧 Email</option>
                </select>
              </div>
              <div className="form-group" style={{ flex: '1 1 140px', minWidth: 120 }}>
                <label className="form-label" style={{ fontSize: '0.75rem' }}>Risk</label>
                <select className="select" style={{ padding: '10px 14px', fontSize: '0.85rem' }} value={filterRisk} onChange={e => { setFilterRisk(e.target.value); setPage(1); }}>
                  <option value="">All Risk Levels</option>
                  <option value="MALICIOUS">🔴 Malicious</option>
                  <option value="SUSPICIOUS">🟡 Suspicious</option>
                  <option value="CLEAN">🟢 Clean</option>
                </select>
              </div>
              <div className="form-group" style={{ flex: '1 1 150px', minWidth: 130 }}>
                <label className="form-label" style={{ fontSize: '0.75rem' }}>From Date</label>
                <input type="date" className="input" style={{ padding: '10px 14px', fontSize: '0.85rem' }} value={filterFrom} onChange={e => { setFilterFrom(e.target.value); setPage(1); }} />
              </div>
              <div className="form-group" style={{ flex: '1 1 150px', minWidth: 130 }}>
                <label className="form-label" style={{ fontSize: '0.75rem' }}>To Date</label>
                <input type="date" className="input" style={{ padding: '10px 14px', fontSize: '0.85rem' }} value={filterTo} onChange={e => { setFilterTo(e.target.value); setPage(1); }} />
              </div>
              {(filterType || filterRisk || filterFrom || filterTo) && (
                <button className="btn btn-ghost btn-sm" onClick={() => { setFilterType(''); setFilterRisk(''); setFilterFrom(''); setFilterTo(''); setPage(1); }}>
                  ✕ Clear
                </button>
              )}
            </div>
          </div>

          {/* Table */}
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Type</th>
                  <th>Sample</th>
                  <th>Risk</th>
                  <th>Score</th>
                  <th>Date</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {loading && (
                  <tr><td colSpan={6} style={{ textAlign: 'center', padding: '32px 0', color: 'var(--text-muted)' }}><div className="spinner" style={{ margin: '0 auto' }} /></td></tr>
                )}
                {!loading && scans.length === 0 && (
                  <tr><td colSpan={6} style={{ textAlign: 'center', padding: '40px 0', color: 'var(--text-muted)' }}>No scans found. Try adjusting the filters or <Link href="/scan">run a new scan</Link>.</td></tr>
                )}
                {!loading && scans.map((scan: any) => {
                  const analysis = scan.analysisJson ? JSON.parse(scan.analysisJson) : {};
                  return (
                    <tr key={scan.id}>
                      <td><TypeIcon type={scan.type} /></td>
                      <td style={{ maxWidth: 280 }}>
                        <div style={{ fontWeight: 600, fontSize: '0.9rem', whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis', maxWidth: 260 }}>
                          {scan.filename || scan.url || 'Email Submission'}
                        </div>
                        {scan.sha256 && <div className="td-mono" style={{ marginTop: 4, fontSize: '0.72rem' }}>{scan.sha256.slice(0, 16)}…</div>}
                      </td>
                      <td><RiskBadge label={scan.riskLabel} /></td>
                      <td>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                          <div className="progress" style={{ width: 60 }}>
                            <div className={`progress-bar ${scan.riskScore >= 75 ? 'progress-danger' : scan.riskScore >= 40 ? '' : 'progress-success'}`}
                              style={{ width: `${scan.riskScore}%`, background: scan.riskScore >= 40 && scan.riskScore < 75 ? 'var(--warning)' : undefined }} />
                          </div>
                          <span style={{ fontSize: '0.85rem', fontWeight: 700 }}>{scan.riskScore}</span>
                        </div>
                      </td>
                      <td className="td-mono">{new Date(scan.createdAt).toLocaleString()}</td>
                      <td>
                        <div className="flex gap-8">
                          {analysis.vtUrl  && <a href={analysis.vtUrl}  target="_blank" rel="noopener noreferrer" className="btn btn-ghost btn-sm btn-icon" title="View on VirusTotal">🧬</a>}
                          {analysis.otxUrl && <a href={analysis.otxUrl} target="_blank" rel="noopener noreferrer" className="btn btn-ghost btn-sm btn-icon" title="View on OTX">👾</a>}
                          <button
                            className="btn btn-ghost btn-sm btn-icon"
                            title="Re-scan"
                            disabled={rescanId === scan.id}
                            onClick={() => handleRescan(scan)}
                          >
                            {rescanId === scan.id ? <div className="spinner" style={{ width: 14, height: 14 }} /> : '🔄'}
                          </button>
                          <button className="btn btn-ghost btn-sm btn-icon" title="Copy share link" onClick={() => copyShareLink(scan.id)}>🔗</button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          {/* Pagination */}
          {totalPages > 1 && (
            <div style={{ display: 'flex', justifyContent: 'center', alignItems: 'center', gap: 12, marginTop: 24 }}>
              <button className="btn btn-secondary btn-sm" disabled={page <= 1} onClick={() => setPage(p => p - 1)}>← Prev</button>
              <span style={{ fontSize: '0.85rem', color: 'var(--text-muted)' }}>Page {page} of {totalPages}</span>
              <button className="btn btn-secondary btn-sm" disabled={page >= totalPages} onClick={() => setPage(p => p + 1)}>Next →</button>
            </div>
          )}

        </div>
      </div>
    </div>
  );
}
