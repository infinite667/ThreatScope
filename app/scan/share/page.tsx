'use client';
import { useEffect, useState, Suspense } from 'react';
import { useSearchParams } from 'next/navigation';
import Navbar from '@/components/Navbar';
import Link from 'next/link';

function RiskBadge({ label }: { label: string }) {
  const l = label?.toUpperCase();
  const cls = l === 'MALICIOUS' ? 'badge-danger' : l === 'SUSPICIOUS' ? 'badge-warning' : l === 'CLEAN' ? 'badge-success' : 'badge-muted';
  const emoji = l === 'MALICIOUS' ? '🔴' : l === 'SUSPICIOUS' ? '🟡' : l === 'CLEAN' ? '🟢' : '⚪';
  return <span className={`badge ${cls}`}>{emoji} {label}</span>;
}

function ScanContent() {
  const params = useSearchParams();
  const id = params.get('id');
  const [data, setData]     = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError]   = useState('');

  useEffect(() => {
    if (!id) { setError('No scan ID provided.'); setLoading(false); return; }
    fetch(`/api/scan/share?id=${id}`)
      .then(r => r.json())
      .then(d => { if (d.error) setError(d.error); else setData(d); setLoading(false); })
      .catch(() => { setError('Failed to load scan.'); setLoading(false); });
  }, [id]);

  return (
    <div className="page-wrap">
        <div className="container-sm" style={{ paddingTop: 60, paddingBottom: 80 }}>
          <div style={{ marginBottom: 28, display: 'flex', alignItems: 'center', gap: 12 }}>
            <span style={{ fontSize: '1.5rem' }}>🔗</span>
            <div>
              <h2 style={{ marginBottom: 2 }}>Shared Scan Report</h2>
              <p style={{ fontSize: '0.82rem' }}>This is a public read-only view of a ThreatScope analysis.</p>
            </div>
          </div>

          {loading && (
            <div className="card" style={{ textAlign: 'center', padding: 40 }}>
              <div className="spinner" style={{ margin: '0 auto 16px' }} />
              <p>Loading scan report…</p>
            </div>
          )}

          {error && (
            <div className="alert alert-danger">⚠️ {error}</div>
          )}

          {data && (
            <>
              <div className="card card-glow" style={{ marginBottom: 20 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: 16 }}>
                  <div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 12 }}>
                      <h3>Risk Assessment</h3>
                      <RiskBadge label={data.riskLabel} />
                    </div>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 8, fontSize: '0.88rem' }}>
                      <div><span style={{ color: 'var(--text-muted)' }}>Type: </span><strong>{data.type}</strong></div>
                      {data.analysis?.filename && <div><span style={{ color: 'var(--text-muted)' }}>File: </span><strong>{data.analysis.filename}</strong></div>}
                      {data.analysis?.url && <div><span style={{ color: 'var(--text-muted)' }}>URL: </span><strong style={{ wordBreak: 'break-all' }}>{data.analysis.url}</strong></div>}
                      {data.analysis?.ip && <div><span style={{ color: 'var(--text-muted)' }}>IP: </span><strong>{data.analysis.ip}</strong></div>}
                      {data.analysis?.hash && <div><span style={{ color: 'var(--text-muted)' }}>Hash: </span><code style={{ fontSize: '0.78rem' }}>{data.analysis.hash}</code></div>}
                      <div><span style={{ color: 'var(--text-muted)' }}>Scanned: </span><strong>{new Date(data.createdAt).toLocaleString()}</strong></div>
                    </div>
                  </div>
                  <div style={{ textAlign: 'center', minWidth: 100 }}>
                    <div style={{
                      fontSize: '2.5rem', fontWeight: 900,
                      color: data.riskScore >= 75 ? 'var(--danger)' : data.riskScore >= 40 ? 'var(--warning)' : 'var(--success)',
                    }}>{data.riskScore}</div>
                    <div style={{ fontSize: '0.72rem', color: 'var(--text-muted)', textTransform: 'uppercase' }}>Risk Score</div>
                  </div>
                </div>
              </div>

              {/* VT summary */}
              {data.analysis?.vtResults && !data.analysis.vtResults.notFound && (
                <div className="card" style={{ marginBottom: 20 }}>
                  <h4 style={{ marginBottom: 16 }}>🧬 VirusTotal Summary</h4>
                  <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: 10 }}>
                    {([
                      { label: 'Malicious',  val: data.analysis.vtResults.malicious,  color: '#ff4757', bg: 'rgba(255,71,87,0.12)' },
                      { label: 'Suspicious', val: data.analysis.vtResults.suspicious, color: '#ffa502', bg: 'rgba(255,165,2,0.12)' },
                      { label: 'Harmless',   val: data.analysis.vtResults.clean,      color: '#2ed573', bg: 'rgba(46,213,115,0.12)' },
                      { label: 'Undetected', val: data.analysis.vtResults.undetected ?? 0, color: 'var(--text-muted)', bg: 'rgba(255,255,255,0.05)' },
                    ]).map(s => (
                      <div key={s.label} style={{ textAlign: 'center', background: s.bg, borderRadius: 8, padding: '12px 6px' }}>
                        <div style={{ fontSize: '1.6rem', fontWeight: 900, color: s.color }}>{s.val}</div>
                        <div style={{ fontSize: '0.65rem', textTransform: 'uppercase', letterSpacing: '0.06em', color: s.color }}>{s.label}</div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Shodan InternetDB */}
              {data.shodanResults && !data.shodanResults.notFound && (
                <div className="card" style={{ marginBottom: 20 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 14 }}>
                    <h4 style={{ margin: 0 }}>👁️ Shodan InternetDB</h4>
                    <span className="badge badge-secondary">{data.shodanResults.ip}</span>
                  </div>
                  
                  <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 16 }}>
                    <div>
                      <div style={{ fontSize: '0.75rem', fontWeight: 700, color: 'var(--text-muted)', textTransform: 'uppercase', marginBottom: 8 }}>Open Ports</div>
                      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                        {data.shodanResults.ports?.length > 0 ? data.shodanResults.ports.map(p => (
                          <span key={p} className="badge badge-muted" style={{ fontFamily: 'monospace' }}>{p}</span>
                        )) : <span style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>No open ports found</span>}
                      </div>
                    </div>
                    
                    <div>
                      <div style={{ fontSize: '0.75rem', fontWeight: 700, color: 'var(--text-muted)', textTransform: 'uppercase', marginBottom: 8 }}>Tags & Hostnames</div>
                      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                        {data.shodanResults.tags?.map(t => (
                          <span key={t} className="badge badge-success">{t}</span>
                        ))}
                        {data.shodanResults.hostnames?.map(h => (
                          <span key={h} className="badge badge-secondary">{h}</span>
                        ))}
                        {(!data.shodanResults.tags?.length && !data.shodanResults.hostnames?.length) && (
                          <span style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>None</span>
                        )}
                      </div>
                    </div>
                  </div>

                  {data.shodanResults.vulns?.length > 0 && (
                    <div style={{ marginTop: 16, paddingTop: 16, borderTop: '1px solid rgba(255,255,255,0.08)' }}>
                      <div style={{ fontSize: '0.75rem', fontWeight: 700, color: '#ff4757', textTransform: 'uppercase', marginBottom: 8 }}>⚠️ Known Vulnerabilities ({data.shodanResults.vulns.length})</div>
                      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                        {data.shodanResults.vulns.map(v => (
                          <span key={v} className="badge badge-danger" style={{ fontFamily: 'monospace' }}>{v}</span>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )}

              <div style={{ textAlign: 'center', marginTop: 28 }}>
                <Link href="/scan" className="btn btn-primary">🔍 Run Your Own Scan</Link>
              </div>
            </>
          )}
        </div>
      </div>
  );
}

export default function SharedScanPage() {
  return (
    <div>
      <Navbar />
      <Suspense fallback={<div style={{ textAlign: 'center', padding: 40 }}><div className="spinner" style={{ margin: '0 auto 16px' }} /><p>Loading scan report…</p></div>}>
        <ScanContent />
      </Suspense>
    </div>
  );
}
