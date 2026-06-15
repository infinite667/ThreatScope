'use client';
import Navbar from '@/components/Navbar';
import Link from 'next/link';

const capabilities = [
  { icon: '🧬', title: 'VirusTotal Integration', desc: '70+ antivirus engines scan every file, URL, IP, and hash in real time. Get exact vendor detections, reputation scores, and community votes.', color: 'var(--accent)' },
  { icon: '🔬', title: 'Hybrid Analysis', desc: 'Sandbox-based behavioral analysis reveals what a file actually does when executed — process trees, network calls, dropped files, and more.', color: 'var(--purple)' },
  { icon: '📡', title: 'AlienVault OTX', desc: 'Cross-reference indicators against millions of threat intelligence pulses contributed by the global security community.', color: 'var(--success)' },
  { icon: '📧', title: 'Email Forensics', desc: 'Parse raw email headers, verify SPF, DKIM, and DMARC authentication chains, and surface embedded phishing links in seconds.', color: 'var(--warning)' },
  { icon: '🌐', title: 'URL & Domain OSINT', desc: 'Submit any URL for screenshot capture via URLScan.io, WHOIS lookup, DNS resolution, and multi-engine reputation checks.', color: 'var(--danger)' },
  { icon: '🛡', title: 'NVD Vulnerability Intelligence', desc: 'Query the National Vulnerability Database to look up CVEs, CVSS scores, affected products, and published patches by keyword or identifier.', color: 'var(--purple)' },
];

const team = [
  { initial: 'T', name: 'Threat Research', desc: 'Curates scanner integrations and keeps detection logic current against emerging malware families and TTPs.', color: 'var(--accent)' },
  { initial: 'E', name: 'Engineering', desc: 'Builds and maintains the platform architecture, API layer, and the real-time scanning pipeline.', color: 'var(--purple)' },
  { initial: 'S', name: 'Security Ops', desc: 'Monitors platform health, audits access controls, and ensures data is handled responsibly.', color: 'var(--success)' },
];

const timeline = [
  { year: '2023', title: 'Platform Founded', desc: 'ThreatScope launched with core file and hash scanning via VirusTotal.' },
  { year: '2024 Q1', title: 'Email Forensics', desc: 'Added SPF/DKIM/DMARC analysis and phishing link extraction for raw email paste.' },
  { year: '2024 Q3', title: 'IP & URL Intelligence', desc: 'Integrated URLScan.io screenshots, WHOIS lookups, and OTX pulse correlation.' },
  { year: '2025', title: 'NVD Integration', desc: 'Launched Vulnerability Intelligence tab powered by the National Vulnerability Database API.' },
];

export default function AboutPage() {
  return (
    <div>
      <Navbar />
      <div className="page-wrap">

        {/* ── Hero ── */}
        <section className="hero" style={{ minHeight: '52vh' }}>
          <div className="hero-bg" />
          <div className="hero-grid" />
          <div className="container hero-content animate-fadeInUp">
            <div className="hero-eyebrow">
              <span>🛡</span> About ThreatScope
            </div>
            <h1>
              Threat Intelligence,<br />
              <span style={{ background: 'var(--grad-accent)', WebkitBackgroundClip: 'text', WebkitTextFillColor: 'transparent' }}>
                Made Accessible
              </span>
            </h1>
            <p className="hero-sub" style={{ maxWidth: 640 }}>
              ThreatScope is a multi-engine security analysis platform built for analysts, researchers, and defenders who need fast, reliable threat verdicts — without wrestling with a dozen separate APIs.
            </p>
            <div style={{ display: 'flex', gap: 12, justifyContent: 'center', flexWrap: 'wrap', marginTop: 8 }}>
              <Link href="/scan" className="btn btn-primary btn-lg">Start a Scan →</Link>
              <Link href="/auth/register" className="btn btn-ghost btn-lg">Create Account</Link>
            </div>
          </div>
        </section>

        {/* ── Mission ── */}
        <section style={{ padding: '80px 0' }}>
          <div className="container">
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 60, alignItems: 'center' }}>
              <div>
                <div className="hero-eyebrow" style={{ marginBottom: 16 }}><span>🎯</span> Our Mission</div>
                <h2 style={{ marginBottom: 20 }}>Security tools shouldn't require a PhD to operate</h2>
                <p style={{ marginBottom: 16, lineHeight: 1.8 }}>
                  Enterprise-grade threat intelligence platforms are often locked behind expensive subscriptions, complex interfaces, or require deep API expertise to access. We built ThreatScope to change that.
                </p>
                <p style={{ lineHeight: 1.8 }}>
                  Every analyst — from a student investigating a suspicious email to a seasoned incident responder — deserves instant access to the same quality of threat data. ThreatScope aggregates VirusTotal, OTX, URLScan, Hybrid Analysis, and the NVD into a single, clean interface.
                </p>
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 16 }}>
                {[
                  { value: '70+', label: 'AV Engines', icon: '🔬' },
                  { value: '5', label: 'Intel Sources', icon: '📡' },
                  { value: '100%', label: 'Free to Use', icon: '🆓' },
                  { value: '24/7', label: 'Always On', icon: '⚡' },
                ].map(s => (
                  <div key={s.label} className="card" style={{ textAlign: 'center', padding: '24px 16px' }}>
                    <div style={{ fontSize: '1.8rem', marginBottom: 8 }}>{s.icon}</div>
                    <div style={{ fontSize: '1.8rem', fontWeight: 800, color: 'var(--accent)', marginBottom: 4 }}>{s.value}</div>
                    <div style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', textTransform: 'uppercase', letterSpacing: '0.08em' }}>{s.label}</div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </section>

        {/* ── Capabilities ── */}
        <section style={{ padding: '0 0 80px' }}>
          <div className="container">
            <div style={{ textAlign: 'center', marginBottom: 48 }}>
              <div className="hero-eyebrow" style={{ marginBottom: 12 }}><span>⚙️</span> Capabilities</div>
              <h2>Every scan engine, explained</h2>
              <p style={{ maxWidth: 520, margin: '12px auto 0' }}>Each module in ThreatScope plugs into a different layer of the global threat intelligence ecosystem.</p>
            </div>
            <div className="grid-3" style={{ gap: 20 }}>
              {capabilities.map(c => (
                <div key={c.title} className="card card-hover" style={{ borderTop: `2px solid ${c.color}` }}>
                  <div style={{ fontSize: '1.8rem', marginBottom: 14 }}>{c.icon}</div>
                  <h4 style={{ marginBottom: 8, color: 'var(--text-primary)' }}>{c.title}</h4>
                  <p style={{ fontSize: '0.88rem', lineHeight: 1.7 }}>{c.desc}</p>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* ── How it works ── */}
        <section style={{ padding: '0 0 80px' }}>
          <div className="container-sm">
            <div style={{ textAlign: 'center', marginBottom: 48 }}>
              <div className="hero-eyebrow" style={{ marginBottom: 12 }}><span>🔄</span> How It Works</div>
              <h2>From submission to verdict in seconds</h2>
            </div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 0 }}>
              {[
                { step: '01', title: 'Submit your indicator', desc: 'Drop a file, paste a URL, IP address, email, or hash into the scanner. No account required for guest access.', icon: '📥' },
                { step: '02', title: 'Multi-engine analysis', desc: 'ThreatScope fans out requests to VirusTotal, AlienVault OTX, URLScan.io, and Hybrid Analysis simultaneously.', icon: '⚡' },
                { step: '03', title: 'Aggregate & score', desc: 'Results are normalized into a unified risk score (0–100) with a CLEAN / SUSPICIOUS / MALICIOUS verdict.', icon: '📊' },
                { step: '04', title: 'Explore & export', desc: 'Drill into vendor detections, relations, WHOIS data, and community notes. Export a full PDF report with one click.', icon: '📋' },
              ].map((item, i) => (
                <div key={item.step} style={{ display: 'flex', gap: 24, padding: '28px 0', borderBottom: i < 3 ? '1px solid var(--border)' : 'none' }}>
                  <div style={{ flexShrink: 0, width: 52, height: 52, borderRadius: '50%', background: 'var(--bg-card)', border: '1px solid var(--border)', display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: '1.3rem' }}>
                    {item.icon}
                  </div>
                  <div>
                    <div style={{ fontSize: '0.75rem', color: 'var(--accent)', fontWeight: 700, letterSpacing: '0.1em', marginBottom: 4 }}>STEP {item.step}</div>
                    <h4 style={{ marginBottom: 6 }}>{item.title}</h4>
                    <p style={{ fontSize: '0.9rem', lineHeight: 1.7 }}>{item.desc}</p>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* ── Timeline ── */}
        <section style={{ padding: '0 0 80px' }}>
          <div className="container-sm">
            <div style={{ textAlign: 'center', marginBottom: 48 }}>
              <div className="hero-eyebrow" style={{ marginBottom: 12 }}><span>📅</span> Platform History</div>
              <h2>Built iteratively, shipped continuously</h2>
            </div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 0 }}>
              {timeline.map((t, i) => (
                <div key={t.year} style={{ display: 'flex', gap: 24, padding: '20px 0', borderBottom: i < timeline.length - 1 ? '1px solid var(--border)' : 'none' }}>
                  <div style={{ flexShrink: 0, minWidth: 90, fontWeight: 700, color: 'var(--accent)', fontSize: '0.85rem', paddingTop: 3 }}>{t.year}</div>
                  <div>
                    <h4 style={{ marginBottom: 4 }}>{t.title}</h4>
                    <p style={{ fontSize: '0.88rem', lineHeight: 1.7 }}>{t.desc}</p>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* ── Team ── */}
        <section style={{ padding: '0 0 80px' }}>
          <div className="container">
            <div style={{ textAlign: 'center', marginBottom: 48 }}>
              <div className="hero-eyebrow" style={{ marginBottom: 12 }}><span>👥</span> The Team</div>
              <h2>Built by defenders, for defenders</h2>
            </div>
            <div className="grid-3" style={{ gap: 20 }}>
              {team.map(m => (
                <div key={m.name} className="card" style={{ textAlign: 'center' }}>
                  <div style={{ width: 64, height: 64, borderRadius: '50%', background: `linear-gradient(135deg, ${m.color}33, transparent)`, border: `2px solid ${m.color}`, display: 'flex', alignItems: 'center', justifyContent: 'center', margin: '0 auto 16px', fontSize: '1.4rem', fontWeight: 800, color: m.color }}>{m.initial}</div>
                  <h4 style={{ marginBottom: 8 }}>{m.name}</h4>
                  <p style={{ fontSize: '0.88rem', lineHeight: 1.7 }}>{m.desc}</p>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* ── CTA ── */}
        <section style={{ padding: '0 0 100px' }}>
          <div className="container-sm">
            <div className="card" style={{ textAlign: 'center', padding: '60px 40px', background: 'linear-gradient(135deg, rgba(0,212,255,0.08), rgba(168,85,247,0.08))', borderColor: 'rgba(0,212,255,0.2)' }}>
              <div style={{ fontSize: '2.5rem', marginBottom: 16 }}>🛡</div>
              <h2 style={{ marginBottom: 12 }}>Start protecting your environment</h2>
              <p style={{ marginBottom: 28, maxWidth: 440, margin: '0 auto 28px' }}>Create a free account to save scan history, get email alerts, and access the full admin dashboard.</p>
              <div style={{ display: 'flex', gap: 12, justifyContent: 'center', flexWrap: 'wrap' }}>
                <Link href="/auth/register" className="btn btn-primary btn-lg">Create Free Account</Link>
                <Link href="/scan" className="btn btn-ghost btn-lg">Try Without Signing Up</Link>
              </div>
            </div>
          </div>
        </section>

      </div>
    </div>
  );
}
