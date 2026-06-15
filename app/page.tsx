'use client';
import Link from 'next/link';
import Navbar from '@/components/Navbar';

const features = [
  {
    icon: '🔍',
    title: 'File Hash Analysis',
    desc: 'Instantly compute MD5, SHA-1, and SHA-256 hashes and cross-reference with global threat intelligence databases.',
    color: 'var(--accent)',
  },
  {
    icon: '📧',
    title: 'Email Forensics',
    desc: 'Analyze raw email headers, verify SPF, DKIM, and DMARC records, and detect phishing indicators.',
    color: 'var(--purple)',
  },
  {
    icon: '🌐',
    title: 'URL Scanner',
    desc: 'Submit suspicious URLs for analysis and get instant OSINT reports linking to VirusTotal and Hybrid Analysis.',
    color: 'var(--success)',
  },
  {
    icon: '⚡',
    title: 'Real-Time Results',
    desc: 'Get comprehensive threat reports in seconds with risk scoring, metadata extraction, and detailed findings.',
    color: 'var(--warning)',
  },
  {
    icon: '🗂',
    title: 'Scan History',
    desc: 'Track all your past submissions with full result history. Registered users get access to rich analytics.',
    color: 'var(--danger)',
  },
  {
    icon: '🔐',
    title: 'Role-Based Access',
    desc: 'Guest, User, and Admin roles with tailored features. Guests get results via email, Users get full dashboards.',
    color: 'var(--accent)',
  },
];

const engines = [
  { name: 'VirusTotal', icon: '🧬', desc: '70+ AV engines' },
  { name: 'Hybrid Analysis', icon: '🔬', desc: 'Sandbox reports' },
  { name: 'Static Analysis', icon: '📦', desc: 'Metadata & magic bytes' },
  { name: 'Email Headers', icon: '✉️', desc: 'SPF / DKIM / DMARC' },
];

export default function HomePage() {
  return (
    <div>
      <Navbar />
      <div className="page-wrap">
        {/* ── Hero ── */}
        <section className="hero">
          <div className="hero-bg" />
          <div className="hero-grid" />
          <div className="container hero-content animate-fadeInUp">
            <div className="hero-eyebrow">
              <span>🛡</span> Next-Gen Malware Intelligence Platform
            </div>
            <h1 className="hero-title">
              Scan. Analyze.<br />
              <span>Stay Protected.</span>
            </h1>
            <p className="hero-desc">
              Upload files, paste emails, or submit URLs — ThreatScope orchestrates multiple analysis engines
              to give you an instant, comprehensive threat report.
            </p>
            <div className="hero-actions">
              <Link href="/scan" className="btn btn-primary btn-lg">
                🔍 Start Scanning
              </Link>
              <Link href="/auth/register" className="btn btn-secondary btn-lg">
                Create Free Account
              </Link>
            </div>

            <div className="hero-stats">
              <div className="stat-item">
                <div className="stat-value">70+</div>
                <div className="stat-label">Analysis Engines</div>
              </div>
              <div className="stat-item">
                <div className="stat-value">3</div>
                <div className="stat-label">Scan Types</div>
              </div>
              <div className="stat-item">
                <div className="stat-value">&lt;5s</div>
                <div className="stat-label">Average Report Time</div>
              </div>
              <div className="stat-item">
                <div className="stat-value">Free</div>
                <div className="stat-label">No API Key Required</div>
              </div>
            </div>
          </div>
        </section>

        {/* ── Analysis Engines ── */}
        <section className="section" style={{ paddingTop: 0 }}>
          <div className="container">
            <div className="card card-glow" style={{ padding: '36px' }}>
              <h3 style={{ textAlign: 'center', marginBottom: 28, color: 'var(--text-secondary)', fontWeight: 600, fontSize: '0.85rem', textTransform: 'uppercase', letterSpacing: '0.1em' }}>
                Powered By
              </h3>
              <div className="grid-4">
                {engines.map((e) => (
                  <div key={e.name} style={{ textAlign: 'center', padding: '16px' }}>
                    <div style={{ fontSize: '2rem', marginBottom: 8 }}>{e.icon}</div>
                    <div style={{ fontWeight: 700, fontSize: '0.95rem', color: 'var(--text-primary)' }}>{e.name}</div>
                    <div style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>{e.desc}</div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </section>

        {/* ── Features Grid ── */}
        <section className="section">
          <div className="container">
            <div className="section-header">
              <h2>Everything You Need to Detect Threats</h2>
              <p>A complete malware analysis toolkit — no install required.</p>
            </div>
            <div className="grid-3">
              {features.map((f, i) => (
                <div
                  key={f.title}
                  className="card animate-fadeInUp"
                  style={{ animationDelay: `${i * 0.08}s`, opacity: 0 }}
                >
                  <div style={{
                    width: 48, height: 48, borderRadius: '50%',
                    background: `color-mix(in srgb, ${f.color} 15%, transparent)`,
                    border: `1px solid color-mix(in srgb, ${f.color} 30%, transparent)`,
                    display: 'flex', alignItems: 'center', justifyContent: 'center',
                    fontSize: '1.4rem', marginBottom: 16,
                  }}>
                    {f.icon}
                  </div>
                  <h3 style={{ marginBottom: 8 }}>{f.title}</h3>
                  <p style={{ fontSize: '0.9rem' }}>{f.desc}</p>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* ── How it Works ── */}
        <section className="section" style={{ background: 'rgba(255,255,255,0.01)', borderTop: '1px solid var(--border)', borderBottom: '1px solid var(--border)' }}>
          <div className="container">
            <div className="section-header">
              <h2>How ThreatScope Works</h2>
              <p>From upload to report in three simple steps.</p>
            </div>
            <div className="grid-3" style={{ alignItems: 'start' }}>
              {[
                { step: '01', title: 'Submit Your Sample', desc: 'Upload a file, paste a URL, or copy-paste a raw email into ThreatScope\'s secure portal.', icon: '📤' },
                { step: '02', title: 'Multi-Engine Analysis', desc: 'We compute hashes, extract metadata, parse headers, and generate instant OSINT links to VirusTotal and Hybrid Analysis.', icon: '⚙️' },
                { step: '03', title: 'Comprehensive Report', desc: 'Get a full threat breakdown with risk scores, hashes, metadata, and direct links to community analysis results.', icon: '📊' },
              ].map((s) => (
                <div key={s.step} className="card" style={{ position: 'relative', overflow: 'hidden' }}>
                  <div style={{
                    position: 'absolute', top: 16, right: 20,
                    fontSize: '3.5rem', fontWeight: 900, opacity: 0.04,
                    color: 'var(--accent)', lineHeight: 1,
                  }}>{s.step}</div>
                  <div style={{ fontSize: '2rem', marginBottom: 16 }}>{s.icon}</div>
                  <div style={{ fontSize: '0.75rem', fontWeight: 700, color: 'var(--accent)', letterSpacing: '0.1em', textTransform: 'uppercase', marginBottom: 8 }}>
                    Step {s.step}
                  </div>
                  <h3 style={{ marginBottom: 10 }}>{s.title}</h3>
                  <p style={{ fontSize: '0.9rem' }}>{s.desc}</p>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* ── User Tiers ── */}
        <section className="section">
          <div className="container">
            <div className="section-header">
              <h2>Access Levels</h2>
              <p>Flexible access for every type of user.</p>
            </div>
            <div className="grid-3">
              {[
                {
                  icon: '👤', title: 'Guest', color: 'var(--text-secondary)',
                  features: ['Upload files & URLs', 'Email analysis', 'Receive results via email', 'View OSINT links'],
                  note: 'No account needed',
                  badge: 'Free',
                },
                {
                  icon: '🧑‍💻', title: 'User', color: 'var(--accent)',
                  features: ['Everything in Guest', 'Full scan history', 'Detailed metadata reports', 'Hash comparison', 'Saved submissions'],
                  note: 'Free registration',
                  badge: 'Recommended',
                },
                {
                  icon: '🔑', title: 'Admin', color: 'var(--purple)',
                  features: ['Everything in User', 'Platform-wide scan logs', 'User management', 'Statistics dashboard', 'System health monitoring'],
                  note: 'Invite-only',
                  badge: 'Admin',
                },
              ].map((tier) => (
                <div key={tier.title} className={`card ${tier.title === 'User' ? 'card-glow' : ''}`} style={{ position: 'relative' }}>
                  <div style={{ position: 'absolute', top: 20, right: 20 }}>
                    <span className={`badge ${tier.title === 'User' ? 'badge-accent' : tier.title === 'Admin' ? 'badge-purple' : 'badge-muted'}`}>
                      {tier.badge}
                    </span>
                  </div>
                  <div style={{ fontSize: '2.4rem', marginBottom: 12 }}>{tier.icon}</div>
                  <h3 style={{ color: tier.color, marginBottom: 6 }}>{tier.title}</h3>
                  <p style={{ fontSize: '0.8rem', marginBottom: 20 }}>{tier.note}</p>
                  <ul style={{ listStyle: 'none', display: 'flex', flexDirection: 'column', gap: 10 }}>
                    {tier.features.map((f) => (
                      <li key={f} style={{ display: 'flex', alignItems: 'center', gap: 10, fontSize: '0.88rem', color: 'var(--text-secondary)' }}>
                        <span style={{ color: 'var(--success)', fontWeight: 700 }}>✓</span> {f}
                      </li>
                    ))}
                  </ul>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* ── CTA ── */}
        <section className="section" style={{ paddingBottom: 100 }}>
          <div className="container-sm" style={{ textAlign: 'center' }}>
            <div className="card card-glow" style={{ padding: '60px 40px' }}>
              <div style={{ fontSize: '3rem', marginBottom: 16 }}>🛡</div>
              <h2 style={{ marginBottom: 16 }}>Ready to Analyze Your First File?</h2>
              <p style={{ marginBottom: 32, fontSize: '1rem' }}>No account required to get started. Upload a file and get your first threat report in seconds.</p>
              <div className="flex gap-16" style={{ justifyContent: 'center' }}>
                <Link href="/scan" className="btn btn-primary btn-lg">Start Free Scan →</Link>
                <Link href="/auth/register" className="btn btn-secondary btn-lg">Create Account</Link>
              </div>
            </div>
          </div>
        </section>

        {/* ── Footer ── */}
        <footer style={{ borderTop: '1px solid var(--border)', padding: '32px 0', background: 'rgba(255,255,255,0.01)' }}>
          <div className="container flex-between" style={{ flexWrap: 'wrap', gap: 16 }}>
            <div className="nav-logo" style={{ fontSize: '1rem' }}>🛡 ThreatScope</div>
            <p style={{ fontSize: '0.8rem' }}>Multi-Engine Malware Scanning Platform</p>
            <div className="flex gap-16" style={{ fontSize: '0.82rem' }}>
              <Link href="/scan" className="nav-link" style={{ padding: '4px 0' }}>New Scan</Link>
              <Link href="/about" className="nav-link" style={{ padding: '4px 0' }}>About</Link>
              <Link href="/auth/login" className="nav-link" style={{ padding: '4px 0' }}>Sign In</Link>
            </div>
          </div>
        </footer>
      </div>
    </div>
  );
}
