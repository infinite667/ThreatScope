'use client';
import Navbar from '@/components/Navbar';
import Link from 'next/link';
import { useState } from 'react';
import { useRouter } from 'next/navigation';

export default function RegisterPage() {
  const [form, setForm] = useState({ name: '', email: '', password: '', confirm: '' });
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [success, setSuccess] = useState(false);
  const router = useRouter();

  const update = (k: string, v: string) => setForm(f => ({ ...f, [k]: v }));

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setError('');
    setSuccess(false);

    if (form.password !== form.confirm) {
      setError('Passwords do not match.');
      setLoading(false);
      return;
    }

    try {
      const res = await fetch('/api/auth/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: form.name,
          email: form.email,
          password: form.password,
        }),
      });

      const data = await res.json();

      if (!res.ok) {
        setError(data.error || 'Registration failed. Please try again.');
      } else {
        setSuccess(true);
        setTimeout(() => {
          router.push('/auth/login');
        }, 1500);
      }
    } catch (err: any) {
      setError('An error occurred. Please try again.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div>
      <Navbar />
      <div className="page-wrap" style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', minHeight: '100vh' }}>
        <div className="hero-bg" style={{ position: 'fixed' }} />
        <div className="hero-grid" style={{ position: 'fixed' }} />
        <div className="container-sm animate-fadeInUp" style={{ maxWidth: 460, position: 'relative', zIndex: 1, padding: '40px 0' }}>
          <div className="card card-glow" style={{ padding: '48px 40px' }}>
            <div style={{ textAlign: 'center', marginBottom: 36 }}>
              <Link href="/" className="nav-logo" style={{ fontSize: '1.5rem', textDecoration: 'none', display: 'block', marginBottom: 12 }}>🛡 ThreatScope</Link>
              <h2 style={{ fontSize: '1.5rem', marginBottom: 8 }}>Create your account</h2>
              <p style={{ fontSize: '0.9rem' }}>Join ThreatScope for full scan history and detailed reports.</p>
            </div>

            {error && (
              <div className="alert alert-danger" style={{ marginBottom: 20 }}>
                <span>⚠️ {error}</span>
              </div>
            )}

            {success && (
              <div className="alert alert-success" style={{ marginBottom: 20 }}>
                <span>✅ Registration successful! Redirecting to login...</span>
              </div>
            )}

            <form onSubmit={handleSubmit} style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
              <div className="form-group">
                <label className="form-label" htmlFor="reg-name">Full Name</label>
                <input id="reg-name" type="text" className="input" placeholder="John Doe" value={form.name} onChange={e => update('name', e.target.value)} required />
              </div>
              <div className="form-group">
                <label className="form-label" htmlFor="reg-email">Email Address</label>
                <input id="reg-email" type="email" className="input" placeholder="you@example.com" value={form.email} onChange={e => update('email', e.target.value)} required />
              </div>
              <div className="form-group">
                <label className="form-label" htmlFor="reg-password">Password</label>
                <input id="reg-password" type="password" className="input" placeholder="Min. 8 characters" value={form.password} onChange={e => update('password', e.target.value)} required minLength={8} />
              </div>
              <div className="form-group">
                <label className="form-label" htmlFor="reg-confirm">Confirm Password</label>
                <input id="reg-confirm" type="password" className="input" placeholder="Re-enter password" value={form.confirm} onChange={e => update('confirm', e.target.value)} required />
                {form.confirm && form.password !== form.confirm && (
                  <span className="form-error">Passwords do not match</span>
                )}
              </div>

              <button id="register-submit" type="submit" className="btn btn-primary" style={{ justifyContent: 'center', width: '100%', padding: '14px', marginTop: 4 }}
                disabled={loading || (!!form.confirm && form.password !== form.confirm)}>
                {loading ? <><div className="spinner" /> Creating account…</> : 'Create Account →'}
              </button>
            </form>

            <div className="divider-text" style={{ margin: '24px 0' }}>or</div>

            <Link href="/scan" className="btn btn-secondary" style={{ width: '100%', justifyContent: 'center' }}>
              👤 Continue as Guest
            </Link>

            <p style={{ textAlign: 'center', marginTop: 20, fontSize: '0.875rem' }}>
              Already have an account? <Link href="/auth/login">Sign in →</Link>
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}
