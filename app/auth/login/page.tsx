'use client';
import Navbar from '@/components/Navbar';
import Link from 'next/link';
import { useState, useEffect } from 'react';
import { signIn } from 'next-auth/react';
import { useRouter } from 'next/navigation';

export default function LoginPage() {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const router = useRouter();

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const err = params.get('error');
    if (err) {
      if (err === 'CredentialsSignin') {
        setError('Invalid email or password.');
      } else if (err === 'Configuration') {
        setError('Authentication configuration error. Please check environment variables.');
      } else {
        setError(err);
      }
    }
  }, []);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setError('');

    try {
      const res = await signIn('credentials', {
        email,
        password,
        redirect: false,
      });

      if (res?.error) {
        if (res.error === 'CredentialsSignin' || res.code === 'credentials') {
          setError('Invalid email or password.');
        } else {
          setError(res.error);
        }
      } else {
        router.push('/');
        router.refresh();
      }
    } catch (err: any) {
      setError('An unexpected error occurred. Please try again.');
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
        <div className="container-sm animate-fadeInUp" style={{ maxWidth: 440, position: 'relative', zIndex: 1 }}>
          <div className="card card-glow" style={{ padding: '48px 40px' }}>
            <div style={{ textAlign: 'center', marginBottom: 36 }}>
              <Link href="/" className="nav-logo" style={{ fontSize: '1.5rem', textDecoration: 'none', display: 'block', marginBottom: 12 }}>🛡 ThreatScope</Link>
              <h2 style={{ fontSize: '1.5rem', marginBottom: 8 }}>Welcome back</h2>
              <p style={{ fontSize: '0.9rem' }}>Sign in to access your full dashboard</p>
            </div>

            {error && (
              <div className="alert alert-danger" style={{ marginBottom: 20 }}>
                <span>⚠️ {error}</span>
              </div>
            )}

            <form onSubmit={handleSubmit} style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
              <div className="form-group">
                <label className="form-label" htmlFor="login-email">Email Address</label>
                <input id="login-email" type="email" className="input" placeholder="you@example.com" value={email} onChange={e => setEmail(e.target.value)} required />
              </div>
              <div className="form-group">
                <label className="form-label" htmlFor="login-password">Password</label>
                <input id="login-password" type="password" className="input" placeholder="••••••••" value={password} onChange={e => setPassword(e.target.value)} required />
                <a href="#" className="form-hint" style={{ textAlign: 'right', color: 'var(--accent)' }}>Forgot password?</a>
              </div>
              <button id="login-submit" type="submit" className="btn btn-primary" style={{ justifyContent: 'center', width: '100%', padding: '14px' }} disabled={loading}>
                {loading ? <><div className="spinner" /> Signing in…</> : 'Sign In →'}
              </button>
            </form>

            <div className="divider-text" style={{ margin: '28px 0' }}>or continue as</div>

            <Link href="/scan" className="btn btn-secondary" style={{ width: '100%', justifyContent: 'center' }}>
              👤 Guest (receive results by email)
            </Link>

            <p style={{ textAlign: 'center', marginTop: 24, fontSize: '0.875rem' }}>
              Don&apos;t have an account? <Link href="/auth/register">Create one free →</Link>
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}
