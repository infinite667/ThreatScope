'use client';
import Link from 'next/link';
import { useState, useEffect } from 'react';
import { useSession, signOut } from 'next-auth/react';

export default function Navbar() {
  const [menuOpen, setMenuOpen] = useState(false);
  const { data: session } = useSession();
  const [theme, setTheme] = useState<'dark' | 'light'>('dark');

  useEffect(() => {
    const saved = localStorage.getItem('ts-theme') as 'dark' | 'light' | null;
    if (saved) setTheme(saved);
  }, []);

  useEffect(() => {
    localStorage.setItem('ts-theme', theme);
    document.documentElement.setAttribute('data-theme', theme);
  }, [theme]);

  return (
    <nav className="navbar">
      <div className="container flex-between" style={{ width: '100%' }}>
        <Link href="/" className="nav-logo" style={{ textDecoration: 'none' }}>
          🛡 ThreatScope
        </Link>

        <div className="nav-links">
          <Link href="/" className="nav-link">Home</Link>
          <Link href="/scan" className="nav-link">New Scan</Link>
          <Link href="/vulnerability" className="nav-link" style={{ color: 'var(--warning)' }}>🔎 Vulnerabilities</Link>
          <Link href="/history" className="nav-link">History</Link>
          <Link href="/about" className="nav-link">About</Link>
          {(session?.user as any)?.role === 'ADMIN' && (
            <Link href="/admin" className="nav-link" style={{ color: 'var(--purple)', fontWeight: 600 }}>Admin</Link>
          )}
        </div>

        <div className="flex gap-8" style={{ alignItems: 'center' }}>
          {/* Theme toggle — always visible */}
          <button
            onClick={() => setTheme(t => t === 'dark' ? 'light' : 'dark')}
            className="btn btn-ghost btn-sm"
            title={theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode'}
            style={{ fontSize: '1rem', padding: '6px 10px', minWidth: 'unset' }}
          >
            {theme === 'dark' ? '☀️' : '🌙'}
          </button>

          {session ? (
            <>
              <Link href={((session.user as any)?.role === 'ADMIN') ? '/admin' : '/history'} className="btn btn-ghost btn-sm">Dashboard</Link>
              <button onClick={() => signOut({ callbackUrl: '/' })} className="btn btn-secondary btn-sm">Sign Out</button>
            </>
          ) : (
            <>
              <Link href="/auth/login" className="btn btn-ghost btn-sm">Sign In</Link>
              <Link href="/auth/register" className="btn btn-primary btn-sm">Get Started</Link>
            </>
          )}
        </div>
      </div>
    </nav>
  );
}
