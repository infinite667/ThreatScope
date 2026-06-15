import nodemailer from 'nodemailer';

// Create reusable transporter using iFastNet cPanel SMTP settings
const transporter = nodemailer.createTransport({
  host: process.env.SMTP_HOST,
  port: Number(process.env.SMTP_PORT ?? 465),
  secure: process.env.SMTP_SECURE === 'true',
  auth: {
    user: process.env.SMTP_USER,
    pass: process.env.SMTP_PASS,
  },
  tls: {
    rejectUnauthorized: false, // Required for some cPanel shared hosting configs
  },
});

// ── Send Guest Scan Result Email ──────────────────────────────────────────
export async function sendGuestScanEmail(to: string, scanData: {
  id: string;
  filename?: string;
  url?: string;
  type: string;
  riskScore: number;
  riskLabel: string;
  md5: string;
  sha1: string;
  sha256: string;
  vtUrl: string;
  haUrl: string;
  timestamp: string;
}) {
  const riskColor = scanData.riskLabel === 'MALICIOUS' ? '#ff4757'
    : scanData.riskLabel === 'SUSPICIOUS' ? '#ffa502' : '#2ed573';

  const riskEmoji = scanData.riskLabel === 'MALICIOUS' ? '🔴'
    : scanData.riskLabel === 'SUSPICIOUS' ? '🟡' : '🟢';

  const subject = `ThreatScope Scan Report — ${riskEmoji} ${scanData.riskLabel}`;

  const html = `
<!DOCTYPE html>
<html>
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>ThreatScope Scan Report</title>
</head>
<body style="margin:0;padding:0;background:#080b12;font-family:'Segoe UI',Arial,sans-serif;color:#e8edf5;">
  <div style="max-width:600px;margin:0 auto;padding:40px 20px;">
    
    <!-- Header -->
    <div style="text-align:center;margin-bottom:32px;">
      <h1 style="font-size:24px;font-weight:900;background:linear-gradient(135deg,#00d4ff,#0066ff);-webkit-background-clip:text;-webkit-text-fill-color:transparent;margin:0 0 8px;">
        🛡 ThreatScope
      </h1>
      <p style="color:#7a8394;font-size:14px;margin:0;">Multi-Engine Malware Analysis Platform</p>
    </div>

    <!-- Risk Card -->
    <div style="background:rgba(255,255,255,0.04);border:1px solid rgba(255,255,255,0.08);border-radius:16px;padding:32px;margin-bottom:20px;">
      <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:24px;">
        <h2 style="font-size:18px;margin:0;">Scan Report</h2>
        <span style="background:${riskColor}22;color:${riskColor};border:1px solid ${riskColor}44;padding:6px 14px;border-radius:99px;font-size:13px;font-weight:700;">
          ${riskEmoji} ${scanData.riskLabel}
        </span>
      </div>

      <!-- Risk Score Bar -->
      <div style="margin-bottom:24px;">
        <div style="display:flex;justify-content:space-between;margin-bottom:8px;">
          <span style="font-size:13px;color:#7a8394;">Risk Score</span>
          <span style="font-size:13px;font-weight:700;color:${riskColor};">${scanData.riskScore} / 100</span>
        </div>
        <div style="height:8px;background:rgba(255,255,255,0.06);border-radius:99px;overflow:hidden;">
          <div style="width:${scanData.riskScore}%;height:100%;background:${riskColor};border-radius:99px;"></div>
        </div>
      </div>

      <!-- Sample Info -->
      <table style="width:100%;border-collapse:collapse;">
        ${scanData.filename ? `
        <tr>
          <td style="padding:8px 0;color:#7a8394;font-size:12px;text-transform:uppercase;letter-spacing:0.05em;width:100px;">Filename</td>
          <td style="padding:8px 0;font-weight:600;font-size:14px;">${scanData.filename}</td>
        </tr>` : ''}
        ${scanData.url ? `
        <tr>
          <td style="padding:8px 0;color:#7a8394;font-size:12px;text-transform:uppercase;">URL</td>
          <td style="padding:8px 0;font-weight:600;font-size:13px;word-break:break-all;">${scanData.url}</td>
        </tr>` : ''}
        <tr>
          <td style="padding:8px 0;color:#7a8394;font-size:12px;text-transform:uppercase;">Scan Type</td>
          <td style="padding:8px 0;font-weight:600;font-size:14px;">${scanData.type.toUpperCase()}</td>
        </tr>
        <tr>
          <td style="padding:8px 0;color:#7a8394;font-size:12px;text-transform:uppercase;">Scanned At</td>
          <td style="padding:8px 0;font-weight:600;font-size:14px;">${new Date(scanData.timestamp).toLocaleString()}</td>
        </tr>
      </table>
    </div>

    <!-- Hashes -->
    <div style="background:rgba(255,255,255,0.04);border:1px solid rgba(255,255,255,0.08);border-radius:16px;padding:24px;margin-bottom:20px;">
      <h3 style="font-size:15px;margin:0 0 16px;">🔑 File Hashes</h3>
      ${[['MD5', scanData.md5], ['SHA-1', scanData.sha1], ['SHA-256', scanData.sha256]].map(([label, val]) => `
      <div style="margin-bottom:12px;">
        <span style="background:rgba(255,255,255,0.06);color:#7a8394;padding:2px 8px;border-radius:4px;font-size:11px;font-weight:700;margin-right:8px;">${label}</span>
        <code style="font-family:'Courier New',monospace;font-size:12px;color:#a0aec0;word-break:break-all;">${val}</code>
      </div>`).join('')}
    </div>

    <!-- OSINT Links -->
    <div style="background:rgba(255,255,255,0.04);border:1px solid rgba(255,255,255,0.08);border-radius:16px;padding:24px;margin-bottom:32px;">
      <h3 style="font-size:15px;margin:0 0 12px;">🌐 View Full Analysis</h3>
      <p style="color:#7a8394;font-size:13px;margin:0 0 16px;">Click the links below to view detailed community analysis from leading threat intelligence platforms.</p>
      <div style="display:flex;gap:12px;flex-wrap:wrap;">
        <a href="${scanData.vtUrl}" style="background:linear-gradient(135deg,#00d4ff,#0066ff);color:#000;padding:10px 20px;border-radius:8px;text-decoration:none;font-weight:700;font-size:13px;">🧬 VirusTotal ↗</a>
        <a href="${scanData.haUrl}" style="background:rgba(255,255,255,0.08);color:#e8edf5;padding:10px 20px;border-radius:8px;text-decoration:none;font-weight:700;font-size:13px;border:1px solid rgba(255,255,255,0.15);">🔬 Hybrid Analysis ↗</a>
      </div>
    </div>

    <!-- Register CTA -->
    <div style="text-align:center;padding:24px;background:rgba(0,212,255,0.05);border:1px solid rgba(0,212,255,0.15);border-radius:16px;margin-bottom:32px;">
      <p style="color:#7a8394;font-size:13px;margin:0 0 12px;">Create a free ThreatScope account for full scan history, detailed reports, and more.</p>
      <a href="${process.env.APP_URL}/auth/register" style="background:linear-gradient(135deg,#00d4ff,#0066ff);color:#000;padding:12px 28px;border-radius:10px;text-decoration:none;font-weight:700;font-size:14px;">Create Free Account →</a>
    </div>

    <!-- Footer -->
    <p style="text-align:center;color:#4a5568;font-size:12px;">
      This report was sent because a file was scanned using your email address.<br>
      © ${new Date().getFullYear()} ThreatScope · <a href="${process.env.APP_URL}" style="color:#00d4ff;">threatscope</a>
    </p>
  </div>
</body>
</html>`;

  await transporter.sendMail({
    from: process.env.SMTP_FROM,
    to,
    subject,
    html,
  });
}

// ── Verify SMTP connection ────────────────────────────────────────────────
export async function verifySmtp() {
  return transporter.verify();
}
