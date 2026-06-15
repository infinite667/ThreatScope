import type { Metadata } from "next";
import "./globals.css";
import { Providers } from "@/components/Providers";

export const metadata: Metadata = {
  title: "ThreatScope — Multi-Engine Malware & File Analysis Platform",
  description: "Upload files, URLs, or paste emails to scan for malware, phishing indicators, and malicious artifacts using multiple analysis engines.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>
        <Providers>{children}</Providers>
      </body>
    </html>
  );
}
