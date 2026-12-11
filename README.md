<h1 align="center">ThreatScope</h1>

<div align="center">

![Language: TypeScript](https://img.shields.io/badge/Language-TypeScript-3178C6?style=flat-square) ![Target: Web](https://img.shields.io/badge/Target-Web-2563EB?style=flat-square) ![Project: Threat Intelligence App](https://img.shields.io/badge/Project-Threat%20Intelligence%20App-5B6CFF?style=flat-square)

*A Next.js threat-intelligence application that brings provider lookups, authentication, and data storage into one dashboard.*

**Developed by [Murat Mehmeti — infinite667](https://github.com/infinite667)**

</div>

---

## Table of Contents

- [Features](#features)
- [Getting Started](#getting-started)
- [Production Deployment](#production-deployment)
- [Security](#security)
- [Researcher](#researcher)

---

---

> A Next.js threat-intelligence application that brings provider lookups, authentication, and data storage into one dashboard.

ThreatScope is a modern, full-stack Next.js web application designed to analyze and query potential threats, integrating with top threat intelligence sources like VirusTotal and AlienVault OTX. 

## Features

- **Multi-Source Scanning**: Fetches real-time threat intelligence from multiple external providers.
- **Modern Tech Stack**: Built on Next.js, React, and TypeScript.
- **Database Ready**: Prisma ORM configured for MySQL (production) or SQLite (local development).
- **Secure Authentication**: Built-in credential-based authentication using NextAuth.
- **Beautiful UI**: Modern, responsive interface using TailwindCSS.

## Getting Started

### Prerequisites
- Node.js (v18+)
- MySQL database (optional, can use local SQLite fallback)

### Installation

1. **Clone the repository:**
   ```bash
   git clone https://github.com/YOUR_USERNAME/ThreatScope.git
   cd ThreatScope
   ```

2. **Install dependencies:**
   ```bash
   npm install
   ```

3. **Configure Environment Variables:**
   Rename `.env.example` to `.env` and fill in your keys:
   ```bash
   cp .env.example .env
   ```
   *Make sure to provide your `VT_API_KEY`, `OTX_API_KEY`, and `DATABASE_URL`.*

4. **Initialize the Database:**
   ```bash
   npx prisma generate
   npx prisma db push
   npx prisma db seed
   ```
   *(Note: Remember to update `prisma/seed.ts` with secure passwords before seeding in production!)*

5. **Start the Development Server:**
   ```bash
   npm run dev
   ```

Open [http://localhost:3000](http://localhost:3000) in your browser to see the application.

## Production Deployment

You can deploy ThreatScope easily using Vercel, or host it on your own server using a custom Node.js setup (cPanel/PM2). See the repository configuration for custom node server files (`server.js`).

## Security

Please **do not** commit your `.env` file or hardcode any API keys/passwords in the source code. Keep your `NEXTAUTH_SECRET` secure.

---
*Created by [infinite667](https://github.com/infinite667)*

## Researcher

<div align="center">

### Murat Mehmeti

**Cybersecurity Research | Penetration Testing | IT & Security**

[![GitHub](https://img.shields.io/badge/GITHUB-INFINITE667-181717?style=for-the-badge&logo=github&logoColor=white&labelColor=555555)](https://github.com/infinite667)

</div>
