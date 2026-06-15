// app/api/scan/share/route.ts — Public read-only scan sharing
import { NextRequest, NextResponse } from 'next/server';
import { prisma } from '@/lib/prisma';

// GET /api/scan/share?id=<scanId> — fetch a scan by ID (public, no auth required)
export async function GET(request: NextRequest) {
  const { searchParams } = new URL(request.url);
  const id = searchParams.get('id');
  if (!id) return NextResponse.json({ error: 'Missing scan ID.' }, { status: 400 });

  try {
    const scan = await prisma.scan.findUnique({ where: { id } });
    if (!scan) return NextResponse.json({ error: 'Scan not found.' }, { status: 404 });

    // Return a sanitised public view (no userId / guestEmail)
    const analysis = scan.analysisJson ? JSON.parse(scan.analysisJson) : {};
    return NextResponse.json({
      id:         scan.id,
      type:       scan.type,
      riskScore:  scan.riskScore,
      riskLabel:  scan.riskLabel,
      createdAt:  scan.createdAt,
      analysis,
    });
  } catch (err) {
    console.error('Share fetch error:', err);
    return NextResponse.json({ error: 'Internal server error.' }, { status: 500 });
  }
}
