import { NextResponse } from 'next/server';
import { auth } from '@/auth';
import { prisma } from '@/lib/prisma';

export async function GET() {
  try {
    const session = await auth();
    if (!session?.user || (session.user as any).role !== 'ADMIN') {
      return NextResponse.json({ error: 'Forbidden.' }, { status: 403 });
    }

    const [users, scans, maliciousCount, suspiciousCount] = await Promise.all([
      prisma.user.findMany({
        select: {
          id: true, name: true, email: true, role: true, createdAt: true,
          _count: { select: { scans: true } },
        },
        orderBy: { createdAt: 'desc' },
      }),
      prisma.scan.findMany({
        take: 50,
        orderBy: { createdAt: 'desc' },
        include: { user: { select: { name: true, email: true } } },
        // analysisJson included by default (all scalar fields are returned)
      }),
      prisma.scan.count({ where: { riskLabel: 'MALICIOUS' } }),
      prisma.scan.count({ where: { riskLabel: 'SUSPICIOUS' } }),
    ]);

    return NextResponse.json({ users, scans, maliciousCount, suspiciousCount });
  } catch (err: any) {
    console.error('Admin API error:', err);
    return NextResponse.json({ error: 'Internal server error.' }, { status: 500 });
  }
}

// Admin: update user role
export async function PATCH(request: Request) {
  try {
    const session = await auth();
    if (!session?.user || (session.user as any).role !== 'ADMIN') {
      return NextResponse.json({ error: 'Forbidden.' }, { status: 403 });
    }

    const { userId, role } = await request.json();
    const updated = await prisma.user.update({
      where: { id: userId },
      data: { role },
    });

    return NextResponse.json({ id: updated.id, role: updated.role });
  } catch (err: any) {
    return NextResponse.json({ error: 'Internal server error.' }, { status: 500 });
  }
}

// Admin: delete user or clear scans
export async function DELETE(request: Request) {
  try {
    const session = await auth();
    if (!session?.user || (session.user as any).role !== 'ADMIN') {
      return NextResponse.json({ error: 'Forbidden.' }, { status: 403 });
    }

    const body = await request.json();
    if (body.action === 'clear_scans') {
      await prisma.scan.deleteMany({});
      return NextResponse.json({ success: true, cleared: true });
    }

    if (body.userId) {
      await prisma.user.delete({ where: { id: body.userId } });
      return NextResponse.json({ success: true });
    }
    
    return NextResponse.json({ error: 'Invalid action.' }, { status: 400 });
  } catch (err: any) {
    return NextResponse.json({ error: 'Internal server error.' }, { status: 500 });
  }
}
