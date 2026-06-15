import { NextRequest, NextResponse } from 'next/server';
import { urlscanGetResult } from '@/lib/scanners';

export async function GET(request: NextRequest) {
  try {
    const { searchParams } = new URL(request.url);
    const uuid = searchParams.get('uuid');

    if (!uuid) {
      return NextResponse.json({ error: 'Missing UUID parameter.' }, { status: 400 });
    }

    const result = await urlscanGetResult(uuid);

    if (!result) {
      // urlscanGetResult returns null if processing or error. 
      // It's safe to return 202 Accepted meaning 'still processing'.
      return NextResponse.json({ status: 'pending' }, { status: 202 });
    }

    return NextResponse.json({ status: 'done', result });
  } catch (err: any) {
    console.error('URLScan poll error:', err);
    return NextResponse.json({ error: 'Internal server error.' }, { status: 500 });
  }
}
