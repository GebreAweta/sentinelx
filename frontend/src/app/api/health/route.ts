import { NextResponse } from 'next/server';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

/** BFF liveness probe used by the Compose healthcheck. Contains no secrets. */
export function GET() {
  return NextResponse.json(
    { status: 'ok', service: 'sentinelx-frontend', time: new Date().toISOString() },
    { headers: { 'Cache-Control': 'no-store' } },
  );
}
