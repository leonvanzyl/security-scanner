import { NextResponse } from 'next/server';

export async function GET() {
  return NextResponse.json({
    env: process.env,
    cwd: process.cwd(),
    platform: process.platform,
    node: process.version,
    uptime: process.uptime(),
  });
}
