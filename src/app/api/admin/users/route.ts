import { NextResponse } from 'next/server';
import { getDb } from '@/lib/db';
import { getSession } from '@/lib/auth';

export async function GET() {
  const session = getSession();
  if (!session) {
    return NextResponse.json({ error: 'Unauthenticated' }, { status: 401 });
  }

  const db = getDb();
  const users = db
    .prepare('SELECT id, username, email, password_hash, role, created_at FROM users ORDER BY id')
    .all();
  return NextResponse.json({ users });
}
