import { NextRequest, NextResponse } from 'next/server';
import { getDb } from '@/lib/db';
import { getSession } from '@/lib/auth';

export async function GET() {
  const db = getDb();
  const rows = db
    .prepare(
      `SELECT n.id, n.title, n.body, n.created_at, u.username
       FROM notes n JOIN users u ON u.id = n.user_id
       WHERE n.is_public = 1
       ORDER BY n.created_at DESC
       LIMIT 50`
    )
    .all();
  return NextResponse.json({ notes: rows });
}

export async function POST(req: NextRequest) {
  const session = getSession();
  if (!session) return NextResponse.json({ error: 'Unauthenticated' }, { status: 401 });

  const { title, body, is_public } = await req.json();
  const db = getDb();
  const result = db
    .prepare('INSERT INTO notes (user_id, title, body, is_public) VALUES (?, ?, ?, ?)')
    .run(session.userId, title, body, is_public ? 1 : 0);
  return NextResponse.json({ ok: true, id: Number(result.lastInsertRowid) });
}
