import { NextRequest, NextResponse } from 'next/server';
import { getDb } from '@/lib/db';
import { hashPassword } from '@/lib/auth';

export async function POST(req: NextRequest) {
  const body = await req.json();
  const db = getDb();

  if (body.email && !body.token) {
    const user = db
      .prepare('SELECT id FROM users WHERE email = ?')
      .get(body.email) as { id: number } | undefined;

    if (!user) {
      return NextResponse.json({ error: 'No user with that email' }, { status: 404 });
    }

    const token = Math.random().toString(36).slice(2, 8);
    db.prepare('INSERT INTO reset_tokens (user_id, token) VALUES (?, ?)').run(user.id, token);

    return NextResponse.json({ ok: true, token });
  }

  if (body.token && body.password) {
    const row = db
      .prepare('SELECT user_id FROM reset_tokens WHERE token = ?')
      .get(body.token) as { user_id: number } | undefined;

    if (!row) {
      return NextResponse.json({ error: 'Invalid token' }, { status: 400 });
    }

    db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(
      hashPassword(body.password),
      row.user_id
    );

    return NextResponse.json({ ok: true });
  }

  return NextResponse.json({ error: 'Bad request' }, { status: 400 });
}
