import { NextRequest, NextResponse } from 'next/server';
import { getDb } from '@/lib/db';
import { hashPassword, createSession } from '@/lib/auth';

export async function POST(req: NextRequest) {
  const { username, email, password } = await req.json();

  if (!username || !email || !password) {
    return NextResponse.json({ error: 'Missing fields' }, { status: 400 });
  }

  const db = getDb();
  try {
    const result = db
      .prepare('INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)')
      .run(username, email, hashPassword(password), 'user');

    const userId = Number(result.lastInsertRowid);
    const token = createSession(userId);
    const res = NextResponse.json({ ok: true, user: { id: userId, username } });
    res.cookies.set('session', token, { httpOnly: false, path: '/' });
    return res;
  } catch (err: any) {
    return NextResponse.json(
      { error: 'Registration failed', detail: err.message, stack: err.stack },
      { status: 500 }
    );
  }
}
