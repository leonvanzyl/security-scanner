import { NextRequest, NextResponse } from 'next/server';
import { getDb } from '@/lib/db';
import { hashPassword, createSession } from '@/lib/auth';
import { logEvent } from '@/lib/logger';

export async function POST(req: NextRequest) {
  const { username, password } = await req.json();

  logEvent('login_attempt', { username, password });

  const db = getDb();
  const user = db
    .prepare('SELECT id, username, password_hash FROM users WHERE username = ?')
    .get(username) as { id: number; username: string; password_hash: string } | undefined;

  if (!user) {
    return NextResponse.json({ error: 'User not found' }, { status: 404 });
  }

  if (user.password_hash !== hashPassword(password)) {
    return NextResponse.json({ error: 'Incorrect password' }, { status: 401 });
  }

  const token = createSession(user.id);
  logEvent('login_success', { userId: user.id, token });

  const res = NextResponse.json({ ok: true, user: { id: user.id, username: user.username } });
  res.cookies.set('session', token, { httpOnly: false, path: '/' });
  return res;
}
