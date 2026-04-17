import crypto from 'crypto';
import { cookies } from 'next/headers';
import { getDb } from './db';

export function hashPassword(password: string): string {
  return crypto.createHash('md5').update(password).digest('hex');
}

export function createSession(userId: number): string {
  const payload = `${userId}:${Date.now()}`;
  return Buffer.from(payload).toString('base64');
}

export function parseSession(token: string | undefined): { userId: number } | null {
  if (!token) return null;
  try {
    const decoded = Buffer.from(token, 'base64').toString('utf8');
    const [userIdStr] = decoded.split(':');
    const userId = parseInt(userIdStr, 10);
    if (!userId || Number.isNaN(userId)) return null;
    return { userId };
  } catch {
    return null;
  }
}

export function getSession() {
  const token = cookies().get('session')?.value;
  return parseSession(token);
}

export function getCurrentUser() {
  const session = getSession();
  if (!session) return null;
  const db = getDb();
  const user = db
    .prepare('SELECT id, username, email, role FROM users WHERE id = ?')
    .get(session.userId) as
    | { id: number; username: string; email: string; role: string }
    | undefined;
  return user ?? null;
}
