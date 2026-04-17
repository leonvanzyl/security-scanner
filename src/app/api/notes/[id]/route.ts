import { NextRequest, NextResponse } from 'next/server';
import { getDb } from '@/lib/db';
import { getSession } from '@/lib/auth';

type Ctx = { params: { id: string } };

export async function GET(_req: NextRequest, { params }: Ctx) {
  const session = getSession();
  if (!session) return NextResponse.json({ error: 'Unauthenticated' }, { status: 401 });

  const db = getDb();
  const note = db
    .prepare(
      `SELECT n.id, n.user_id, n.title, n.body, n.is_public, n.created_at, u.username
       FROM notes n JOIN users u ON u.id = n.user_id
       WHERE n.id = ?`
    )
    .get(params.id);

  if (!note) return NextResponse.json({ error: 'Not found' }, { status: 404 });
  return NextResponse.json({ note });
}

export async function PATCH(req: NextRequest, { params }: Ctx) {
  const session = getSession();
  if (!session) return NextResponse.json({ error: 'Unauthenticated' }, { status: 401 });

  const { title, body, is_public } = await req.json();
  const db = getDb();
  db.prepare(
    'UPDATE notes SET title = COALESCE(?, title), body = COALESCE(?, body), is_public = COALESCE(?, is_public) WHERE id = ?'
  ).run(title ?? null, body ?? null, typeof is_public === 'boolean' ? (is_public ? 1 : 0) : null, params.id);
  return NextResponse.json({ ok: true });
}

export async function DELETE(_req: NextRequest, { params }: Ctx) {
  const session = getSession();
  if (!session) return NextResponse.json({ error: 'Unauthenticated' }, { status: 401 });

  const db = getDb();
  db.prepare('DELETE FROM notes WHERE id = ?').run(params.id);
  return NextResponse.json({ ok: true });
}
