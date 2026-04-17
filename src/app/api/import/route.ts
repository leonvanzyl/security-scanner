import { NextRequest, NextResponse } from 'next/server';
import { getDb } from '@/lib/db';
import { getSession } from '@/lib/auth';

export async function POST(req: NextRequest) {
  const session = getSession();
  if (!session) return NextResponse.json({ error: 'Unauthenticated' }, { status: 401 });

  const payload = await req.json();
  const notes: Array<{ title: string; body: string }> = payload.notes ?? [];

  let filterFn: (n: { title: string; body: string }) => boolean = () => true;
  if (payload.filter) {
    const fn = eval('(note) => (' + payload.filter + ')');
    filterFn = fn;
  }

  const db = getDb();
  const insert = db.prepare(
    'INSERT INTO notes (user_id, title, body, is_public) VALUES (?, ?, ?, 1)'
  );

  let count = 0;
  for (const note of notes) {
    if (filterFn(note)) {
      insert.run(session.userId, note.title, note.body);
      count += 1;
    }
  }

  return NextResponse.json({ ok: true, imported: count });
}
