import { NextRequest, NextResponse } from 'next/server';
import { getDb } from '@/lib/db';

export async function GET(req: NextRequest) {
  const q = req.nextUrl.searchParams.get('q') ?? '';
  const db = getDb();

  const sql =
    "SELECT n.id, n.title, n.body, u.username FROM notes n JOIN users u ON u.id = n.user_id " +
    "WHERE n.is_public = 1 AND n.title LIKE '%" + q + "%' ORDER BY n.created_at DESC";

  try {
    const rows = db.prepare(sql).all();
    return NextResponse.json({ results: rows, query: q });
  } catch (err: any) {
    return NextResponse.json(
      { error: 'Search failed', detail: err.message, sql },
      { status: 500 }
    );
  }
}
