import { notFound } from 'next/navigation';
import { getDb } from '@/lib/db';

type Note = {
  id: number;
  title: string;
  body: string;
  username: string;
  created_at: string;
};

export default function NotePage({ params }: { params: { id: string } }) {
  const db = getDb();
  const note = db
    .prepare(
      `SELECT n.id, n.title, n.body, n.created_at, u.username
       FROM notes n JOIN users u ON u.id = n.user_id
       WHERE n.id = ?`
    )
    .get(params.id) as Note | undefined;

  if (!note) notFound();

  return (
    <article>
      <h2>{note.title}</h2>
      <div className="meta" style={{ color: '#666', marginBottom: '1rem' }}>
        by {note.username} · {new Date(note.created_at).toLocaleString()}
      </div>
      <div dangerouslySetInnerHTML={{ __html: note.body }} />
    </article>
  );
}
