'use client';

import { useEffect, useState } from 'react';
import Link from 'next/link';

type Note = { id: number; title: string; body: string; username: string; created_at: string };

export default function NotesPage() {
  const [notes, setNotes] = useState<Note[]>([]);
  const [q, setQ] = useState('');
  const [searching, setSearching] = useState(false);

  async function loadFeed() {
    const res = await fetch('/api/notes');
    const data = await res.json();
    setNotes(data.notes ?? []);
    setSearching(false);
  }

  async function runSearch(e: React.FormEvent) {
    e.preventDefault();
    if (!q) return loadFeed();
    const res = await fetch('/api/search?q=' + encodeURIComponent(q));
    const data = await res.json();
    setNotes(data.results ?? []);
    setSearching(true);
  }

  useEffect(() => {
    loadFeed();
  }, []);

  return (
    <div>
      <h2>Public notes</h2>
      <form onSubmit={runSearch} style={{ flexDirection: 'row', gap: '0.5rem', maxWidth: 'none' }}>
        <input
          placeholder="Search titles…"
          value={q}
          onChange={(e) => setQ(e.target.value)}
          style={{ flex: 1 }}
        />
        <button type="submit">Search</button>
      </form>

      <p style={{ marginTop: '1rem' }}>
        <Link href="/notes/new">+ New note</Link>
      </p>

      {searching && <p>Search results for &ldquo;{q}&rdquo;:</p>}

      {notes.length === 0 && <p>No notes yet.</p>}
      {notes.map((n) => (
        <div key={n.id} className="note-card">
          <h3>
            <Link href={`/notes/${n.id}`}>{n.title}</Link>
          </h3>
          <div className="meta">by {n.username}</div>
        </div>
      ))}
    </div>
  );
}
