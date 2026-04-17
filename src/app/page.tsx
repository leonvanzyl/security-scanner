import Link from 'next/link';

export default function Home() {
  return (
    <div>
      <h2>Welcome to NoteKeeper</h2>
      <p>A simple place to jot down notes and share them with the world.</p>
      <ul>
        <li><Link href="/notes">Browse public notes</Link></li>
        <li><Link href="/register">Create an account</Link></li>
        <li><Link href="/login">Log in</Link></li>
      </ul>
    </div>
  );
}
