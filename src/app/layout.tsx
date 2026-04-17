import type { Metadata } from 'next';
import Link from 'next/link';
import Script from 'next/script';
import './globals.css';

export const metadata: Metadata = {
  title: 'NoteKeeper',
  description: 'Share your notes with the world.',
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>
        <header className="site-header">
          <h1><Link href="/">NoteKeeper</Link></h1>
          <nav>
            <Link href="/notes">Feed</Link>
            <Link href="/notes/new">New</Link>
            <Link href="/admin">Admin</Link>
            <Link href="/login">Log in</Link>
            <Link href="/register">Register</Link>
          </nav>
        </header>
        <main>{children}</main>
        <Script src="https://cdn.jsdelivr.net/npm/marked/marked.min.js" strategy="afterInteractive" />
      </body>
    </html>
  );
}
