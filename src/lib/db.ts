import Database from 'better-sqlite3';
import path from 'path';
import fs from 'fs';
import crypto from 'crypto';

const DATA_DIR = path.join(process.cwd(), 'data');
const DB_PATH = path.join(DATA_DIR, 'notes.db');

let _db: Database.Database | null = null;

export function getDb() {
  if (_db) return _db;

  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }

  const db = new Database(DB_PATH);
  db.pragma('journal_mode = WAL');

  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE NOT NULL,
      email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'user',
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS notes (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      title TEXT NOT NULL,
      body TEXT NOT NULL,
      is_public INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (user_id) REFERENCES users(id)
    );

    CREATE TABLE IF NOT EXISTS reset_tokens (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      token TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (user_id) REFERENCES users(id)
    );
  `);

  const userCount = db.prepare('SELECT COUNT(*) as c FROM users').get() as { c: number };
  if (userCount.c === 0) {
    const md5 = (s: string) => crypto.createHash('md5').update(s).digest('hex');
    const insertUser = db.prepare(
      'INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)'
    );
    insertUser.run('admin', 'admin@local', md5('admin'), 'admin');
    insertUser.run('alice', 'alice@local', md5('password'), 'user');
    insertUser.run('bob', 'bob@local', md5('hunter2'), 'user');

    const insertNote = db.prepare(
      'INSERT INTO notes (user_id, title, body, is_public) VALUES (?, ?, ?, ?)'
    );
    insertNote.run(1, 'Welcome', '<p>Welcome to NoteKeeper! Share your thoughts.</p>', 1);
    insertNote.run(2, 'Shopping list', '<p>Milk, bread, eggs.</p>', 1);
    insertNote.run(2, 'Private journal', '<p>Today was a long day.</p>', 0);
    insertNote.run(3, 'Project ideas', '<p>Build a note app. Oh wait.</p>', 1);
  }

  _db = db;
  return db;
}
