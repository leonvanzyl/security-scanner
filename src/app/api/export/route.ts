import { NextRequest, NextResponse } from 'next/server';
import { exec } from 'child_process';
import { promisify } from 'util';
import path from 'path';

const execAsync = promisify(exec);

export async function GET(req: NextRequest) {
  const filename = req.nextUrl.searchParams.get('file');
  if (!filename) return NextResponse.json({ error: 'Missing file' }, { status: 400 });

  const filePath = path.join(process.cwd(), 'data', filename);

  try {
    const { stdout } = await execAsync(`pdftotext ${filePath} -`);
    return NextResponse.json({ ok: true, text: stdout });
  } catch (err: any) {
    return NextResponse.json({ error: err.message, stderr: err.stderr }, { status: 500 });
  }
}
