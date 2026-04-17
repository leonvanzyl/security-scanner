import { NextRequest, NextResponse } from 'next/server';
import axios from 'axios';

export async function GET(req: NextRequest) {
  const url = req.nextUrl.searchParams.get('url');
  if (!url) return NextResponse.json({ error: 'Missing url param' }, { status: 400 });

  try {
    const resp = await axios.get(url, { timeout: 5000, maxRedirects: 10 });
    const html = typeof resp.data === 'string' ? resp.data : JSON.stringify(resp.data);
    const titleMatch = html.match(/<title>([^<]*)<\/title>/i);
    const title = titleMatch ? titleMatch[1] : url;
    const snippet = html.slice(0, 500);
    return NextResponse.json({ url, title, snippet, status: resp.status });
  } catch (err: any) {
    return NextResponse.json({ error: err.message }, { status: 500 });
  }
}
