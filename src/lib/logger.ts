export function logEvent(event: string, data: Record<string, unknown> = {}) {
  const ts = new Date().toISOString();
  console.log(`[${ts}] ${event}`, data);
}
