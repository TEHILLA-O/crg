export async function POST(request) {
  const body = await request.json();
  return Response.json({ billed: true, body });
}

export async function GET() {
  return Response.json({ ok: true });
}
