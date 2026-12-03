declare function authorize(action: string): Promise<{ userId: string }>;
declare function assertPublic(reason: string): void;

// ruleid: fortress-route-handler-unguarded
export async function DELETE(req: Request) {
  return new Response(null, { status: 204 });
}

// ok: fortress-route-handler-unguarded
export async function POST(req: Request) {
  const s = await authorize("report:create");
  return Response.json({ by: s.userId });
}

// ok: fortress-route-handler-unguarded
export function GET() {
  assertPublic("Chequeo de salud sin datos");
  return Response.json({ ok: true });
}
