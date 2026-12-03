import { assertPublic } from "../../../server/authz.ts";

export function GET() {
  assertPublic("Chequeo de salud para monitoreo, sin datos");
  return Response.json({ status: "ok" }, { headers: { "Cache-Control": "no-store" } });
}
