/**
 * POST /api/tenants/register
 * --------------------------
 * Pendaftaran tenant (self-service). Website pelanggan memanggil ini sekali
 * untuk mendapatkan API key, lalu memakainya di /api/ingest.
 *
 * Body: { name: string, website?: string }
 * Resp: { id, name, website, apiKey }
 *
 * Idempoten: nama sama akan mengembalikan tenant + key yang sudah ada.
 */

import { NextRequest, NextResponse } from "next/server";
import { upsertTenant } from "@/lib/store/ipTracker";

export const runtime = "nodejs";

export async function POST(req: NextRequest) {
  let body: { name?: string; website?: string };
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: "Body JSON tidak valid" }, { status: 400 });
  }
  if (!body.name || !body.name.trim()) {
    return NextResponse.json({ error: "Field 'name' wajib" }, { status: 400 });
  }

  const t = upsertTenant(body.name.trim(), body.website);
  return NextResponse.json({
    id: t.id,
    name: t.name,
    website: t.website,
    apiKey: t.api_key,
  });
}
