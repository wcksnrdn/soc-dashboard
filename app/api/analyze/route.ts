/**
 * POST /api/analyze  (endpoint INTERNAL untuk testing manual)
 * -----------------------------------------------------------
 * Untuk integrasi website pelanggan, gunakan /api/ingest (berpasangan API key).
 * Endpoint ini memakai pipeline yang sama (runAnalysis) namun tanpa auth, dan
 * tenant ditentukan lewat body `tenantId` (default: tenant pertama).
 *
 * Body: { type, data, sourceIp, tenantId? }
 */

import { NextRequest, NextResponse } from "next/server";
import { runAnalysis } from "@/lib/analyzeCore";
import { listTenants } from "@/lib/store/ipTracker";

export const runtime = "nodejs";

export async function POST(req: NextRequest) {
  let body: {
    type?: "payload" | "flow";
    data?: Record<string, unknown>;
    sourceIp?: string;
    tenantId?: number;
    target?: string;
  };
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: "Body JSON tidak valid" }, { status: 400 });
  }

  const { type, data, sourceIp } = body;
  if (!type || !data || !sourceIp) {
    return NextResponse.json({ error: "Field wajib: type, data, sourceIp" }, { status: 400 });
  }

  const tenantId = body.tenantId ?? listTenants()[0]?.id;
  if (!tenantId) {
    return NextResponse.json(
      { error: "Belum ada tenant. Jalankan `node seed.mjs` dulu." },
      { status: 400 }
    );
  }

  try {
    const result = await runAnalysis({ tenantId, type, data, sourceIp, target: body.target });
    return NextResponse.json(result);
  } catch (e) {
    return NextResponse.json(
      { error: `Gagal memanggil model: ${(e as Error).message}` },
      { status: 502 }
    );
  }
}
