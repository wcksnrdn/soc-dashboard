/**
 * POST /api/ingest
 * ----------------
 * Pintu masuk PUBLIK untuk website pelanggan (mis. web Ardan) mengirim data
 * request-nya ke SOC. Diautentikasi dengan API key milik tenant.
 *
 * Header : x-api-key: soc_live_xxx   (atau Authorization: Bearer soc_live_xxx)
 * Body   : {
 *            type: "payload" | "flow",
 *            data: {...},              // payload_text+method, atau 68 fitur flow
 *            sourceIp?: string,        // IP penyerang; kalau kosong pakai IP request
 *            target?: string           // URL/endpoint yang diserang (opsional)
 *          }
 *
 * Balasan ringkas supaya middleware pelanggan tidak menahan request user-nya.
 */

import { NextRequest, NextResponse } from "next/server";
import { getTenantByKey } from "@/lib/store/ipTracker";
import { runAnalysis } from "@/lib/analyzeCore";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

function readApiKey(req: NextRequest): string | null {
  const x = req.headers.get("x-api-key");
  if (x) return x.trim();
  const auth = req.headers.get("authorization");
  if (auth?.toLowerCase().startsWith("bearer ")) return auth.slice(7).trim();
  return null;
}

export async function POST(req: NextRequest) {
  // --- Autentikasi tenant ---
  const apiKey = readApiKey(req);
  if (!apiKey) {
    return NextResponse.json({ error: "API key tidak ada (header x-api-key)" }, { status: 401 });
  }
  const tenant = getTenantByKey(apiKey);
  if (!tenant) {
    return NextResponse.json({ error: "API key tidak valid" }, { status: 401 });
  }

  // --- Body ---
  let body: {
    type?: "payload" | "flow";
    data?: Record<string, unknown>;
    sourceIp?: string;
    target?: string;
  };
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: "Body JSON tidak valid" }, { status: 400 });
  }

  const type = body.type ?? "payload";
  if (!body.data) {
    return NextResponse.json({ error: "Field 'data' wajib" }, { status: 400 });
  }
  if (type !== "payload" && type !== "flow") {
    return NextResponse.json({ error: "type harus 'payload' atau 'flow'" }, { status: 400 });
  }

  // IP penyerang: ambil dari body, atau header proxy, atau koneksi.
  const sourceIp =
    body.sourceIp ||
    req.headers.get("x-forwarded-for")?.split(",")[0].trim() ||
    "unknown";

  try {
    const result = await runAnalysis({
      tenantId: tenant.id,
      type,
      data: body.data,
      sourceIp,
      target: body.target,
    });
    // Ringkas: cukup beri tahu apakah terdeteksi + severity.
    return NextResponse.json({
      ok: true,
      detected: result.attackType !== "normal" && result.attackType !== "benign",
      attackType: result.attackType,
      severity: result.severityLevel,
      alertId: result.alertId,
    });
  } catch (e) {
    return NextResponse.json(
      { error: `Analisis gagal: ${(e as Error).message}` },
      { status: 502 }
    );
  }
}
