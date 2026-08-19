/**
 * POST /api/explain
 * -----------------
 * Proxy server-side ke FastAPI /explain/payload (hindari CORS). Dipakai halaman
 * /dl-anatomy untuk memvisualkan tahap-demi-tahap "isi kepala" model DL CNN-only.
 *
 * Body: { payloadText, method? }
 */

import { NextRequest, NextResponse } from "next/server";
import { explainPayload } from "@/lib/pythonApi";

export const runtime = "nodejs";

export async function POST(req: NextRequest) {
  let body: { payloadText?: string; method?: string };
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: "Body JSON tidak valid" }, { status: 400 });
  }

  const payloadText = (body.payloadText ?? "").trim();
  if (!payloadText) {
    return NextResponse.json({ error: "payloadText wajib diisi" }, { status: 400 });
  }

  try {
    const result = await explainPayload(payloadText, body.method || "GET");
    return NextResponse.json(result);
  } catch (e) {
    return NextResponse.json(
      {
        error:
          `Gagal memanggil model DL: ${(e as Error).message}. ` +
          `Pastikan FastAPI hidup di :8000 (cd api-server && ../venv/bin/python -m uvicorn main:app --port 8000).`,
      },
      { status: 502 }
    );
  }
}
