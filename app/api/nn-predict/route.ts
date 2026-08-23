/**
 * POST /api/nn-predict
 * --------------------
 * Proxy server-side ke FastAPI (hindari CORS + env server-only) untuk DEMO
 * interaktif di halaman /neural-network: user ketik request, model ASLI yang
 * jawab (bukan animasi tempelan).
 *
 * target="binary"     -> /predict/payload?model=cnn_v9_1 (detektor utama)
 * target="multiclass" -> /predict/type (asisten penjenisan 10 kelas)
 *
 * Body: { payloadText, method?, target? }
 */

import { NextRequest, NextResponse } from "next/server";
import { predictPayload, predictType } from "@/lib/pythonApi";

export const runtime = "nodejs";

const DOWN_HINT =
  "Pastikan FastAPI hidup di :8000 (cd api-server && ../venv/bin/python -m uvicorn main:app --port 8000).";

export async function POST(req: NextRequest) {
  let body: { payloadText?: string; method?: string; target?: "binary" | "multiclass" };
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: "Body JSON tidak valid" }, { status: 400 });
  }

  const payloadText = (body.payloadText ?? "").trim();
  if (!payloadText) {
    return NextResponse.json({ error: "payloadText wajib diisi" }, { status: 400 });
  }
  const method = body.method || "GET";

  try {
    if (body.target === "multiclass") {
      const r = await predictType(payloadText, method);
      return NextResponse.json({
        target: "multiclass",
        winner: r.attack_type,
        confidence: r.confidence,
        top3: r.top3,
        model_used: r.model_used,
        note: r.note,
      });
    }

    const r = await predictPayload(payloadText, method, "cnn_v9_1");
    const attack = r.attack_type !== "normal";
    return NextResponse.json({
      target: "binary",
      winner: attack ? "Serangan" : "Normal",
      confidence: r.confidence,
      subtype: r.attack_type, // dugaan jenis (signature heuristic) bila serangan
      subtype_source: r.attack_subtype_source,
      model_used: r.model_used,
    });
  } catch (e) {
    return NextResponse.json(
      { error: `Gagal memanggil model DL: ${(e as Error).message}. ${DOWN_HINT}` },
      { status: 502 }
    );
  }
}
