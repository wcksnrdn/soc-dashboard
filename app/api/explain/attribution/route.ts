/**
 * POST /api/explain/attribution
 * -----------------------------
 * Proxy server-side ke FastAPI /explain (hindari CORS). Mengembalikan atribusi
 * per-karakter (occlusion + Integrated Gradients) untuk HIGHLIGHT di Attack Logs:
 * "bagian request mana yang bikin detektor DL curiga".
 *
 * Beda dari /api/explain (yang ke /explain/payload utk halaman anatomi DL).
 *
 * Body: { payloadText, method?, model?, target?, methods? }
 */

import { NextRequest, NextResponse } from "next/server";
import { explainAttribution } from "@/lib/pythonApi";

export const runtime = "nodejs";

export async function POST(req: NextRequest) {
  let body: {
    payloadText?: string;
    method?: string;
    model?: string;
    target?: "binary" | "multiclass";
    methods?: string;
  };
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
    const result = await explainAttribution(payloadText, body.method || "GET", {
      model: body.model,
      target: body.target,
      methods: body.methods,
    });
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
