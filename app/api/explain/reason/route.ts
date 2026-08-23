/**
 * POST /api/explain/reason
 * ------------------------
 * Proxy server-side ke FastAPI /explain/reason. Mengembalikan ALASAN kenapa sebuah
 * log dilabeli jenis tertentu (signature konten / aturan perilaku) supaya SOC
 * informatif — bukan sekadar menempel label.
 *
 * Body: { attack_type, method?, url?, body?, user_agent? }
 */

import { NextRequest, NextResponse } from "next/server";
import { explainReason } from "@/lib/pythonApi";

export const runtime = "nodejs";

export async function POST(req: NextRequest) {
  let body: {
    attack_type?: string;
    method?: string;
    url?: string;
    body?: string;
    user_agent?: string;
  };
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: "Body JSON tidak valid" }, { status: 400 });
  }

  if (!body.attack_type) {
    return NextResponse.json({ error: "attack_type wajib diisi" }, { status: 400 });
  }

  try {
    const result = await explainReason({
      attack_type: body.attack_type,
      method: body.method,
      url: body.url,
      body: body.body,
      user_agent: body.user_agent,
    });
    return NextResponse.json(result);
  } catch (e) {
    return NextResponse.json(
      {
        error:
          `Gagal memanggil model DL: ${(e as Error).message}. ` +
          `Pastikan FastAPI hidup di :8000.`,
      },
      { status: 502 }
    );
  }
}
