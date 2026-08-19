/**
 * GET    /api/logs/:id  -> detail satu log
 * PATCH  /api/logs/:id  -> koreksi manual_label / is_verified / notes / dll
 * DELETE /api/logs/:id  -> hapus log (data cleaning)
 * Semua diteruskan ke Python API :8000/logs/:id.
 */
import { NextRequest, NextResponse } from "next/server";
import { logsGet, logsSend } from "@/lib/attackLogs";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Ctx = { params: Promise<{ id: string }> };

async function pass(res: Response) {
  const data = await res.json();
  return NextResponse.json(data, { status: res.status });
}

export async function GET(_req: NextRequest, { params }: Ctx) {
  const { id } = await params;
  try {
    return pass(await logsGet(`/${id}`));
  } catch (e) {
    return NextResponse.json({ error: (e as Error).message }, { status: 502 });
  }
}

export async function PATCH(req: NextRequest, { params }: Ctx) {
  const { id } = await params;
  try {
    const body = await req.json();
    return pass(await logsSend(`/${id}`, "PATCH", body));
  } catch (e) {
    return NextResponse.json({ error: (e as Error).message }, { status: 502 });
  }
}

export async function DELETE(_req: NextRequest, { params }: Ctx) {
  const { id } = await params;
  try {
    return pass(await logsSend(`/${id}`, "DELETE"));
  } catch (e) {
    return NextResponse.json({ error: (e as Error).message }, { status: 502 });
  }
}
