/** POST /api/logs/bulk -> proxy ke Python API :8000/logs/bulk (aksi massal). */
import { NextRequest, NextResponse } from "next/server";
import { logsSend } from "@/lib/attackLogs";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function POST(req: NextRequest) {
  try {
    const body = await req.json();
    const res = await logsSend("/bulk", "POST", body);
    const data = await res.json();
    return NextResponse.json(data, { status: res.status });
  } catch (e) {
    return NextResponse.json({ error: (e as Error).message }, { status: 502 });
  }
}
