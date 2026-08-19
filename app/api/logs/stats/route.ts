/** GET /api/logs/stats -> proxy ke Python API :8000/logs/stats */
import { NextResponse } from "next/server";
import { logsGet } from "@/lib/attackLogs";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET() {
  try {
    const res = await logsGet("/stats");
    const data = await res.json();
    return NextResponse.json(data, { status: res.status });
  } catch (e) {
    return NextResponse.json(
      { error: `Tidak bisa menghubungi Python API /logs/stats: ${(e as Error).message}` },
      { status: 502 }
    );
  }
}
