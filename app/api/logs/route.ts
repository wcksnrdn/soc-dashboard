/**
 * GET /api/logs?...  -> proxy ke Python API :8000/logs (list + filter)
 * Meneruskan semua query param (attack_type, source, source_ip, is_verified,
 * start, end, search, limit, offset) apa adanya.
 */
import { NextRequest, NextResponse } from "next/server";
import { logsGet } from "@/lib/attackLogs";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(req: NextRequest) {
  try {
    const res = await logsGet("", req.nextUrl.search);
    const data = await res.json();
    return NextResponse.json(data, { status: res.status });
  } catch (e) {
    return NextResponse.json(
      { error: `Tidak bisa menghubungi Python API /logs: ${(e as Error).message}` },
      { status: 502 }
    );
  }
}
