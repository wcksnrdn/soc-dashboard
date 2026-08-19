/**
 * GET /api/logs/export?type=csv&category=payload|flow&verified_only=1
 * GET /api/logs/export?type=jsonl
 * Proxy download ke Python API :8000/logs/export/*  (teruskan body + header
 * Content-Disposition supaya browser mengunduh sebagai file).
 */
import { NextRequest, NextResponse } from "next/server";
import { logsGet } from "@/lib/attackLogs";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(req: NextRequest) {
  const sp = req.nextUrl.searchParams;
  const type = sp.get("type") === "jsonl" ? "jsonl" : "csv";
  try {
    let res: Response;
    if (type === "jsonl") {
      res = await logsGet("/export/jsonl");
    } else {
      const category = sp.get("category") === "flow" ? "flow" : "payload";
      const verified = sp.get("verified_only") === "1" ? "&verified_only=1" : "";
      res = await logsGet("/export/csv", `?category=${category}${verified}`);
    }
    const text = await res.text();
    const headers = new Headers();
    headers.set(
      "content-type",
      res.headers.get("content-type") ?? "application/octet-stream"
    );
    const cd = res.headers.get("content-disposition");
    if (cd) headers.set("content-disposition", cd);
    return new NextResponse(text, { status: res.status, headers });
  } catch (e) {
    return NextResponse.json(
      { error: `Export gagal: ${(e as Error).message}` },
      { status: 502 }
    );
  }
}
