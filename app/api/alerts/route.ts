/**
 * GET /api/alerts?tenantId=1&severity=ALL&limit=100
 * -------------------------------------------------
 * Daftar alert + statistik untuk satu tenant. Kalau tenantId tidak diberikan,
 * memakai tenant pertama. Dipakai dashboard untuk polling tiap 3 detik.
 */

import { NextRequest, NextResponse } from "next/server";
import { getAlerts, getTodayStats, listTenants } from "@/lib/store/ipTracker";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(req: NextRequest) {
  const sp = req.nextUrl.searchParams;
  const severity = sp.get("severity") ?? "ALL";
  const limit = Number(sp.get("limit") ?? "100");

  const tenants = listTenants();
  const requested = Number(sp.get("tenantId"));
  const tenantId = requested || tenants[0]?.id;

  if (!tenantId) {
    return NextResponse.json({
      alerts: [],
      stats: { total: 0, bySeverity: {} },
      tenants: [],
      serverTime: new Date().toISOString(),
    });
  }

  const alerts = getAlerts({ tenantId, severity, limit });
  const stats = getTodayStats(tenantId);

  return NextResponse.json({
    alerts,
    stats,
    tenantId,
    tenants: tenants.map((t) => ({ id: t.id, name: t.name, website: t.website })),
    serverTime: new Date().toISOString(),
  });
}
