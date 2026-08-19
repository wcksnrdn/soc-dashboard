"use client";

/**
 * Dashboard SOC — konsol pemantauan alert untuk analis keamanan.
 * Gaya: monitoring/observability profesional (Grafana/Datadog), dark, padat,
 * monospace untuk data numerik/IP/timestamp. Polling /api/alerts tiap 3 detik.
 */

import { useCallback, useEffect, useState } from "react";
import Link from "next/link";

type Severity = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

interface Alert {
  id: number;
  timestamp: number;
  source_ip: string;
  target: string | null;
  detection_type: string;
  attack_type: string;
  confidence: number;
  severity: Severity;
  cf_model: number;
  cf_frequency: number;
  cf_reputation: number;
  cf_time: number;
  cf_final: number;
  recommended_action: string;
}

interface TenantInfo {
  id: number;
  name: string;
  website: string | null;
}

interface AlertsResponse {
  alerts: Alert[];
  stats: { total: number; bySeverity: Record<string, number> };
  tenantId: number;
  tenants: TenantInfo[];
  serverTime: string;
}

const SEVERITY_ORDER: Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];

// Class Tailwind STATIS per severity (v4 JIT tak meng-generate class dinamis).
const SEV: Record<
  Severity,
  { dot: string; text: string; border: string; bg: string; bar: string; chip: string }
> = {
  CRITICAL: {
    dot: "bg-red-500",
    text: "text-red-400",
    border: "border-l-red-500",
    bg: "bg-red-500/5",
    bar: "bg-red-500",
    chip: "bg-red-500/15 text-red-300 ring-1 ring-red-500/40",
  },
  HIGH: {
    dot: "bg-orange-500",
    text: "text-orange-400",
    border: "border-l-orange-500",
    bg: "bg-orange-500/5",
    bar: "bg-orange-500",
    chip: "bg-orange-500/15 text-orange-300 ring-1 ring-orange-500/40",
  },
  MEDIUM: {
    dot: "bg-yellow-500",
    text: "text-yellow-400",
    border: "border-l-yellow-500",
    bg: "bg-yellow-500/5",
    bar: "bg-yellow-500",
    chip: "bg-yellow-500/15 text-yellow-300 ring-1 ring-yellow-500/40",
  },
  LOW: {
    dot: "bg-slate-500",
    text: "text-slate-400",
    border: "border-l-slate-500",
    bg: "bg-transparent",
    bar: "bg-slate-500",
    chip: "bg-slate-500/15 text-slate-300 ring-1 ring-slate-500/40",
  },
};

const pct = (v: number) => `${(v * 100).toFixed(0)}%`;

function fmtTime(ts: number): string {
  const d = new Date(ts);
  return d.toLocaleTimeString("en-GB", { hour12: false }) + "." +
    String(d.getMilliseconds()).padStart(3, "0");
}

function fmtAgo(ts: number, now: number): string {
  const s = Math.max(0, Math.floor((now - ts) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  return `${Math.floor(s / 3600)}h ago`;
}

function CFMeter({ label, value }: { label: string; value: number }) {
  return (
    <div className="flex items-center gap-2">
      <span className="w-16 shrink-0 text-[10px] uppercase tracking-wider text-neutral-500">
        {label}
      </span>
      <div className="h-1.5 flex-1 overflow-hidden rounded-sm bg-neutral-800">
        <div
          className="h-full rounded-sm bg-cyan-500/70"
          style={{ width: pct(value) }}
        />
      </div>
      <span className="w-9 shrink-0 text-right font-mono text-[11px] text-neutral-400">
        {value.toFixed(2)}
      </span>
    </div>
  );
}

function StatTile({
  label,
  value,
  accent,
}: {
  label: string;
  value: number;
  accent?: string;
}) {
  return (
    <div className="flex flex-col gap-1 rounded-md border border-neutral-800 bg-neutral-900/60 px-4 py-3">
      <span className="text-[10px] font-medium uppercase tracking-widest text-neutral-500">
        {label}
      </span>
      <span className={`font-mono text-2xl font-semibold ${accent ?? "text-neutral-100"}`}>
        {value}
      </span>
    </div>
  );
}

export default function DashboardPage() {
  const [data, setData] = useState<AlertsResponse | null>(null);
  const [filter, setFilter] = useState<Severity | "ALL">("ALL");
  const [tenantId, setTenantId] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [now, setNow] = useState(Date.now());

  const load = useCallback(async () => {
    try {
      const tenantParam = tenantId ? `&tenantId=${tenantId}` : "";
      const res = await fetch(`/api/alerts?severity=${filter}${tenantParam}&limit=100`, {
        cache: "no-store",
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const json: AlertsResponse = await res.json();
      setData(json);
      if (tenantId === null && json.tenantId) setTenantId(json.tenantId);
      setError(null);
    } catch (e) {
      setError((e as Error).message);
    }
  }, [filter, tenantId]);

  // Polling tiap 3 detik + jam berdetak tiap detik untuk "x s ago".
  useEffect(() => {
    load();
    const p = setInterval(load, 3000);
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => {
      clearInterval(p);
      clearInterval(t);
    };
  }, [load]);

  const stats = data?.stats ?? { total: 0, bySeverity: {} };
  const alerts = data?.alerts ?? [];

  return (
    <div className="min-h-screen bg-[#0a0e14] text-neutral-200">
      {/* Header */}
      <header className="sticky top-0 z-10 border-b border-neutral-800 bg-[#0a0e14]/95 backdrop-blur">
        <div className="mx-auto flex max-w-[1400px] items-center justify-between px-6 py-3">
          <div className="flex items-center gap-3">
            <span className="font-mono text-sm font-bold tracking-tight text-cyan-400">
              SOC<span className="text-neutral-600">//</span>THREAT_CONSOLE
            </span>
            <span className="hidden rounded bg-neutral-800 px-1.5 py-0.5 font-mono text-[10px] text-neutral-400 sm:inline">
              expert-system · certainty-factor
            </span>
            {data && data.tenants.length > 0 && (
              <label className="flex items-center gap-1.5 font-mono text-[11px] text-neutral-500">
                <span className="text-neutral-600">tenant:</span>
                <select
                  value={tenantId ?? ""}
                  onChange={(e) => setTenantId(Number(e.target.value))}
                  className="rounded border border-neutral-800 bg-neutral-900 px-1.5 py-0.5 font-mono text-[11px] text-cyan-300 focus:outline-none"
                >
                  {data.tenants.map((t) => (
                    <option key={t.id} value={t.id}>
                      {t.name}
                      {t.website ? ` (${t.website})` : ""}
                    </option>
                  ))}
                </select>
              </label>
            )}
          </div>
          <div className="flex items-center gap-4 font-mono text-[11px] text-neutral-500">
            <Link
              href="/attack-logs"
              className="rounded border border-neutral-800 px-2 py-1 text-neutral-400 hover:border-cyan-700 hover:text-cyan-300"
            >
              🍯 Attack Logs
            </Link>
            <Link
              href="/dl-anatomy"
              className="rounded border border-neutral-800 px-2 py-1 text-neutral-400 hover:border-cyan-700 hover:text-cyan-300"
            >
              🧠 Anatomi DL
            </Link>
            <span className="flex items-center gap-1.5">
              <span
                className={`h-2 w-2 rounded-full ${error ? "bg-red-500" : "animate-pulse bg-emerald-500"}`}
              />
              {error ? "DISCONNECTED" : "LIVE · 3s"}
            </span>
            <span>{new Date(now).toLocaleTimeString("en-GB", { hour12: false })}</span>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-[1400px] px-6 py-5">
        {error && (
          <div className="mb-4 rounded-md border border-red-500/40 bg-red-500/10 px-4 py-2 font-mono text-xs text-red-300">
            Gagal memuat alert: {error}. Pastikan `npm run dev` jalan (endpoint /api/alerts).
          </div>
        )}

        {/* Summary stats */}
        <section className="mb-5 grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
          <StatTile label="Alerts Today" value={stats.total} />
          <StatTile label="Critical" value={stats.bySeverity.CRITICAL ?? 0} accent="text-red-400" />
          <StatTile label="High" value={stats.bySeverity.HIGH ?? 0} accent="text-orange-400" />
          <StatTile label="Medium" value={stats.bySeverity.MEDIUM ?? 0} accent="text-yellow-400" />
          <StatTile label="Low" value={stats.bySeverity.LOW ?? 0} accent="text-slate-400" />
        </section>

        {/* Filter */}
        <section className="mb-3 flex items-center gap-2">
          <span className="font-mono text-[11px] uppercase tracking-wider text-neutral-600">
            filter:
          </span>
          {(["ALL", ...SEVERITY_ORDER] as const).map((s) => {
            const active = filter === s;
            return (
              <button
                key={s}
                onClick={() => setFilter(s)}
                className={`rounded px-2.5 py-1 font-mono text-[11px] uppercase tracking-wider transition ${
                  active
                    ? "bg-neutral-200 text-neutral-900"
                    : "bg-neutral-900 text-neutral-400 ring-1 ring-neutral-800 hover:text-neutral-200"
                }`}
              >
                {s}
              </button>
            );
          })}
          <span className="ml-auto font-mono text-[11px] text-neutral-600">
            {alerts.length} shown
          </span>
        </section>

        {/* Alert list */}
        <section className="space-y-1.5">
          {alerts.length === 0 && (
            <div className="rounded-md border border-dashed border-neutral-800 py-16 text-center font-mono text-sm text-neutral-600">
              No alerts. Jalankan seed (`node seed.mjs`) atau kirim POST ke /api/analyze.
            </div>
          )}

          {alerts.map((a) => {
            const sev = SEV[a.severity];
            return (
              <article
                key={a.id}
                className={`grid grid-cols-1 gap-3 rounded-md border border-neutral-800 border-l-2 ${sev.border} ${sev.bg} px-4 py-3 lg:grid-cols-[1fr_360px]`}
              >
                {/* Left: identity */}
                <div className="flex flex-col gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-bold uppercase tracking-wider ${sev.chip}`}
                    >
                      {a.severity}
                    </span>
                    <span className="font-mono text-sm font-semibold text-neutral-100">
                      {a.attack_type.toUpperCase()}
                    </span>
                    <span className="rounded bg-neutral-800 px-1.5 py-0.5 font-mono text-[10px] uppercase text-neutral-400">
                      {a.detection_type}
                    </span>
                    <span className="font-mono text-xs text-neutral-500">
                      src=<span className="text-neutral-300">{a.source_ip}</span>
                    </span>
                    <span className="font-mono text-xs text-neutral-500">
                      conf=
                      <span className="text-neutral-300">{pct(a.confidence)}</span>
                    </span>
                  </div>

                  {a.target && (
                    <div className="truncate font-mono text-[11px] text-neutral-500">
                      target=<span className="text-neutral-400">{a.target}</span>
                    </div>
                  )}

                  <div className="flex items-center gap-2">
                    <span className={`font-mono text-[11px] ${sev.text}`}>
                      CF_final={a.cf_final.toFixed(3)}
                    </span>
                    <span className="text-neutral-700">·</span>
                    <span className="font-mono text-[11px] text-neutral-400">
                      → {a.recommended_action}
                    </span>
                  </div>

                  <div className="flex items-center gap-3 font-mono text-[10px] text-neutral-600">
                    <span>{fmtTime(a.timestamp)}</span>
                    <span>{fmtAgo(a.timestamp, now)}</span>
                  </div>
                </div>

                {/* Right: CF reasoning breakdown */}
                <div className="flex flex-col justify-center gap-1.5 rounded bg-neutral-900/50 p-2.5">
                  <span className="mb-0.5 text-[10px] uppercase tracking-widest text-neutral-600">
                    certainty-factor reasoning
                  </span>
                  <CFMeter label="model" value={a.cf_model} />
                  <CFMeter label="freq" value={a.cf_frequency} />
                  <CFMeter label="reput" value={a.cf_reputation} />
                  <CFMeter label="time" value={a.cf_time} />
                  <div className="mt-1 flex items-center gap-2 border-t border-neutral-800 pt-1.5">
                    <span className="w-16 shrink-0 text-[10px] font-bold uppercase tracking-wider text-neutral-400">
                      final
                    </span>
                    <div className="h-2 flex-1 overflow-hidden rounded-sm bg-neutral-800">
                      <div
                        className={`h-full rounded-sm ${sev.bar}`}
                        style={{ width: pct(a.cf_final) }}
                      />
                    </div>
                    <span className="w-9 shrink-0 text-right font-mono text-[11px] font-semibold text-neutral-200">
                      {a.cf_final.toFixed(2)}
                    </span>
                  </div>
                </div>
              </article>
            );
          })}
        </section>
      </main>
    </div>
  );
}
