"use client";

/**
 * Attack Logs — Log Viewer untuk serangan nyata yang ditangkap honeypot.
 * Gaya konsisten dengan /dashboard (dark, cyan, monospace, class Tailwind STATIS).
 * Data berasal dari Python API :8000/logs* lewat proxy /api/logs*.
 */

import { useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import type { AttackLog, LogStats } from "@/lib/attackLogs";

// Class Tailwind STATIS per tipe serangan (v4 JIT tak generate class dinamis).
const TYPE: Record<string, { chip: string; bar: string }> = {
  sqli: { chip: "bg-red-500/15 text-red-300 ring-1 ring-red-500/40", bar: "bg-red-500" },
  xss: { chip: "bg-fuchsia-500/15 text-fuchsia-300 ring-1 ring-fuchsia-500/40", bar: "bg-fuchsia-500" },
  brute_force: { chip: "bg-yellow-500/15 text-yellow-300 ring-1 ring-yellow-500/40", bar: "bg-yellow-500" },
  path_traversal: { chip: "bg-emerald-500/15 text-emerald-300 ring-1 ring-emerald-500/40", bar: "bg-emerald-500" },
  command_injection: { chip: "bg-orange-500/15 text-orange-300 ring-1 ring-orange-500/40", bar: "bg-orange-500" },
  recon: { chip: "bg-cyan-500/15 text-cyan-300 ring-1 ring-cyan-500/40", bar: "bg-cyan-500" },
  ssti: { chip: "bg-violet-500/15 text-violet-300 ring-1 ring-violet-500/40", bar: "bg-violet-500" },
  xxe: { chip: "bg-teal-500/15 text-teal-300 ring-1 ring-teal-500/40", bar: "bg-teal-500" },
  ssrf: { chip: "bg-rose-500/15 text-rose-300 ring-1 ring-rose-500/40", bar: "bg-rose-500" },
  log4shell: { chip: "bg-lime-500/15 text-lime-300 ring-1 ring-lime-500/40", bar: "bg-lime-500" },
  nosql_injection: { chip: "bg-sky-500/15 text-sky-300 ring-1 ring-sky-500/40", bar: "bg-sky-500" },
  crlf_injection: { chip: "bg-orange-500/15 text-orange-300 ring-1 ring-orange-500/40", bar: "bg-orange-500" },
  normal: { chip: "bg-slate-500/15 text-slate-300 ring-1 ring-slate-500/40", bar: "bg-slate-500" },
  unknown: { chip: "bg-neutral-600/20 text-neutral-300 ring-1 ring-neutral-600/40", bar: "bg-neutral-500" },
};
const typeStyle = (t: string) => TYPE[t] ?? TYPE.unknown;

interface LogsResponse {
  count: number;
  logs: AttackLog[];
}

const pct = (v: number) => `${(v * 100).toFixed(0)}%`;

function fmtTime(iso: string): string {
  try {
    return new Date(iso).toLocaleString("en-GB", { hour12: false });
  } catch {
    return iso;
  }
}

function StatTile({ label, value, accent }: { label: string; value: number | string; accent?: string }) {
  return (
    <div className="flex flex-col gap-1 rounded-md border border-neutral-800 bg-neutral-900/60 px-4 py-3">
      <span className="text-[10px] font-medium uppercase tracking-widest text-neutral-500">{label}</span>
      <span className={`font-mono text-2xl font-semibold ${accent ?? "text-neutral-100"}`}>{value}</span>
    </div>
  );
}

function TypeChip({ t }: { t: string | null }) {
  const s = typeStyle(t ?? "unknown");
  return (
    <span className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-bold uppercase tracking-wider ${s.chip}`}>
      {t ?? "—"}
    </span>
  );
}

// Tipe yang dideteksi lewat PERILAKU/frekuensi (bukan dari isi payload).
const BEHAVIORAL = new Set(["brute_force", "recon"]);

/**
 * Verdict = kesimpulan akhir dari DUA sinyal terpisah:
 *  - konten (ML payload): menangkap injeksi (sqli/xss/…) dari isi request
 *  - perilaku/aturan (attack_type): menangkap brute_force/recon/signature
 * THREAT bila salah satu menandai serangan. Ini menjawab kebingungan
 * "kok brute_force tapi ml normal": ML benar (isi 1 login itu wajar), tapi
 * PERILAKU-nya (100 login/2 dtk) yang jahat → verdict tetap THREAT.
 */
function verdict(l: AttackLog): { label: "THREAT" | "BENIGN"; by: string } {
  const typeReal = !!l.attack_type && !["normal", "unknown"].includes(l.attack_type);
  const mlAttack = !!l.ml_prediction && l.ml_prediction !== "normal";
  if (typeReal || mlAttack) {
    let by: string;
    if (mlAttack && typeReal) by = "konten + perilaku";
    else if (mlAttack) by = "konten (ML payload)";
    else if (BEHAVIORAL.has(l.attack_type!)) by = "perilaku (frekuensi/session)";
    else by = "signature";
    return { label: "THREAT", by };
  }
  return { label: "BENIGN", by: "konten & aturan sepakat normal" };
}

function VerdictChip({ l }: { l: AttackLog }) {
  const v = verdict(l);
  const cls =
    v.label === "THREAT"
      ? "bg-red-500/15 text-red-300 ring-1 ring-red-500/40"
      : "bg-slate-500/15 text-slate-300 ring-1 ring-slate-500/40";
  return (
    <span
      title={`Terdeteksi via: ${v.by}`}
      className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-bold uppercase tracking-wider ${cls}`}
    >
      {v.label}
    </span>
  );
}

export default function AttackLogsPage() {
  const [stats, setStats] = useState<LogStats | null>(null);
  const [logs, setLogs] = useState<AttackLog[]>([]);
  const [detail, setDetail] = useState<AttackLog | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [live, setLive] = useState(false);
  const [now, setNow] = useState(Date.now());
  const [selected, setSelected] = useState<Set<number>>(new Set());
  const [busy, setBusy] = useState(false);

  // filter state
  const [fType, setFType] = useState("");
  const [fCategory, setFCategory] = useState("");
  const [fSource, setFSource] = useState("");
  const [fVerified, setFVerified] = useState("");
  const [search, setSearch] = useState("");

  const load = useCallback(async () => {
    try {
      const p = new URLSearchParams();
      if (fType) p.set("attack_type", fType);
      if (fCategory) p.set("attack_category", fCategory);
      if (fSource) p.set("source", fSource);
      if (fVerified) p.set("is_verified", fVerified);
      if (search) p.set("search", search);
      p.set("limit", "300");
      const [sRes, lRes] = await Promise.all([
        fetch("/api/logs/stats", { cache: "no-store" }),
        fetch(`/api/logs?${p}`, { cache: "no-store" }),
      ]);
      if (!sRes.ok || !lRes.ok) throw new Error(`HTTP ${sRes.status}/${lRes.status}`);
      setStats(await sRes.json());
      const lj: LogsResponse = await lRes.json();
      setLogs(lj.logs ?? []);
      setError(null);
    } catch (e) {
      setError((e as Error).message);
    }
  }, [fType, fCategory, fSource, fVerified, search]);

  useEffect(() => {
    load();
  }, [load]);

  useEffect(() => {
    if (!live) return;
    const p = setInterval(load, 4000);
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => {
      clearInterval(p);
      clearInterval(t);
    };
  }, [live, load]);

  const timelineMax = useMemo(
    () => Math.max(1, ...(stats?.timeline ?? []).map((x) => x.count)),
    [stats]
  );
  const typeEntries = useMemo(
    () => Object.entries(stats?.by_type ?? {}).sort((a, b) => b[1] - a[1]),
    [stats]
  );
  const typeMax = Math.max(1, ...typeEntries.map(([, c]) => c));
  const topType = typeEntries[0]?.[0] ?? "—";

  async function saveLabel(id: number, manual_label: string, notes: string) {
    await fetch(`/api/logs/${id}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ manual_label: manual_label || null, notes: notes || null, is_verified: 1 }),
    });
    setDetail(null);
    load();
  }
  async function delLog(id: number) {
    if (!confirm(`Hapus log #${id}?`)) return;
    await fetch(`/api/logs/${id}`, { method: "DELETE" });
    setDetail(null);
    load();
  }

  // --- Seleksi & aksi massal (triage cepat) ---
  function toggle(id: number) {
    setSelected((prev) => {
      const next = new Set(prev);
      next.has(id) ? next.delete(id) : next.add(id);
      return next;
    });
  }
  const allVisibleSelected = logs.length > 0 && logs.every((l) => selected.has(l.id));
  function toggleAllVisible() {
    setSelected((prev) => {
      if (logs.every((l) => prev.has(l.id))) return new Set();
      return new Set(logs.map((l) => l.id));
    });
  }
  async function bulk(op: "label" | "delete", extra: Record<string, unknown> = {}) {
    const ids = [...selected];
    if (ids.length === 0) return;
    if (op === "delete" && !confirm(`Hapus ${ids.length} log terpilih?`)) return;
    setBusy(true);
    try {
      await fetch("/api/logs/bulk", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ids, op, ...extra }),
      });
      setSelected(new Set());
      await load();
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="min-h-screen bg-[#0a0e14] text-neutral-200">
      {/* Header */}
      <header className="sticky top-0 z-10 border-b border-neutral-800 bg-[#0a0e14]/95 backdrop-blur">
        <div className="mx-auto flex max-w-[1400px] items-center justify-between px-6 py-3">
          <div className="flex items-center gap-3">
            <span className="font-mono text-sm font-bold tracking-tight text-cyan-400">
              SOC<span className="text-neutral-600">//</span>ATTACK_LOGS
            </span>
            <span className="hidden rounded bg-neutral-800 px-1.5 py-0.5 font-mono text-[10px] text-neutral-400 sm:inline">
              honeypot · serangan nyata
            </span>
          </div>
          <div className="flex items-center gap-3 font-mono text-[11px] text-neutral-500">
            <Link
              href="/dashboard"
              className="rounded border border-neutral-800 px-2 py-1 text-neutral-400 hover:border-cyan-700 hover:text-cyan-300"
            >
              ← Threat Console
            </Link>
            <button
              onClick={() => setLive((v) => !v)}
              className="flex items-center gap-1.5 rounded border border-neutral-800 px-2 py-1 hover:border-cyan-700"
            >
              <span className={`h-2 w-2 rounded-full ${live ? "animate-pulse bg-emerald-500" : "bg-neutral-600"}`} />
              {live ? "LIVE · 4s" : "PAUSED"}
            </button>
            {live && <span>{new Date(now).toLocaleTimeString("en-GB", { hour12: false })}</span>}
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-[1400px] px-6 py-5">
        {error && (
          <div className="mb-4 rounded-md border border-red-500/40 bg-red-500/10 px-4 py-2 font-mono text-xs text-red-300">
            Gagal memuat log: {error}. Pastikan Python API (:8000) jalan & `npm run dev` aktif.
          </div>
        )}

        {/* Stat tiles */}
        <section className="mb-5 grid grid-cols-2 gap-3 sm:grid-cols-4">
          <StatTile label="Total serangan" value={stats?.total ?? 0} accent="text-cyan-400" />
          <StatTile label="IP unik" value={stats?.unique_ips ?? 0} accent="text-fuchsia-400" />
          <StatTile label="Terverifikasi" value={stats?.verified ?? 0} accent="text-emerald-400" />
          <StatTile label="Tipe terbanyak" value={topType} />
        </section>

        {/* Charts: timeline + type breakdown */}
        <section className="mb-5 grid grid-cols-1 gap-3 lg:grid-cols-[2fr_1fr]">
          <div className="rounded-md border border-neutral-800 bg-neutral-900/40 p-4">
            <div className="mb-3 text-[10px] uppercase tracking-widest text-neutral-500">
              timeline serangan (per jam)
            </div>
            <div className="flex h-24 items-end gap-1">
              {(stats?.timeline ?? []).length === 0 && (
                <span className="font-mono text-xs text-neutral-600">belum ada data</span>
              )}
              {(stats?.timeline ?? []).map((x) => (
                <div key={x.hour} className="group flex flex-1 flex-col items-center justify-end" title={`${x.hour}:00 — ${x.count}`}>
                  <div
                    className="w-full rounded-t-sm bg-cyan-500/60 group-hover:bg-cyan-400"
                    style={{ height: `${(x.count / timelineMax) * 100}%` }}
                  />
                </div>
              ))}
            </div>
          </div>
          <div className="rounded-md border border-neutral-800 bg-neutral-900/40 p-4">
            <div className="mb-3 text-[10px] uppercase tracking-widest text-neutral-500">breakdown per tipe</div>
            <div className="flex flex-col gap-1.5">
              {typeEntries.length === 0 && <span className="font-mono text-xs text-neutral-600">belum ada data</span>}
              {typeEntries.map(([t, c]) => (
                <div key={t} className="flex items-center gap-2">
                  <span className="w-28 shrink-0 truncate font-mono text-[11px] text-neutral-400">{t}</span>
                  <div className="h-1.5 flex-1 overflow-hidden rounded-sm bg-neutral-800">
                    <div className={`h-full rounded-sm ${typeStyle(t).bar}`} style={{ width: `${(c / typeMax) * 100}%` }} />
                  </div>
                  <span className="w-8 shrink-0 text-right font-mono text-[11px] text-neutral-400">{c}</span>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* Filters + export */}
        <section className="mb-3 flex flex-wrap items-center gap-2">
          <select value={fType} onChange={(e) => setFType(e.target.value)} className="rounded border border-neutral-800 bg-neutral-900 px-2 py-1 font-mono text-[11px] text-neutral-300 focus:outline-none">
            <option value="">semua tipe</option>
            {typeEntries.map(([t, c]) => (
              <option key={t} value={t}>{t} ({c})</option>
            ))}
          </select>
          <select value={fCategory} onChange={(e) => setFCategory(e.target.value)} className="rounded border border-neutral-800 bg-neutral-900 px-2 py-1 font-mono text-[11px] text-neutral-300 focus:outline-none">
            <option value="">semua kategori</option>
            <option value="payload">payload</option>
            <option value="flow">flow</option>
          </select>
          <select value={fSource} onChange={(e) => setFSource(e.target.value)} className="rounded border border-neutral-800 bg-neutral-900 px-2 py-1 font-mono text-[11px] text-neutral-300 focus:outline-none">
            <option value="">semua sumber</option>
            <option value="honeypot">honeypot</option>
            <option value="ingest">ingest</option>
            <option value="manual">manual</option>
          </select>
          <select value={fVerified} onChange={(e) => setFVerified(e.target.value)} className="rounded border border-neutral-800 bg-neutral-900 px-2 py-1 font-mono text-[11px] text-neutral-300 focus:outline-none">
            <option value="">semua status</option>
            <option value="1">terverifikasi</option>
            <option value="0">belum verifikasi</option>
          </select>
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && load()}
            placeholder="cari url / body / UA…"
            className="min-w-[200px] flex-1 rounded border border-neutral-800 bg-neutral-900 px-2 py-1 font-mono text-[11px] text-neutral-300 focus:outline-none"
          />
          <a href="/api/logs/export?type=csv&category=payload" className="rounded border border-neutral-800 px-2 py-1 font-mono text-[11px] text-neutral-400 hover:border-cyan-700 hover:text-cyan-300">⬇ CSV payload</a>
          <a href="/api/logs/export?type=csv&category=flow" className="rounded border border-neutral-800 px-2 py-1 font-mono text-[11px] text-neutral-400 hover:border-cyan-700 hover:text-cyan-300">⬇ CSV flow</a>
          <a href="/api/logs/export?type=jsonl" className="rounded border border-neutral-800 px-2 py-1 font-mono text-[11px] text-neutral-400 hover:border-cyan-700 hover:text-cyan-300">⬇ JSONL</a>
        </section>

        {/* Table */}
        <section className="overflow-x-auto rounded-md border border-neutral-800">
          <table className="w-full border-collapse text-left">
            <thead>
              <tr className="border-b border-neutral-800 bg-neutral-900/60 font-mono text-[10px] uppercase tracking-wider text-neutral-500">
                <th className="px-3 py-2">
                  <input
                    type="checkbox"
                    checked={allVisibleSelected}
                    onChange={toggleAllVisible}
                    className="accent-cyan-500"
                    aria-label="pilih semua"
                  />
                </th>
                <th className="px-3 py-2">id</th>
                <th className="px-3 py-2">waktu</th>
                <th className="px-3 py-2">ip</th>
                <th className="px-3 py-2">method</th>
                <th className="px-3 py-2">verdict</th>
                <th className="px-3 py-2">tipe</th>
                <th className="px-3 py-2">prediksi ml</th>
                <th className="px-3 py-2">url / body</th>
                <th className="px-3 py-2">src</th>
                <th className="px-3 py-2">✓</th>
              </tr>
            </thead>
            <tbody className="font-mono text-[12px]">
              {logs.length === 0 && (
                <tr>
                  <td colSpan={11} className="py-12 text-center text-sm text-neutral-600">
                    Belum ada log. Jalankan honeypot (:8080) & kirim serangan, atau POST ke /logs/ingest.
                  </td>
                </tr>
              )}
              {logs.map((l) => (
                <tr
                  key={l.id}
                  onClick={() => setDetail(l)}
                  className={`cursor-pointer border-b border-neutral-800/60 hover:bg-neutral-900/50 ${selected.has(l.id) ? "bg-cyan-500/5" : ""}`}
                >
                  <td className="px-3 py-2" onClick={(e) => e.stopPropagation()}>
                    <input
                      type="checkbox"
                      checked={selected.has(l.id)}
                      onChange={() => toggle(l.id)}
                      className="accent-cyan-500"
                      aria-label={`pilih log ${l.id}`}
                    />
                  </td>
                  <td className="px-3 py-2 text-neutral-500">{l.id}</td>
                  <td className="px-3 py-2 text-neutral-400">{fmtTime(l.timestamp)}</td>
                  <td className="px-3 py-2 text-neutral-300">{l.source_ip}</td>
                  <td className="px-3 py-2 text-neutral-400">{l.method}</td>
                  <td className="px-3 py-2"><VerdictChip l={l} /></td>
                  <td className="px-3 py-2"><TypeChip t={l.attack_type} /></td>
                  <td className="px-3 py-2">
                    {l.ml_prediction ? (
                      <span className="text-neutral-300">
                        {l.ml_prediction}{" "}
                        {l.ml_confidence != null && (
                          <span className="text-neutral-500">{pct(l.ml_confidence)}</span>
                        )}
                      </span>
                    ) : (
                      <span className="text-neutral-600">—</span>
                    )}
                  </td>
                  <td className="max-w-[380px] truncate px-3 py-2 text-neutral-500" title={l.url ?? ""}>
                    {(l.url ?? "") + (l.body ? " · " + l.body : "")}
                  </td>
                  <td className="px-3 py-2 text-neutral-500">{l.source}</td>
                  <td className="px-3 py-2">{l.is_verified ? <span className="text-emerald-400">✓</span> : ""}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
        <div className="mt-2 text-right font-mono text-[11px] text-neutral-600">{logs.length} shown</div>
      </main>

      {/* Bulk action bar — triage cepat batch (mis. bersihkan noise favicon/browser) */}
      {selected.size > 0 && (
        <div className="fixed inset-x-0 bottom-4 z-30 flex justify-center px-4">
          <div className="flex flex-wrap items-center gap-2 rounded-lg border border-neutral-700 bg-[#0d1219] px-4 py-2.5 shadow-xl shadow-black/40">
            <span className="font-mono text-[12px] text-neutral-300">
              <span className="font-semibold text-cyan-400">{selected.size}</span> terpilih
            </span>
            <span className="mx-1 h-4 w-px bg-neutral-700" />
            <button
              disabled={busy}
              onClick={() => bulk("label", { manual_label: "normal", is_verified: 1 })}
              className="rounded bg-emerald-500/90 px-3 py-1 font-mono text-[11px] font-semibold text-neutral-900 hover:bg-emerald-400 disabled:opacity-50"
            >
              ✓ Tandai NORMAL
            </button>
            <button
              disabled={busy}
              onClick={() => bulk("label", { manual_label: "anomalous", is_verified: 1 })}
              className="rounded bg-amber-500/90 px-3 py-1 font-mono text-[11px] font-semibold text-neutral-900 hover:bg-amber-400 disabled:opacity-50"
            >
              ⚠ Tandai ANOMALOUS
            </button>
            <button
              disabled={busy}
              onClick={() => bulk("delete")}
              className="rounded border border-red-500/50 px-3 py-1 font-mono text-[11px] text-red-300 hover:bg-red-500/10 disabled:opacity-50"
            >
              🗑 Hapus
            </button>
            <button
              disabled={busy}
              onClick={() => setSelected(new Set())}
              className="rounded border border-neutral-700 px-3 py-1 font-mono text-[11px] text-neutral-400 hover:text-neutral-200 disabled:opacity-50"
            >
              batal
            </button>
          </div>
        </div>
      )}

      {detail && <DetailModal log={detail} onClose={() => setDetail(null)} onSave={saveLabel} onDelete={delLog} />}
    </div>
  );
}

function DetailModal({
  log,
  onClose,
  onSave,
  onDelete,
}: {
  log: AttackLog;
  onClose: () => void;
  onSave: (id: number, label: string, notes: string) => void;
  onDelete: (id: number) => void;
}) {
  const [label, setLabel] = useState(log.manual_label ?? "");
  const [notes, setNotes] = useState(log.notes ?? "");
  const row = (k: string, v: React.ReactNode) => (
    <>
      <div className="text-neutral-500">{k}</div>
      <div className="break-all text-neutral-300">{v}</div>
    </>
  );
  return (
    <div className="fixed inset-0 z-20 flex items-center justify-center bg-black/60 p-4" onClick={onClose}>
      <div
        className="max-h-[88vh] w-full max-w-2xl overflow-auto rounded-lg border border-neutral-800 bg-[#0d1219] p-5"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="mb-3 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <span className="font-mono text-sm font-semibold text-neutral-100">Log #{log.id}</span>
            <VerdictChip l={log} />
            <TypeChip t={log.attack_type} />
          </div>
          <button onClick={onClose} className="text-neutral-500 hover:text-neutral-200">✕</button>
        </div>

        {/* Penjelasan verdict: dua sinyal terpisah (konten ML + perilaku/aturan) */}
        <div className="mb-3 rounded border border-neutral-800 bg-neutral-900/50 p-2.5 font-mono text-[11px] text-neutral-400">
          <span className="text-neutral-500">verdict </span>
          <span className={verdict(log).label === "THREAT" ? "text-red-300" : "text-slate-300"}>
            {verdict(log).label}
          </span>
          <span className="text-neutral-600"> · terdeteksi via {verdict(log).by}</span>
          {BEHAVIORAL.has(log.attack_type) && log.ml_prediction === "normal" && (
            <div className="mt-1 text-neutral-500">
              ℹ️ ML membaca isi 1 request (login ini wajar → normal); yang jahat adalah
              POLA-nya (frekuensi tinggi) — ditangkap lapisan perilaku. Dua sinyal ini
              memang berbeda &amp; saling melengkapi.
            </div>
          )}
        </div>

        <div className="grid grid-cols-[130px_1fr] gap-x-4 gap-y-1.5 font-mono text-[12px]">
          {row("waktu", fmtTime(log.timestamp))}
          {row("sumber", `${log.source} · ${log.source_ip}`)}
          {row("session", log.session_id ?? "—")}
          {row("method", log.method ?? "—")}
          {row("url", log.url ?? "—")}
          {row("user-agent", log.user_agent ?? "—")}
          {row("kategori", log.attack_category)}
          {row(
            "prediksi ml",
            log.ml_prediction
              ? `${log.ml_prediction}${log.ml_confidence != null ? ` (${(log.ml_confidence * 100).toFixed(1)}% · ${log.ml_model_used ?? ""})` : ""}`
              : "—"
          )}
          {row("label manual", log.manual_label ?? "—")}
        </div>

        {log.body && (
          <>
            <div className="mt-3 text-[10px] uppercase tracking-widest text-neutral-500">body</div>
            <pre className="mt-1 max-h-40 overflow-auto rounded border border-neutral-800 bg-neutral-900/60 p-2 font-mono text-[11px] text-neutral-300">{log.body}</pre>
          </>
        )}
        {log.headers && (
          <>
            <div className="mt-3 text-[10px] uppercase tracking-widest text-neutral-500">headers</div>
            <pre className="mt-1 max-h-40 overflow-auto rounded border border-neutral-800 bg-neutral-900/60 p-2 font-mono text-[11px] text-neutral-300">{JSON.stringify(log.headers, null, 2)}</pre>
          </>
        )}
        {log.flow_features && (
          <>
            <div className="mt-3 text-[10px] uppercase tracking-widest text-neutral-500">flow features</div>
            <pre className="mt-1 max-h-40 overflow-auto rounded border border-neutral-800 bg-neutral-900/60 p-2 font-mono text-[11px] text-neutral-300">{JSON.stringify(log.flow_features, null, 2)}</pre>
          </>
        )}

        {/* Editor label / verifikasi */}
        <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-neutral-800 pt-3">
          <input
            value={label}
            onChange={(e) => setLabel(e.target.value)}
            placeholder="label manual (normal/anomalous/…)"
            className="rounded border border-neutral-800 bg-neutral-900 px-2 py-1 font-mono text-[11px] text-neutral-300 focus:outline-none"
          />
          <input
            value={notes}
            onChange={(e) => setNotes(e.target.value)}
            placeholder="catatan analis"
            className="min-w-[160px] flex-1 rounded border border-neutral-800 bg-neutral-900 px-2 py-1 font-mono text-[11px] text-neutral-300 focus:outline-none"
          />
          <button
            onClick={() => onSave(log.id, label, notes)}
            className="rounded bg-cyan-500 px-3 py-1 font-mono text-[11px] font-semibold text-neutral-900 hover:bg-cyan-400"
          >
            ✓ verifikasi & simpan
          </button>
          <button
            onClick={() => onDelete(log.id)}
            className="rounded border border-red-500/50 px-3 py-1 font-mono text-[11px] text-red-300 hover:bg-red-500/10"
          >
            hapus
          </button>
        </div>
      </div>
    </div>
  );
}
