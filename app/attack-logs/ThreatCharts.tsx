"use client";

/**
 * SOC Threat Charts v3 — Complete redesign.
 *
 * 1. ThreatTradingChart:  Wide candlestick bars + MA overlay + volume panel
 *    — looks like an actual trading terminal, not a generic line chart.
 * 2. AttackVectorDonutChart → replaced with TREEMAP heatmap grid.
 * 3. TopActorsMatrixChart → threat-ranked IP tiles with heat intensity.
 *
 * Palette: reds / oranges / ambers — this is a SOC threat feed, not a garden.
 */

import React, { useMemo, useState, useRef, useCallback } from "react";
import type { LogStats } from "@/lib/attackLogs";

/* ------------------------------------------------------------------ */
/*  Palette                                                           */
/* ------------------------------------------------------------------ */
const ATTACK_COLORS: Record<string, string> = {
  sqli: "#ef4444", xss: "#f97316", brute_force: "#eab308",
  path_traversal: "#e879f9", command_injection: "#fb923c",
  recon: "#38bdf8", ssti: "#a78bfa", xxe: "#c084fc",
  ssrf: "#f43f5e", log4shell: "#fb7185", nosql_injection: "#fbbf24",
  crlf_injection: "#fdba74", normal: "#475569", unknown: "#64748b",
};
const colorOf = (t: string) => ATTACK_COLORS[t] ?? "#64748b";

function fmtK(n: number) { return n >= 1000 ? `${(n / 1000).toFixed(1)}k` : String(n); }

/* ================================================================== */
/*  1. CANDLESTICK TRADING CHART                                      */
/* ================================================================== */
export function ThreatTradingChart({ stats }: { stats: LogStats | null }) {
  const ref = useRef<HTMLDivElement>(null);
  const [hIdx, setHIdx] = useState<number | null>(null);
  const [mx, setMx] = useState<number | null>(null);
  const [my, setMy] = useState<number | null>(null);

  const tl = stats?.timeline ?? [];

  /* Layout constants */
  const W = 960, CHART_H = 220, VOL_H = 50, GAP = 12;
  const FULL_H = CHART_H + GAP + VOL_H;
  const PL = 55, PR = 15, PT = 12, PB = 4;
  const chartW = W - PL - PR;

  /* Derived data */
  const { bars, maPts, maxV, avgV, totalV } = useMemo(() => {
    if (tl.length === 0) return { bars: [], maPts: [], maxV: 1, avgV: 0, totalV: 0 };
    const counts = tl.map((d) => d.count);
    const max = Math.max(...counts, 1);
    const avg = Math.round(counts.reduce((a, b) => a + b, 0) / counts.length);
    const total = counts.reduce((a, b) => a + b, 0);

    const barW = Math.min(80, Math.max(30, chartW / tl.length * 0.55));
    const spacing = chartW / Math.max(1, tl.length);

    const bs = tl.map((item, i) => {
      const cx = PL + spacing * i + spacing / 2;
      const h = (item.count / (max * 1.12)) * (CHART_H - PT - PB);
      const top = CHART_H - PB - h;
      // Simulate open/close candle: previous bar's close = this bar's "open"
      const prevCount = i > 0 ? tl[i - 1].count : item.count;
      const isUp = item.count >= prevCount;
      // Volume bar
      const vH = Math.max(3, (item.count / max) * (VOL_H - 8));
      const vTop = CHART_H + GAP + VOL_H - vH;
      return {
        cx, top, h, barW, count: item.count, hour: item.hour, isUp, prevCount,
        vTop, vH, idx: i,
      };
    });

    // MA(3)
    const ma = bs.map((b, i) => {
      const slice = bs.slice(Math.max(0, i - 2), i + 1);
      const avgH = slice.reduce((s, q) => s + q.top + q.h / 2, 0) / slice.length;
      const avgC = Math.round(slice.reduce((s, q) => s + q.count, 0) / slice.length);
      return { x: b.cx, y: avgH, avg: avgC };
    });

    return { bars: bs, maPts: ma, maxV: max, avgV: avg, totalV: total };
  }, [tl, chartW]);

  /* MA smooth path */
  const maPath = useMemo(() => {
    if (maPts.length < 2) return "";
    let d = `M${maPts[0].x},${maPts[0].y}`;
    for (let i = 0; i < maPts.length - 1; i++) {
      const p0 = maPts[Math.max(0, i - 1)];
      const p1 = maPts[i];
      const p2 = maPts[i + 1];
      const p3 = maPts[Math.min(maPts.length - 1, i + 2)];
      d += `C${p1.x + (p2.x - p0.x) / 6},${p1.y + (p2.y - p0.y) / 6} ${p2.x - (p3.x - p1.x) / 6},${p2.y - (p3.y - p1.y) / 6} ${p2.x},${p2.y}`;
    }
    return d;
  }, [maPts]);

  /* Trend line through bar tops */
  const trendPath = useMemo(() => {
    if (bars.length < 2) return "";
    const pts = bars.map((b) => ({ x: b.cx, y: b.top }));
    let d = `M${pts[0].x},${pts[0].y}`;
    for (let i = 0; i < pts.length - 1; i++) {
      const p0 = pts[Math.max(0, i - 1)];
      const p1 = pts[i];
      const p2 = pts[i + 1];
      const p3 = pts[Math.min(pts.length - 1, i + 2)];
      d += `C${p1.x + (p2.x - p0.x) / 6},${p1.y + (p2.y - p0.y) / 6} ${p2.x - (p3.x - p1.x) / 6},${p2.y - (p3.y - p1.y) / 6} ${p2.x},${p2.y}`;
    }
    return d;
  }, [bars]);

  /* Mouse */
  const onMove = useCallback((e: React.MouseEvent) => {
    if (!ref.current || bars.length === 0) return;
    const r = ref.current.getBoundingClientRect();
    const sx = ((e.clientX - r.left) / r.width) * W;
    const sy = ((e.clientY - r.top) / r.height) * FULL_H;
    setMx(sx); setMy(sy);
    let best = 0, bestD = Infinity;
    bars.forEach((b, i) => { const d = Math.abs(b.cx - sx); if (d < bestD) { bestD = d; best = i; } });
    setHIdx(best);
  }, [bars, FULL_H]);

  const onLeave = useCallback(() => { setHIdx(null); setMx(null); setMy(null); }, []);

  const active = hIdx !== null ? bars[hIdx] : null;
  const activeMA = hIdx !== null ? maPts[hIdx] : null;
  const delta = active
    ? active.prevCount > 0
      ? ((active.count - active.prevCount) / active.prevCount * 100)
      : 0
    : null;

  /* Y-axis ticks */
  const yTicks = [0.1, 0.35, 0.6, 0.85].map((r) => ({
    y: PT + r * (CHART_H - PT - PB),
    val: Math.round(maxV * 1.12 * (1 - r)),
  }));

  return (
    <div className="rounded-lg border border-neutral-800 bg-[#080b11] shadow-[0_0_60px_rgba(239,68,68,0.03)]">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-neutral-800/70 px-5 py-3">
        <div className="flex items-center gap-3">
          <span className="inline-block h-2 w-2 rounded-full bg-red-500 shadow-[0_0_8px_rgba(239,68,68,0.9)] animate-pulse" />
          <span className="font-mono text-xs font-bold uppercase tracking-wider text-red-400">
            threat velocity
          </span>
          <span className="rounded border border-neutral-700 bg-neutral-900 px-2 py-0.5 font-mono text-[9px] text-neutral-400">
            CANDLESTICK · MA(3)
          </span>
        </div>
        <div className="flex items-center gap-4 font-mono text-[11px]">
          {active ? (
            <>
              <div>
                <span className="text-neutral-500 text-[9px] mr-1">VOL</span>
                <span className="font-bold text-neutral-100">{active.count.toLocaleString()}</span>
                {delta !== null && (
                  <span className={`ml-1.5 text-[10px] font-bold ${delta >= 0 ? "text-red-400" : "text-amber-400"}`}>
                    {delta >= 0 ? "+" : ""}{delta.toFixed(1)}%
                  </span>
                )}
              </div>
              <div className="hidden sm:block">
                <span className="text-neutral-500 text-[9px] mr-1">MA</span>
                <span className="text-amber-400 font-semibold">{activeMA?.avg.toLocaleString()}</span>
              </div>
            </>
          ) : (
            <>
              <div><span className="text-neutral-500 text-[9px] mr-1">PEAK</span><span className="font-bold text-red-300">{fmtK(maxV)}</span></div>
              <div><span className="text-neutral-500 text-[9px] mr-1">AVG</span><span className="text-neutral-400">{fmtK(avgV)}/h</span></div>
              <div className="hidden sm:block"><span className="text-neutral-500 text-[9px] mr-1">TOTAL</span><span className="text-neutral-300">{fmtK(totalV)}</span></div>
            </>
          )}
        </div>
      </div>

      {/* Canvas */}
      <div
        ref={ref}
        onMouseMove={onMove}
        onMouseLeave={onLeave}
        className="relative cursor-crosshair select-none"
        style={{ height: 320 }}
      >
        {bars.length === 0 ? (
          <div className="flex h-full items-center justify-center font-mono text-xs text-neutral-600">menunggu data…</div>
        ) : (
          <svg viewBox={`0 0 ${W} ${FULL_H}`} className="h-full w-full" preserveAspectRatio="xMidYMid meet">
            <defs>
              <linearGradient id="cUp" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#ef4444" stopOpacity="0.95" />
                <stop offset="100%" stopColor="#991b1b" stopOpacity="0.6" />
              </linearGradient>
              <linearGradient id="cDown" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#78350f" stopOpacity="0.85" />
                <stop offset="100%" stopColor="#451a03" stopOpacity="0.5" />
              </linearGradient>
              <linearGradient id="vBar" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#dc2626" stopOpacity="0.55" />
                <stop offset="100%" stopColor="#7f1d1d" stopOpacity="0.15" />
              </linearGradient>
              <filter id="candleGlow">
                <feGaussianBlur stdDeviation="4" result="b" />
                <feMerge><feMergeNode in="b" /><feMergeNode in="SourceGraphic" /></feMerge>
              </filter>
              <filter id="lineGlow2">
                <feGaussianBlur stdDeviation="2" result="b" />
                <feMerge><feMergeNode in="b" /><feMergeNode in="SourceGraphic" /></feMerge>
              </filter>
            </defs>

            {/* Grid */}
            {yTicks.map((t, i) => (
              <g key={i}>
                <line x1={PL} y1={t.y} x2={W - PR} y2={t.y} stroke="#1a2332" strokeWidth="1" />
                <text x={PL - 8} y={t.y + 3} fill="#3b4d63" fontSize="9" fontFamily="monospace" textAnchor="end">{fmtK(t.val)}</text>
              </g>
            ))}
            {/* Chart bottom line */}
            <line x1={PL} y1={CHART_H} x2={W - PR} y2={CHART_H} stroke="#1a2332" strokeWidth="1" />
            {/* Volume separator */}
            <line x1={PL} y1={CHART_H + GAP / 2} x2={W - PR} y2={CHART_H + GAP / 2} stroke="#1a2332" strokeWidth="1" strokeDasharray="2 4" />
            <text x={PL + 4} y={CHART_H + GAP + 8} fill="#2a3a4e" fontSize="8" fontFamily="monospace">VOL</text>

            {/* Candlestick bars */}
            {bars.map((b, i) => {
              const hit = hIdx === i;
              // Wick line (thin vertical from candle top to bottom of chart)
              const wickTop = b.top - 6;
              const wickBot = CHART_H - PB;
              return (
                <g key={`c${i}`}>
                  {/* Wick */}
                  <line x1={b.cx} y1={wickTop} x2={b.cx} y2={wickBot} stroke={b.isUp ? "#ef444480" : "#78350f80"} strokeWidth="1.5" />
                  {/* Candle body */}
                  <rect
                    x={b.cx - b.barW / 2}
                    y={b.top}
                    width={b.barW}
                    height={Math.max(4, b.h)}
                    fill={b.isUp ? "url(#cUp)" : "url(#cDown)"}
                    rx="3"
                    className="transition-all duration-150"
                    filter={hit ? "url(#candleGlow)" : undefined}
                    opacity={hit ? 1 : 0.85}
                  />
                  {/* Top highlight line */}
                  <line
                    x1={b.cx - b.barW / 2 + 3}
                    y1={b.top + 1.5}
                    x2={b.cx + b.barW / 2 - 3}
                    y2={b.top + 1.5}
                    stroke={b.isUp ? "#fca5a5" : "#a16207"}
                    strokeWidth="1"
                    strokeLinecap="round"
                    opacity="0.7"
                  />
                  {/* Count label on top of candle */}
                  {hit && (
                    <text x={b.cx} y={b.top - 10} fill="#fca5a5" fontSize="10" fontFamily="monospace" textAnchor="middle" fontWeight="bold">
                      {b.count.toLocaleString()}
                    </text>
                  )}
                </g>
              );
            })}

            {/* Volume bars */}
            {bars.map((b, i) => (
              <rect
                key={`v${i}`}
                x={b.cx - b.barW / 2}
                y={b.vTop}
                width={b.barW}
                height={b.vH}
                fill="url(#vBar)"
                rx="2"
                opacity={hIdx === i ? 0.9 : 0.5}
              />
            ))}

            {/* Trend line through candle tops */}
            {trendPath && (
              <path d={trendPath} fill="none" stroke="#ef4444" strokeWidth="2" filter="url(#lineGlow2)" opacity="0.6" />
            )}

            {/* MA(3) overlay */}
            {maPath && (
              <path d={maPath} fill="none" stroke="#f59e0b" strokeWidth="1.8" strokeDasharray="6 4" opacity="0.7" />
            )}

            {/* Crosshair */}
            {mx !== null && my !== null && (
              <g>
                <line x1={mx} y1={0} x2={mx} y2={FULL_H} stroke="#ef444460" strokeWidth="1" strokeDasharray="3 3" />
                <line x1={PL} y1={my} x2={W - PR} y2={my} stroke="#ef444440" strokeWidth="1" strokeDasharray="3 3" />
                {/* Y-axis value tag */}
                <rect x={0} y={my - 8} width={PL - 4} height={16} rx="3" fill="#1c1917" stroke="#78350f" strokeWidth="1" />
                <text x={PL / 2 - 2} y={my + 3} fill="#fbbf24" fontSize="8" fontFamily="monospace" textAnchor="middle">
                  {fmtK(Math.round(maxV * 1.12 * (1 - (my - PT) / (CHART_H - PT - PB))))}
                </text>
              </g>
            )}

            {/* Hover indicator on candle */}
            {active && hIdx !== null && (
              <g>
                <rect x={active.cx - active.barW / 2 - 2} y={active.top - 2} width={active.barW + 4} height={active.h + 4} rx="4" fill="none" stroke="#fca5a5" strokeWidth="1.5" strokeDasharray="4 2" opacity="0.6" />
              </g>
            )}
          </svg>
        )}

        {/* Tooltip */}
        {active && hIdx !== null && (
          <div
            className="pointer-events-none absolute z-30 min-w-[140px] rounded border border-red-900/60 bg-[#0c0a09]/95 px-3 py-2.5 font-mono text-[11px] shadow-2xl backdrop-blur-sm"
            style={{
              left: `${Math.min(78, Math.max(8, (active.cx / W) * 100))}%`,
              top: 12,
              transform: "translateX(-50%)",
            }}
          >
            <div className="mb-1.5 border-b border-neutral-800 pb-1 text-[10px] text-red-400 font-bold">
              {active.hour.replace("T", "  ")}:00
            </div>
            <div className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5">
              <span className="text-neutral-500 text-[9px]">CLOSE</span>
              <span className="text-right font-bold text-neutral-100">{active.count.toLocaleString()}</span>
              <span className="text-neutral-500 text-[9px]">OPEN</span>
              <span className="text-right text-neutral-400">{active.prevCount.toLocaleString()}</span>
              <span className="text-neutral-500 text-[9px]">MA(3)</span>
              <span className="text-right text-amber-400">{activeMA?.avg.toLocaleString()}</span>
              <span className="text-neutral-500 text-[9px]">Δ</span>
              <span className={`text-right font-bold ${delta !== null && delta >= 0 ? "text-red-400" : "text-amber-400"}`}>
                {delta !== null ? `${delta >= 0 ? "+" : ""}${delta.toFixed(1)}%` : "—"}
              </span>
            </div>
          </div>
        )}
      </div>

      {/* X-axis */}
      <div className="flex items-center justify-around px-12 pb-3 font-mono text-[10px] text-neutral-500">
        {bars.map((b, i) => {
          const [d, h] = b.hour.split("T");
          return (
            <div key={i} className={`flex flex-col items-center transition-colors ${hIdx === i ? "text-red-400 font-bold" : ""}`}>
              <span>{h}:00</span>
              <span className="text-[8px] text-neutral-600">{d?.slice(5)}</span>
            </div>
          );
        })}
      </div>
    </div>
  );
}

/* ================================================================== */
/*  2. ATTACK TREEMAP — replaces the boring donut                     */
/* ================================================================== */
export function AttackVectorDonutChart({ stats }: { stats: LogStats | null }) {
  const [hover, setHover] = useState<string | null>(null);

  const entries = useMemo(
    () => Object.entries(stats?.by_type ?? {}).sort((a, b) => b[1] - a[1]),
    [stats],
  );
  const total = stats?.total || 1;

  /* Treemap layout — simple slice-and-dice */
  const cells = useMemo(() => {
    if (entries.length === 0) return [];
    const W = 400, H = 200;
    type Cell = { type: string; count: number; pct: string; color: string; x: number; y: number; w: number; h: number };
    const result: Cell[] = [];

    // Recursive slice
    function layout(items: [string, number][], x: number, y: number, w: number, h: number, vertical: boolean) {
      if (items.length === 0) return;
      if (items.length === 1) {
        const [t, c] = items[0];
        result.push({ type: t, count: c, pct: ((c / total) * 100).toFixed(1), color: colorOf(t), x, y, w, h });
        return;
      }

      const sum = items.reduce((s, [, c]) => s + c, 0);
      // Split into two groups: first item vs rest, OR balanced split
      // Find best split point
      let bestSplit = 1;
      let bestRatio = Infinity;
      let runSum = 0;
      for (let i = 0; i < items.length - 1; i++) {
        runSum += items[i][1];
        const r1 = runSum / sum;
        const aspect1 = vertical ? Math.max((w * r1) / h, h / (w * r1)) : Math.max(w / (h * r1), (h * r1) / w);
        const aspect2 = vertical ? Math.max((w * (1 - r1)) / h, h / (w * (1 - r1))) : Math.max(w / (h * (1 - r1)), (h * (1 - r1)) / w);
        const worstAspect = Math.max(aspect1, aspect2);
        if (worstAspect < bestRatio) { bestRatio = worstAspect; bestSplit = i + 1; }
      }

      const left = items.slice(0, bestSplit);
      const right = items.slice(bestSplit);
      const leftSum = left.reduce((s, [, c]) => s + c, 0);
      const ratio = leftSum / sum;

      if (vertical) {
        layout(left, x, y, w * ratio, h, !vertical);
        layout(right, x + w * ratio, y, w * (1 - ratio), h, !vertical);
      } else {
        layout(left, x, y, w, h * ratio, !vertical);
        layout(right, x, y + h * ratio, w, h * (1 - ratio), !vertical);
      }
    }

    layout(entries, 0, 0, W, H, true);
    return result;
  }, [entries, total]);

  const activeCell = hover ? cells.find((c) => c.type === hover) : null;

  return (
    <div className="rounded-lg border border-neutral-800 bg-[#080b11] p-4">
      <div className="mb-3 flex items-center justify-between border-b border-neutral-800 pb-2">
        <span className="font-mono text-xs font-bold uppercase tracking-wider text-orange-400">
          attack surface map
        </span>
        <span className="font-mono text-[10px] text-neutral-500">{cells.length} vectors · {total.toLocaleString()} total</span>
      </div>

      {cells.length === 0 ? (
        <div className="flex h-40 items-center justify-center font-mono text-xs text-neutral-600">belum ada data</div>
      ) : (
        <div className="relative" style={{ height: 220 }}>
          <svg viewBox="0 0 400 200" className="h-full w-full" preserveAspectRatio="xMidYMid meet">
            {cells.map((c) => {
              const isH = hover === c.type;
              const minDim = Math.min(c.w, c.h);
              const showLabel = minDim > 25;
              const showCount = c.w > 50 && c.h > 35;
              return (
                <g
                  key={c.type}
                  onMouseEnter={() => setHover(c.type)}
                  onMouseLeave={() => setHover(null)}
                  className="cursor-pointer"
                >
                  <rect
                    x={c.x + 1}
                    y={c.y + 1}
                    width={Math.max(0, c.w - 2)}
                    height={Math.max(0, c.h - 2)}
                    rx="4"
                    fill={c.color}
                    opacity={isH ? 0.95 : 0.55}
                    className="transition-all duration-200"
                    style={{ filter: isH ? `drop-shadow(0 0 8px ${c.color})` : "none" }}
                  />
                  {/* Darker overlay for depth */}
                  <rect
                    x={c.x + 1}
                    y={c.y + 1}
                    width={Math.max(0, c.w - 2)}
                    height={Math.max(0, c.h - 2)}
                    rx="4"
                    fill="black"
                    opacity={isH ? 0.1 : 0.35}
                    className="transition-opacity duration-200"
                  />
                  {showLabel && (
                    <text
                      x={c.x + c.w / 2}
                      y={c.y + c.h / 2 - (showCount ? 4 : 0)}
                      fill="white"
                      fontSize={minDim > 60 ? "11" : "9"}
                      fontFamily="monospace"
                      fontWeight="bold"
                      textAnchor="middle"
                      dominantBaseline="central"
                      opacity={isH ? 1 : 0.85}
                    >
                      {c.type}
                    </text>
                  )}
                  {showCount && (
                    <text
                      x={c.x + c.w / 2}
                      y={c.y + c.h / 2 + 12}
                      fill="white"
                      fontSize="9"
                      fontFamily="monospace"
                      textAnchor="middle"
                      dominantBaseline="central"
                      opacity="0.6"
                    >
                      {c.pct}% · {fmtK(c.count)}
                    </text>
                  )}
                </g>
              );
            })}
          </svg>

          {/* Hover detail card */}
          {activeCell && (
            <div className="pointer-events-none absolute right-3 top-3 z-10 rounded border bg-neutral-950/90 px-3 py-2 font-mono text-[11px] shadow-xl backdrop-blur"
              style={{ borderColor: activeCell.color + "60" }}>
              <div className="flex items-center gap-2 mb-1">
                <span className="h-2.5 w-2.5 rounded-sm" style={{ backgroundColor: activeCell.color }} />
                <span className="font-bold text-neutral-100 uppercase">{activeCell.type}</span>
              </div>
              <div className="text-neutral-400">
                <span className="text-neutral-100 font-bold">{activeCell.count.toLocaleString()}</span> attacks · <span className="font-semibold" style={{ color: activeCell.color }}>{activeCell.pct}%</span>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

/* ================================================================== */
/*  3. TOP ATTACKERS — threat-heat ranked tiles                       */
/* ================================================================== */
export function TopActorsMatrixChart({ stats }: { stats: LogStats | null }) {
  const ips = stats?.top_ips ?? [];
  const maxC = useMemo(() => Math.max(1, ...ips.map((x) => x.count)), [ips]);
  const total = stats?.total || 1;

  /* Heat intensity per rank */
  const heat = (count: number) => {
    const ratio = count / maxC;
    if (ratio > 0.7) return { bg: "bg-red-950/40", border: "border-red-800/50", bar: "from-red-600 to-red-500", text: "text-red-400", glow: "shadow-[inset_0_0_20px_rgba(239,68,68,0.08)]" };
    if (ratio > 0.3) return { bg: "bg-orange-950/30", border: "border-orange-900/40", bar: "from-orange-600 to-amber-500", text: "text-orange-400", glow: "" };
    if (ratio > 0.05) return { bg: "bg-amber-950/20", border: "border-amber-900/30", bar: "from-amber-600 to-yellow-500", text: "text-amber-400", glow: "" };
    return { bg: "bg-neutral-900/30", border: "border-neutral-800", bar: "from-neutral-600 to-neutral-500", text: "text-neutral-400", glow: "" };
  };

  return (
    <div className="rounded-lg border border-neutral-800 bg-[#080b11] p-4">
      <div className="mb-3 flex items-center justify-between border-b border-neutral-800 pb-2">
        <span className="font-mono text-xs font-bold uppercase tracking-wider text-amber-400">
          threat actors
        </span>
        <span className="font-mono text-[10px] text-neutral-500">{ips.length} hosts</span>
      </div>

      <div className="flex max-h-56 flex-col gap-1.5 overflow-y-auto pr-1">
        {ips.length === 0 && <span className="font-mono text-xs text-neutral-600">belum ada host</span>}
        {ips.map((actor, i) => {
          const pct = (actor.count / maxC) * 100;
          const share = ((actor.count / total) * 100).toFixed(1);
          const isLan = /^(192\.168|10\.|127\.)/.test(actor.ip);
          const h = heat(actor.count);

          return (
            <div key={actor.ip} className={`group flex flex-col gap-1.5 rounded-md border px-3 py-2 transition-all hover:brightness-125 ${h.bg} ${h.border} ${h.glow}`}>
              <div className="flex items-center justify-between font-mono text-[11px]">
                <div className="flex items-center gap-2">
                  <span className={`flex h-5 w-5 items-center justify-center rounded text-[9px] font-bold ${i < 3 ? `${h.text} bg-neutral-900/80` : "text-neutral-500 bg-neutral-900/50"}`}>
                    {i + 1}
                  </span>
                  <span className="font-semibold text-neutral-200">{actor.ip}</span>
                  {!isLan && (
                    <span className="rounded bg-red-950/60 px-1 py-px text-[8px] font-bold text-red-400 border border-red-900/40">
                      EXT
                    </span>
                  )}
                </div>
                <div className="flex items-baseline gap-1.5">
                  <span className={`font-bold ${h.text}`}>{actor.count.toLocaleString()}</span>
                  <span className="text-[9px] text-neutral-500">{share}%</span>
                </div>
              </div>
              <div className="h-1 w-full overflow-hidden rounded-full bg-neutral-800/60">
                <div className={`h-full rounded-full bg-gradient-to-r ${h.bar} transition-all duration-500`} style={{ width: `${Math.max(2, pct)}%` }} />
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
