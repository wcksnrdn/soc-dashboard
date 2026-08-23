"use client";

/**
 * /neural-network — Full-Page Neural Network Architecture Visualization
 * ======================================================================
 * Menampilkan arsitektur neural network CNN yang dipakai SOC secara penuh
 * di satu halaman. Jaring "hidup" (bergoyang seperti benang tertiup angin
 * sepoi-sepoi) DAN interaktif: ketik request, model ASLI (FastAPI) yang
 * menjawab, lalu kelas pemenang menyala + gelombang sinyal menjalar.
 *
 * Dua model:
 *   1. CNNOnly v9.1 — Detektor utama (biner: serangan vs normal), F1 0.993
 *   2. CNNMulti — Satpam tambahan (10 kelas jenis serangan)
 *
 * Angka arsitektur DIVERIFIKASI dari checkpoint .pt asli (bukan karangan).
 */

import { useState, useRef, useEffect, useCallback } from "react";
import Link from "next/link";

// ============================================================
// ARCHITECTURE DATA
// ============================================================

interface Layer {
  name: string;
  shortName: string;
  neurons: number;
  shape: string;
  desc: string;
  params: number;
  activation?: string;
}

interface ModelArch {
  id: string;
  name: string;
  role: string;
  badge: string;
  metric: string;
  metricLabel: string;
  totalParams: string;
  dataset: string;
  target: "binary" | "multiclass";
  layers: Layer[];
  outputLabels: string[];
}

const MODELS: ModelArch[] = [
  {
    id: "cnn_v9_1",
    name: "CNNOnly v9.1",
    role: "Detektor Utama",
    badge: "BINARY",
    metric: "0.993",
    metricLabel: "F1 Score",
    totalParams: "45.825",
    dataset: "CSIC 2010 + Honeypot + FWAF",
    target: "binary",
    layers: [
      { name: "Input", shortName: "IN", neurons: 8, shape: "336", desc: "336 karakter (truncate/pad)", params: 0 },
      { name: "Embedding", shortName: "EMB", neurons: 12, shape: "336 × 64", desc: "72 char → vektor 64-dimensi", params: 4608 },
      { name: "Conv1D", shortName: "CONV", neurons: 16, shape: "128 × 336", desc: "128 filter, kernel 5, + ReLU", params: 41088, activation: "ReLU" },
      { name: "MaxPool", shortName: "POOL", neurons: 12, shape: "128 × 168", desc: "Pool size 2, downsampling", params: 0 },
      { name: "Global Max", shortName: "GMP", neurons: 8, shape: "128", desc: "Satu nilai maks per filter", params: 0 },
      { name: "Dropout", shortName: "DROP", neurons: 8, shape: "128", desc: "30% neuron dimatikan", params: 0 },
      { name: "Dense", shortName: "FC", neurons: 1, shape: "1", desc: "128 → 1 logit", params: 129 },
      { name: "Sigmoid", shortName: "σ", neurons: 1, shape: "p", desc: "Logit → probabilitas [0,1]", params: 0 },
    ],
    outputLabels: ["Normal", "Serangan"],
  },
  {
    id: "cnn_multi",
    name: "CNNMulti",
    role: "Satpam Tambahan (Asisten Jenis)",
    badge: "10 CLASS",
    metric: "99% held-out · ~90% novel",
    metricLabel: "Accuracy",
    totalParams: "46.986",
    dataset: "CSIC 2010 (signature-derived labels)",
    target: "multiclass",
    layers: [
      { name: "Input", shortName: "IN", neurons: 8, shape: "336", desc: "336 karakter (truncate/pad)", params: 0 },
      { name: "Embedding", shortName: "EMB", neurons: 12, shape: "336 × 64", desc: "72 char → vektor 64-dimensi", params: 4608 },
      { name: "Conv1D", shortName: "CONV", neurons: 16, shape: "128 × 336", desc: "128 filter, kernel 5, + ReLU", params: 41088, activation: "ReLU" },
      { name: "MaxPool", shortName: "POOL", neurons: 12, shape: "128 × 168", desc: "Pool size 2", params: 0 },
      { name: "Global Max", shortName: "GMP", neurons: 8, shape: "128", desc: "Satu nilai maks per filter", params: 0 },
      { name: "Dropout", shortName: "DROP", neurons: 8, shape: "128", desc: "30% neuron dimatikan", params: 0 },
      { name: "Dense", shortName: "FC", neurons: 5, shape: "10", desc: "128 → 10 logits", params: 1290 },
      { name: "Softmax", shortName: "SM", neurons: 5, shape: "10p", desc: "Logits → distribusi 10 kelas", params: 0 },
    ],
    outputLabels: [
      "normal", "sqli", "xss", "path_traversal", "command_injection",
      "ssti", "ssrf", "log4shell", "nosql_injection", "crlf_injection",
    ],
  },
];

const EXAMPLES = [
  { label: "Benign", req: "GET /products?category=books&page=2" },
  { label: "SQLi", req: "GET /products?id=1' OR '1'='1" },
  { label: "XSS", req: "GET /search?q=<script>alert(1)</script>" },
  { label: "Path", req: "GET /download?file=../../../etc/passwd" },
];

const HTTP_METHODS = ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"];

interface Prediction {
  winner: string;
  confidence: number;
  target: "binary" | "multiclass";
  top3?: { type: string; prob: number }[];
  subtype?: string;
  subtype_source?: string;
  note?: string;
}

function parseRequest(raw: string): { method: string; payloadText: string } {
  const trimmed = raw.trim();
  const sp = trimmed.indexOf(" ");
  if (sp > 0) {
    const first = trimmed.slice(0, sp).toUpperCase();
    if (HTTP_METHODS.includes(first)) {
      return { method: first, payloadText: trimmed.slice(sp + 1).trim() };
    }
  }
  return { method: "GET", payloadText: trimmed };
}

// ============================================================
// UTILITIES
// ============================================================

function rgba(r: number, g: number, b: number, a: number) {
  return `rgba(${r},${g},${b},${a})`;
}

// Main accent: cool cyan-white
const C = { r: 160, g: 220, b: 255 }; // soft cyan-white
const W = { r: 255, g: 255, b: 255 };
const HIT = { r: 130, g: 255, b: 200 }; // green-cyan flash for the signal sweep

// ============================================================
// NEURAL NETWORK CANVAS
// ============================================================

interface NPos { x: number; y: number; r: number; }
interface Particle {
  li: number; fi: number; ti: number;
  progress: number; speed: number;
}

function NNCanvas({ model, pulseKey }: { model: ModelArch; pulseKey: number }) {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const containerRef = useRef<HTMLDivElement>(null);
  const animRef = useRef(0);
  const neuronsRef = useRef<NPos[][]>([]);
  const particlesRef = useRef<Particle[]>([]);
  const hovRef = useRef<number | null>(null);
  const [hovered, setHovered] = useState<number | null>(null);
  const timeRef = useRef(0);
  const pulseStartRef = useRef<number>(-99999);

  // Trigger a signal sweep whenever a fresh prediction lands.
  useEffect(() => {
    if (pulseKey > 0) pulseStartRef.current = timeRef.current;
  }, [pulseKey]);

  const layout = useCallback((w: number, h: number): NPos[][] => {
    const layers = model.layers;
    const n = layers.length;
    const px = 70, py = 40;
    const uw = w - px * 2;
    const gap = uw / (n - 1);
    const maxN = Math.max(...layers.map(l => l.neurons));
    const nr = Math.min(11, (h - py * 2) / (maxN * 3.4));
    const result: NPos[][] = [];
    for (let li = 0; li < n; li++) {
      const cnt = layers[li].neurons;
      const x = px + li * gap;
      const sp = Math.min(nr * 3.2, (h - py * 2) / (cnt + 1));
      const th = (cnt - 1) * sp;
      const sy = h / 2 - th / 2;
      const arr: NPos[] = [];
      for (let ni = 0; ni < cnt; ni++) {
        arr.push({ x, y: sy + ni * sp, r: nr });
      }
      result.push(arr);
    }
    return result;
  }, [model]);

  const spawn = useCallback((neurons: NPos[][]): Particle[] => {
    const ps: Particle[] = [];
    for (let li = 0; li < neurons.length - 1; li++) {
      const fl = neurons[li].length;
      const tl = neurons[li + 1].length;
      const count = Math.max(3, Math.min(6, Math.ceil(fl * tl * 0.06)));
      for (let p = 0; p < count; p++) {
        ps.push({
          li,
          fi: Math.floor(Math.random() * fl),
          ti: Math.floor(Math.random() * tl),
          progress: Math.random(),
          speed: 0.003 + Math.random() * 0.005,
        });
      }
    }
    return ps;
  }, []);

  const draw = useCallback((ctx: CanvasRenderingContext2D, w: number, h: number) => {
    const base = neuronsRef.current;
    const particles = particlesRef.current;
    const hov = hovRef.current;
    const now = timeRef.current;
    if (!base.length) return;

    const ts = now / 1000;
    const PX = 70;
    const uw = w - PX * 2;

    // --- Signal sweep (dipicu prediksi): gelombang cahaya menjalar kiri→kanan ---
    const SWEEP_MS = 1600;
    const sweepProg = (now - pulseStartRef.current) / SWEEP_MS;
    const sweepActive = sweepProg >= 0 && sweepProg <= 1.15;
    const sweepX = PX + sweepProg * uw;
    const boostAt = (x: number) => {
      if (!sweepActive) return 0;
      const d = x - sweepX;
      return Math.exp(-(d * d) / (2 * 70 * 70)); // gaussian, sigma 70px
    };

    // --- Angin sepoi-sepoi: tiap neuron bergoyang halus (fase beda = organik) ---
    const swayOf = (n: NPos, li: number, ni: number): NPos => {
      const ph = li * 0.55 + ni * 0.8;
      const dx = Math.sin(ts * 0.8 + ph) * 2.2;
      const dy = Math.sin(ts * 0.55 + ph * 1.4) * 4.5 + Math.cos(ts * 0.33 + n.x * 0.012) * 2.6;
      return { x: n.x + dx, y: n.y + dy, r: n.r };
    };
    const neurons = base.map((L, li) => L.map((n, ni) => swayOf(n, li, ni)));

    // Riak "benang" pada titik kontrol bezier → tali melengkung tertiup angin
    const belly = (li: number, fi: number, ti: number) =>
      Math.sin(ts * 0.9 + li * 0.7 + fi * 0.5 + ti * 0.4) * 5;

    ctx.clearRect(0, 0, w, h);

    // Draw connections — ALWAYS VISIBLE, glowing, bergoyang
    for (let li = 0; li < neurons.length - 1; li++) {
      const from = neurons[li];
      const to = neurons[li + 1];
      const isHov = hov === li || hov === li + 1;

      for (let fi = 0; fi < from.length; fi++) {
        for (let ti = 0; ti < to.length; ti++) {
          const a = from[fi], b = to[ti];
          const bst = Math.max(boostAt(a.x), boostAt(b.x));

          const baseAlpha = (isHov ? 0.18 : 0.045) + bst * 0.28;
          const col = bst > 0.15 ? HIT : C;
          const grad = ctx.createLinearGradient(a.x, a.y, b.x, b.y);
          grad.addColorStop(0, rgba(col.r, col.g, col.b, baseAlpha));
          grad.addColorStop(0.5, rgba(col.r, col.g, col.b, baseAlpha * 1.3));
          grad.addColorStop(1, rgba(col.r, col.g, col.b, baseAlpha));

          ctx.beginPath();
          ctx.strokeStyle = grad;
          ctx.lineWidth = (isHov ? 1 : 0.4) + bst * 1.1;
          const cpx = (a.x + b.x) / 2;
          const wv = belly(li, fi, ti);
          ctx.moveTo(a.x, a.y);
          ctx.bezierCurveTo(cpx, a.y + wv, cpx, b.y + wv, b.x, b.y);
          ctx.stroke();
        }
      }
    }

    // Draw particles — flowing through connections (naik-turun ikut belok benang)
    for (const p of particles) {
      const from = neurons[p.li]?.[p.fi];
      const to = neurons[p.li + 1]?.[p.ti];
      if (!from || !to) continue;

      const boost = sweepActive ? 1 + boostAt((from.x + to.x) / 2) * 1.5 : 1;
      p.progress += p.speed * boost;
      if (p.progress >= 1) {
        p.progress = 0;
        p.fi = Math.floor(Math.random() * neurons[p.li].length);
        p.ti = Math.floor(Math.random() * neurons[p.li + 1].length);
        p.speed = 0.003 + Math.random() * 0.005;
        continue;
      }

      const t = p.progress;
      const cpx = (from.x + to.x) / 2;
      const wv = belly(p.li, p.fi, p.ti);
      const cp1y = from.y + wv, cp2y = to.y + wv;
      // Cubic bezier interpolation (match connection curve, termasuk riak benang)
      const px = (1 - t) ** 3 * from.x + 3 * (1 - t) ** 2 * t * cpx + 3 * (1 - t) * t * t * cpx + t ** 3 * to.x;
      const py = (1 - t) ** 3 * from.y + 3 * (1 - t) ** 2 * t * cp1y + 3 * (1 - t) * t * t * cp2y + t ** 3 * to.y;
      const alpha = Math.sin(Math.PI * t) * 0.85;
      const bst = boostAt(px);
      const col = bst > 0.2 ? HIT : C;

      const glowR = 7 + bst * 5;
      const glow = ctx.createRadialGradient(px, py, 0, px, py, glowR);
      glow.addColorStop(0, rgba(col.r, col.g, col.b, alpha * (0.5 + bst * 0.5)));
      glow.addColorStop(1, rgba(col.r, col.g, col.b, 0));
      ctx.fillStyle = glow;
      ctx.beginPath();
      ctx.arc(px, py, glowR, 0, Math.PI * 2);
      ctx.fill();

      ctx.fillStyle = rgba(W.r, W.g, W.b, alpha * 0.9);
      ctx.beginPath();
      ctx.arc(px, py, 1.6 + bst * 1.2, 0, Math.PI * 2);
      ctx.fill();
    }

    // Draw neurons (bergoyang) + label (posisi dasar, biar teks stabil)
    for (let li = 0; li < neurons.length; li++) {
      const isHov = hov === li;

      for (let ni = 0; ni < neurons[li].length; ni++) {
        const n = neurons[li][ni];
        const bst = boostAt(n.x);
        const scale = (isHov ? 1.15 : 1) + bst * 0.25;
        const r = n.r * scale;
        const col = bst > 0.2 ? HIT : C;

        const glowR = r * (isHov ? 3 : 2) * (1 + bst * 0.6);
        const glow = ctx.createRadialGradient(n.x, n.y, r * 0.6, n.x, n.y, glowR);
        glow.addColorStop(0, rgba(col.r, col.g, col.b, (isHov ? 0.15 : 0.04) + bst * 0.28));
        glow.addColorStop(1, rgba(col.r, col.g, col.b, 0));
        ctx.fillStyle = glow;
        ctx.beginPath();
        ctx.arc(n.x, n.y, glowR, 0, Math.PI * 2);
        ctx.fill();

        const bodyGrad = ctx.createRadialGradient(
          n.x - r * 0.25, n.y - r * 0.25, 0,
          n.x, n.y, r
        );
        bodyGrad.addColorStop(0, rgba(W.r, W.g, W.b, (isHov ? 0.28 : 0.14) + bst * 0.4));
        bodyGrad.addColorStop(0.6, rgba(col.r, col.g, col.b, (isHov ? 0.18 : 0.08) + bst * 0.3));
        bodyGrad.addColorStop(1, rgba(col.r, col.g, col.b, 0.02));

        ctx.fillStyle = bodyGrad;
        ctx.beginPath();
        ctx.arc(n.x, n.y, r, 0, Math.PI * 2);
        ctx.fill();

        ctx.strokeStyle = rgba(col.r, col.g, col.b, (isHov ? 0.5 : 0.18) + bst * 0.4);
        ctx.lineWidth = (isHov ? 1.2 : 0.6) + bst;
        ctx.beginPath();
        ctx.arc(n.x, n.y, r, 0, Math.PI * 2);
        ctx.stroke();
      }

      // Layer label (pakai posisi DASAR agar teks tak ikut bergetar)
      const cx = base[li][0]?.x ?? 0;
      const maxY = Math.max(...base[li].map(n => n.y));
      const minY = Math.min(...base[li].map(n => n.y));

      ctx.fillStyle = isHov ? rgba(W.r, W.g, W.b, 0.9) : rgba(W.r, W.g, W.b, 0.4);
      ctx.font = `${isHov ? "600 " : ""}11px 'Geist Mono', ui-monospace, monospace`;
      ctx.textAlign = "center";
      ctx.textBaseline = "bottom";
      ctx.fillText(model.layers[li].name, cx, minY - 20);

      ctx.fillStyle = rgba(C.r, C.g, C.b, isHov ? 0.5 : 0.22);
      ctx.font = "9px 'Geist Mono', ui-monospace, monospace";
      ctx.textBaseline = "top";
      ctx.fillText(model.layers[li].shape, cx, maxY + 20);

      if (model.layers[li].activation && isHov) {
        ctx.fillStyle = rgba(C.r, C.g, C.b, 0.35);
        ctx.font = "8px 'Geist Mono', ui-monospace, monospace";
        ctx.fillText(`+ ${model.layers[li].activation}`, cx, maxY + 32);
      }
    }

    // Flow direction arrows
    const arrowY = h / 2;
    ctx.fillStyle = rgba(C.r, C.g, C.b, 0.15);
    ctx.font = "20px sans-serif";
    ctx.textAlign = "left";
    ctx.textBaseline = "middle";
    ctx.fillText("→", 15, arrowY);
    ctx.textAlign = "right";
    ctx.fillText("→", w - 15, arrowY);
  }, [model]);

  // Setup
  useEffect(() => {
    const canvas = canvasRef.current;
    const container = containerRef.current;
    if (!canvas || !container) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    const resize = () => {
      const rect = container.getBoundingClientRect();
      const dpr = window.devicePixelRatio || 1;
      canvas.width = rect.width * dpr;
      canvas.height = rect.height * dpr;
      canvas.style.width = `${rect.width}px`;
      canvas.style.height = `${rect.height}px`;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      neuronsRef.current = layout(rect.width, rect.height);
      particlesRef.current = spawn(neuronsRef.current);
    };
    resize();
    window.addEventListener("resize", resize);

    let running = true;
    const animate = () => {
      if (!running) return;
      timeRef.current += 16;
      const rect = container.getBoundingClientRect();
      draw(ctx, rect.width, rect.height);
      animRef.current = requestAnimationFrame(animate);
    };
    animate();

    return () => {
      running = false;
      cancelAnimationFrame(animRef.current);
      window.removeEventListener("resize", resize);
    };
  }, [layout, spawn, draw]);

  // Mouse
  const onMove = useCallback((e: React.MouseEvent<HTMLCanvasElement>) => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const rect = canvas.getBoundingClientRect();
    const mx = e.clientX - rect.left;
    const neurons = neuronsRef.current;
    let found: number | null = null;
    for (let li = 0; li < neurons.length; li++) {
      const lx = neurons[li][0]?.x ?? 0;
      if (Math.abs(mx - lx) < 28) { found = li; break; }
    }
    hovRef.current = found;
    setHovered(found);
  }, []);

  const onLeave = useCallback(() => {
    hovRef.current = null;
    setHovered(null);
  }, []);

  return (
    <div className="relative flex-1">
      <div ref={containerRef} className="absolute inset-0">
        <canvas
          ref={canvasRef}
          className="absolute inset-0 cursor-crosshair"
          onMouseMove={onMove}
          onMouseLeave={onLeave}
        />
      </div>

      {hovered !== null && (
        <div className="nn-layer-info pointer-events-none absolute bottom-4 left-1/2 -translate-x-1/2 rounded-lg border border-white/[0.06] bg-[#0a0e16]/90 px-5 py-3 backdrop-blur-md">
          <div className="flex items-center gap-3">
            <span className="font-mono text-xs font-semibold text-white/80">
              {model.layers[hovered].name}
            </span>
            <span className="rounded bg-white/[0.06] px-1.5 py-0.5 font-mono text-[10px] text-white/30">
              {model.layers[hovered].shape}
            </span>
            {model.layers[hovered].params > 0 && (
              <span className="font-mono text-[10px] text-cyan-400/50">
                {model.layers[hovered].params.toLocaleString("id-ID")} params
              </span>
            )}
          </div>
          <p className="mt-1 text-[11px] text-white/40">{model.layers[hovered].desc}</p>
        </div>
      )}
    </div>
  );
}

// ============================================================
// DEMO PANEL — ketik request, model ASLI yang menjawab
// ============================================================

function DemoPanel({
  model,
  onPredict,
  prediction,
  loading,
  error,
}: {
  model: ModelArch;
  onPredict: (raw: string) => void;
  prediction: Prediction | null;
  loading: boolean;
  error: string | null;
}) {
  const [input, setInput] = useState(EXAMPLES[1].req);

  const submit = () => {
    if (input.trim() && !loading) onPredict(input);
  };

  const parsed = parseRequest(input);

  return (
    <div className="pointer-events-auto absolute right-4 top-4 z-20 w-[340px] rounded-xl border border-white/[0.07] bg-[#0a0e16]/85 p-4 backdrop-blur-md">
      <div className="mb-2 flex items-center justify-between">
        <span className="font-mono text-[11px] font-semibold text-white/70">
          COBA MODEL ASLI
        </span>
        <span className="rounded bg-cyan-400/10 px-1.5 py-0.5 font-mono text-[9px] text-cyan-400/60">
          {model.target === "binary" ? "/predict/payload" : "/predict/type"}
        </span>
      </div>

      <div className="flex gap-1.5">
        <input
          value={input}
          onChange={(e) => setInput(e.target.value)}
          onKeyDown={(e) => e.key === "Enter" && submit()}
          spellCheck={false}
          placeholder="GET /products?id=1' OR '1'='1"
          className="min-w-0 flex-1 rounded-md border border-white/[0.08] bg-black/30 px-2.5 py-1.5 font-mono text-[11px] text-white/80 outline-none placeholder:text-white/20 focus:border-cyan-400/30"
        />
        <button
          onClick={submit}
          disabled={loading || !input.trim()}
          className="shrink-0 rounded-md border border-cyan-400/20 bg-cyan-400/10 px-3 py-1.5 font-mono text-[11px] text-cyan-300/80 transition hover:bg-cyan-400/20 disabled:opacity-40"
        >
          {loading ? "…" : "Analisa"}
        </button>
      </div>

      {/* method + path yang benar-benar dikirim ke model */}
      <div className="mt-1.5 flex items-center gap-1.5 font-mono text-[9px] text-white/25">
        <span className="rounded bg-white/[0.05] px-1 py-0.5 text-cyan-400/40">{parsed.method}</span>
        <span className="truncate">{parsed.payloadText || "(kosong)"}</span>
      </div>

      {/* contoh cepat */}
      <div className="mt-2 flex flex-wrap gap-1">
        {EXAMPLES.map((ex) => (
          <button
            key={ex.label}
            onClick={() => setInput(ex.req)}
            className="rounded border border-white/[0.06] px-1.5 py-0.5 font-mono text-[9px] text-white/30 transition hover:border-white/15 hover:text-white/55"
          >
            {ex.label}
          </button>
        ))}
      </div>

      {error && (
        <p className="mt-2 rounded-md border border-red-400/20 bg-red-400/[0.06] px-2 py-1.5 font-mono text-[10px] leading-relaxed text-red-300/70">
          {error}
        </p>
      )}

      {prediction && !error && (
        <div className="mt-3 border-t border-white/[0.06] pt-3">
          <div className="flex items-baseline justify-between">
            <span className="font-mono text-[10px] text-white/30">Prediksi model</span>
            <span className="font-mono text-[10px] text-white/30">
              {(prediction.confidence * 100).toFixed(1)}%
            </span>
          </div>
          <div className="mt-1 flex items-center gap-2">
            <span
              className={`font-mono text-sm font-bold ${
                prediction.winner === "Normal" || prediction.winner === "normal"
                  ? "text-emerald-300/90"
                  : "text-rose-300/90"
              }`}
            >
              {prediction.winner}
            </span>
            {prediction.subtype && prediction.subtype !== "normal" && (
              <span className="rounded bg-white/[0.05] px-1.5 py-0.5 font-mono text-[9px] text-white/35">
                dugaan: {prediction.subtype} · {prediction.subtype_source === "signature_heuristic" ? "signature" : "model"}
              </span>
            )}
          </div>

          {/* bar confidence */}
          <div className="mt-1.5 h-1 overflow-hidden rounded-full bg-white/[0.06]">
            <div
              className="h-full rounded-full bg-gradient-to-r from-cyan-400/50 to-cyan-300/80 transition-all"
              style={{ width: `${Math.round(prediction.confidence * 100)}%` }}
            />
          </div>

          {/* top-3 (multiclass) */}
          {prediction.top3 && (
            <div className="mt-2.5 space-y-1">
              {prediction.top3.map((t, i) => (
                <div key={t.type} className="flex items-center gap-2">
                  <span className={`w-28 shrink-0 truncate font-mono text-[10px] ${i === 0 ? "text-cyan-300/80" : "text-white/35"}`}>
                    {t.type}
                  </span>
                  <div className="h-1 flex-1 overflow-hidden rounded-full bg-white/[0.05]">
                    <div
                      className={`h-full rounded-full ${i === 0 ? "bg-cyan-400/70" : "bg-white/20"}`}
                      style={{ width: `${Math.round(t.prob * 100)}%` }}
                    />
                  </div>
                  <span className="w-9 shrink-0 text-right font-mono text-[9px] text-white/30">
                    {(t.prob * 100).toFixed(0)}%
                  </span>
                </div>
              ))}
            </div>
          )}

          {prediction.target === "multiclass" && (
            <p className="mt-2 font-mono text-[9px] leading-relaxed text-amber-300/40">
              ⚠ Asisten penjenisan (novel ~70%). Vonis serangan-atau-bukan pakai detektor biner.
            </p>
          )}
        </div>
      )}
    </div>
  );
}

// ============================================================
// MAIN PAGE
// ============================================================

export default function NeuralNetworkPage() {
  const [activeModel, setActiveModel] = useState(0);
  const model = MODELS[activeModel];

  const [prediction, setPrediction] = useState<Prediction | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [pulseKey, setPulseKey] = useState(0);

  // Reset hasil saat ganti model (dua model beda output).
  useEffect(() => {
    setPrediction(null);
    setError(null);
  }, [activeModel]);

  const onPredict = useCallback(async (raw: string) => {
    const { method, payloadText } = parseRequest(raw);
    setLoading(true);
    setError(null);
    try {
      const res = await fetch("/api/nn-predict", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ payloadText, method, target: model.target }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      setPrediction(data as Prediction);
      setPulseKey((k) => k + 1); // picu gelombang sinyal di canvas
    } catch (e) {
      setError((e as Error).message);
      setPrediction(null);
    } finally {
      setLoading(false);
    }
  }, [model.target]);

  const winner = prediction?.winner;

  return (
    <div className="flex h-screen flex-col overflow-hidden bg-[#06090e]">
      {/* Header */}
      <header className="z-10 flex shrink-0 items-center justify-between border-b border-white/[0.04] px-6 py-3">
        <div className="flex items-center gap-4">
          <span className="font-mono text-sm font-bold tracking-tight text-white/60">
            SOC<span className="text-white/15">//</span><span className="text-white/40">NEURAL_NETWORK</span>
          </span>
          <div className="hidden h-4 w-px bg-white/[0.06] sm:block" />
          <span className="hidden font-mono text-[10px] text-white/20 sm:block">
            Deep Learning Architecture Visualizer
          </span>
        </div>
        <Link
          href="/dashboard"
          className="rounded-md border border-white/[0.06] px-3 py-1 font-mono text-[10px] text-white/30 transition hover:border-white/10 hover:text-white/50"
        >
          ← Dashboard
        </Link>
      </header>

      {/* Model switcher bar */}
      <div className="z-10 flex shrink-0 items-center gap-4 border-b border-white/[0.03] px-6 py-2.5">
        <div className="flex gap-1">
          {MODELS.map((m, i) => (
            <button
              key={m.id}
              onClick={() => setActiveModel(i)}
              className={`group relative rounded-md px-4 py-2 font-mono text-[11px] transition-all ${
                activeModel === i
                  ? "bg-white/[0.05] text-white/80"
                  : "text-white/25 hover:bg-white/[0.02] hover:text-white/40"
              }`}
            >
              <span className="font-semibold">{m.name}</span>
              <span className={`ml-2 rounded px-1.5 py-0.5 text-[9px] ${
                activeModel === i
                  ? "bg-cyan-400/10 text-cyan-400/60"
                  : "bg-white/[0.03] text-white/15"
              }`}>
                {m.badge}
              </span>
              {activeModel === i && (
                <div className="absolute bottom-0 left-2 right-2 h-px bg-gradient-to-r from-transparent via-cyan-400/30 to-transparent" />
              )}
            </button>
          ))}
        </div>

        <div className="h-4 w-px bg-white/[0.04]" />

        <div className="flex items-center gap-4 text-[10px]">
          <span className="text-white/15">{model.role}</span>
          <div className="flex items-center gap-1.5">
            <span className="text-white/20">{model.metricLabel}</span>
            <span className="font-mono font-bold text-cyan-400/60">{model.metric}</span>
          </div>
          <div className="hidden items-center gap-1.5 lg:flex">
            <span className="text-white/20">Params</span>
            <span className="font-mono text-white/35">{model.totalParams}</span>
          </div>
          <div className="hidden items-center gap-1.5 xl:flex">
            <span className="text-white/20">Dataset</span>
            <span className="font-mono text-white/35">{model.dataset}</span>
          </div>
        </div>
      </div>

      {/* Canvas + demo panel */}
      <div className="relative flex flex-1">
        <NNCanvas model={model} pulseKey={pulseKey} />
        <DemoPanel
          model={model}
          onPredict={onPredict}
          prediction={prediction}
          loading={loading}
          error={error}
        />
      </div>

      {/* Bottom bar — layer overview + output labels (pemenang menyala) */}
      <div className="z-10 shrink-0 border-t border-white/[0.03] px-6 py-2.5">
        <div className="flex items-center justify-between gap-4">
          <div className="flex items-center gap-1 overflow-x-auto">
            {model.layers.map((l, i) => (
              <div key={l.name} className="flex items-center gap-1">
                <div className="flex items-center gap-1 rounded px-2 py-1 font-mono text-[10px] text-white/30 transition hover:bg-white/[0.03] hover:text-white/50">
                  <span>{l.shortName}</span>
                  {l.params > 0 && (
                    <span className="text-[8px] text-cyan-400/30">{l.params.toLocaleString("id-ID")}</span>
                  )}
                </div>
                {i < model.layers.length - 1 && (
                  <span className="text-[8px] text-white/10">→</span>
                )}
              </div>
            ))}
          </div>
          <div className="flex items-center gap-2 text-[10px]">
            <span className="shrink-0 text-white/15">Output:</span>
            <div className="flex flex-wrap justify-end gap-1">
              {model.outputLabels.map((l) => {
                const isWinner = winner === l;
                return (
                  <span
                    key={l}
                    className={`rounded px-1.5 py-0.5 font-mono text-[9px] transition-all ${
                      isWinner
                        ? "bg-cyan-400/20 text-cyan-200 shadow-[0_0_12px_rgba(120,220,255,0.35)] ring-1 ring-cyan-400/40"
                        : "bg-white/[0.03] text-white/25"
                    }`}
                  >
                    {l}
                  </span>
                );
              })}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
