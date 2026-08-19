"use client";

/**
 * /dl-anatomy — "Anatomi Otak DL"
 * ================================
 * Halaman edukasi yang memvisualkan, TAHAP DEMI TAHAP ala n8n, bagaimana model
 * DL final (CNN-only) "menerjemahkan" sebuah request menjadi keputusan
 * normal/serangan. Semua angka (token, logit, probabilitas, saliency, aktivasi
 * filter) diambil ASLI dari model lewat /api/explain -> FastAPI /explain/payload.
 *
 * Fitur inti: peta perhatian (saliency) — karakter mana yang "menyalakan neuron".
 */

import { useState, type ReactNode } from "react";
import Link from "next/link";
import type { ExplainResult } from "@/lib/pythonApi";

const PRESETS: { label: string; kind: string; method: string; text: string }[] = [
  {
    label: "SQL Injection",
    kind: "sqli",
    method: "GET",
    text: "http://localhost:8080/tienda1/publico/anadir.jsp?id=1 union select username,password from users--",
  },
  {
    label: "XSS",
    kind: "xss",
    method: "GET",
    text: "http://localhost:8080/tienda1/publico/comentar.jsp?texto=<script>alert(document.cookie)</script>",
  },
  {
    label: "Path Traversal",
    kind: "traversal",
    method: "GET",
    text: "http://localhost:8080/tienda1/publico/download.jsp?file=../../../../etc/passwd",
  },
  {
    label: "Command Injection",
    kind: "cmdi",
    method: "GET",
    text: "http://localhost:8080/tienda1/publico/ping.jsp?host=127.0.0.1;cat /etc/passwd",
  },
  {
    label: "Normal (benign)",
    kind: "normal",
    method: "GET",
    text: "http://localhost:8080/tienda1/publico/anadir.jsp?id=123&cantidad=2&precio=49.99",
  },
];

export default function DlAnatomyPage() {
  const [payload, setPayload] = useState(PRESETS[0].text);
  const [method, setMethod] = useState("GET");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ExplainResult | null>(null);

  async function analyze(text = payload, m = method) {
    setLoading(true);
    setError(null);
    try {
      const res = await fetch("/api/explain", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ payloadText: text, method: m }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      setResult(data);
    } catch (e) {
      setError((e as Error).message);
      setResult(null);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="min-h-screen bg-[#0a0e14] text-neutral-200">
      {/* Header */}
      <header className="sticky top-0 z-10 border-b border-neutral-800 bg-[#0a0e14]/95 backdrop-blur">
        <div className="mx-auto flex max-w-[1200px] flex-wrap items-center justify-between gap-3 px-6 py-3">
          <div className="flex items-center gap-3">
            <span className="font-mono text-sm font-bold tracking-tight text-cyan-400">
              SOC<span className="text-neutral-600">//</span>DL_ANATOMY
            </span>
            <span className="hidden rounded bg-neutral-800 px-1.5 py-0.5 font-mono text-[10px] text-neutral-400 sm:inline">
              CNN-only · F1 0.993 · 45.825 params
            </span>
          </div>
          <Link
            href="/dashboard"
            className="rounded border border-neutral-800 px-2.5 py-1 font-mono text-[11px] text-neutral-400 hover:border-cyan-700 hover:text-cyan-300"
          >
            ← Threat Console
          </Link>
        </div>
      </header>

      <main className="mx-auto max-w-[1200px] px-6 py-6">
        {/* Intro */}
        <div className="mb-5 rounded-lg border border-neutral-800 bg-neutral-900/40 p-4">
          <h1 className="mb-1 text-lg font-semibold text-neutral-100">
            Bagaimana &quot;otak&quot; DL kita membaca sebuah serangan?
          </h1>
          <p className="text-sm leading-relaxed text-neutral-400">
            Model kita bukan kotak ajaib. Ia membaca request <em>huruf demi huruf</em>,
            menyalakan 128 &quot;detektor pola&quot; kecil, lalu mengambil sinyal terkuat untuk
            memutuskan. Ketik/pilih sebuah request di bawah, dan halaman ini akan
            membongkar setiap tahapnya — termasuk{" "}
            <span className="text-cyan-300">karakter mana yang paling menyalakan neuron</span>.
            Semua angka diambil <span className="text-cyan-300">langsung dari model asli</span>.
          </p>
        </div>

        {/* Panel input */}
        <div className="mb-6 rounded-lg border border-neutral-800 bg-neutral-900/60 p-4">
          <div className="mb-3 flex flex-wrap gap-2">
            {PRESETS.map((p) => (
              <button
                key={p.label}
                onClick={() => {
                  setPayload(p.text);
                  setMethod(p.method);
                  analyze(p.text, p.method);
                }}
                className={`rounded-md border px-2.5 py-1 font-mono text-[11px] transition ${
                  p.kind === "normal"
                    ? "border-emerald-800 text-emerald-300 hover:bg-emerald-500/10"
                    : "border-neutral-700 text-neutral-300 hover:border-red-700 hover:bg-red-500/10 hover:text-red-300"
                }`}
              >
                {p.label}
              </button>
            ))}
          </div>
          <div className="flex flex-col gap-2 sm:flex-row">
            <select
              value={method}
              onChange={(e) => setMethod(e.target.value)}
              className="rounded border border-neutral-700 bg-neutral-950 px-2 py-2 font-mono text-xs text-cyan-300 focus:outline-none"
            >
              <option>GET</option>
              <option>POST</option>
            </select>
            <textarea
              value={payload}
              onChange={(e) => setPayload(e.target.value)}
              rows={2}
              spellCheck={false}
              className="flex-1 resize-y rounded border border-neutral-700 bg-neutral-950 px-3 py-2 font-mono text-xs text-neutral-200 focus:border-cyan-700 focus:outline-none"
              placeholder="URL + body request (tanpa method)…"
            />
            <button
              onClick={() => analyze()}
              disabled={loading}
              className="rounded bg-cyan-600 px-4 py-2 font-mono text-xs font-semibold text-white hover:bg-cyan-500 disabled:opacity-50"
            >
              {loading ? "Menganalisis…" : "▸ Analisis alur"}
            </button>
          </div>
        </div>

        {error && (
          <div className="mb-6 rounded-md border border-red-500/40 bg-red-500/10 px-4 py-3 font-mono text-xs text-red-300">
            {error}
          </div>
        )}

        {result && <Result result={result} />}
      </main>
    </div>
  );
}

/* ============================ RESULT ============================ */
function Result({ result: r }: { result: ExplainResult }) {
  const attack = r.attack;
  const pct = Math.round(r.proba * 100);

  return (
    <div className="space-y-6">
      {/* Verdict */}
      <div
        className={`rounded-lg border p-4 ${
          attack
            ? "border-red-500/40 bg-red-500/5"
            : "border-emerald-500/40 bg-emerald-500/5"
        }`}
      >
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <div className="text-[10px] uppercase tracking-widest text-neutral-500">
              Keputusan model
            </div>
            <div
              className={`text-2xl font-bold ${
                attack ? "text-red-400" : "text-emerald-400"
              }`}
            >
              {attack ? "SERANGAN" : "NORMAL"}
              {attack && (
                <span className="ml-2 rounded bg-red-500/15 px-2 py-0.5 align-middle font-mono text-xs uppercase text-red-300 ring-1 ring-red-500/40">
                  {r.attack_type}
                </span>
              )}
            </div>
            {attack && (
              <div className="mt-1 text-[11px] text-neutral-500">
                sub-tipe <span className="text-neutral-400">{r.attack_type}</span> dari{" "}
                <span className="text-amber-400">signature heuristik</span>, bukan dari
                model (CSIC hanya berlabel biner) — kejujuran metodologi.
              </div>
            )}
          </div>
          {/* Gauge */}
          <div className="flex items-center gap-3">
            <div className="text-right">
              <div className="text-[10px] uppercase tracking-widest text-neutral-500">
                Prob. serangan
              </div>
              <div
                className={`font-mono text-2xl font-bold ${
                  attack ? "text-red-400" : "text-emerald-400"
                }`}
              >
                {(r.proba * 100).toFixed(2)}%
              </div>
              <div className="text-[10px] text-neutral-600">logit = {r.logit}</div>
            </div>
            <Gauge pct={pct} attack={attack} />
          </div>
        </div>
      </div>

      {/* Peta perhatian / saliency */}
      <Saliency r={r} />

      {/* Pipeline n8n + detektor */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-[1fr_360px]">
        <Pipeline r={r} />
        <div className="space-y-6">
          <TopFilters r={r} />
          <ArchCard r={r} />
        </div>
      </div>
    </div>
  );
}

/* ---- Gauge lingkaran sederhana ---- */
function Gauge({ pct, attack }: { pct: number; attack: boolean }) {
  const R = 26;
  const C = 2 * Math.PI * R;
  const off = C * (1 - pct / 100);
  const color = attack ? "#f87171" : "#34d399";
  return (
    <svg width="68" height="68" viewBox="0 0 68 68" className="shrink-0">
      <circle cx="34" cy="34" r={R} fill="none" stroke="#1f2937" strokeWidth="7" />
      <circle
        cx="34"
        cy="34"
        r={R}
        fill="none"
        stroke={color}
        strokeWidth="7"
        strokeLinecap="round"
        strokeDasharray={C}
        strokeDashoffset={off}
        transform="rotate(-90 34 34)"
        style={{ transition: "stroke-dashoffset 0.7s ease" }}
      />
      <text
        x="34"
        y="38"
        textAnchor="middle"
        className="fill-neutral-300 font-mono"
        fontSize="13"
      >
        {pct}%
      </text>
    </svg>
  );
}

/* ---- Peta perhatian (saliency heatmap) ---- */
function Saliency({ r }: { r: ExplainResult }) {
  const canon = r.input.canonical;
  const used = canon.slice(0, r.n_chars_used);
  const rest = canon.slice(r.n_chars_used);
  return (
    <div className="rounded-lg border border-neutral-800 bg-neutral-900/60 p-4">
      <div className="mb-1 flex items-center gap-2">
        <span className="text-sm font-semibold text-neutral-100">
          🔥 Peta perhatian — karakter yang menyalakan neuron
        </span>
      </div>
      <p className="mb-3 text-[11px] leading-relaxed text-neutral-500">
        Makin merah = makin besar kontribusinya mendorong keputusan{" "}
        <span className="text-red-300">&quot;serangan&quot;</span>. Ini bukan tebakan:
        dihitung dari dekomposisi skor akhir (logit = Σ bobot × aktivasi filter),
        dipetakan balik ke jendela karakter pemenang tiap filter.
      </p>
      <div className="rounded-md border border-neutral-800 bg-[#0b0f16] p-3 font-mono text-[13px] leading-7 break-all">
        {used.split("").map((ch, i) => {
          const s = r.saliency[i] ?? 0;
          const bg = s > 0.02 ? `rgba(239,68,68,${(s * 0.85).toFixed(3)})` : "transparent";
          const strong = s > 0.5;
          return (
            <span
              key={i}
              style={{ backgroundColor: bg }}
              className={`rounded-[2px] ${strong ? "text-white" : "text-neutral-400"}`}
              title={`kontribusi ${(s * 100).toFixed(0)}%`}
            >
              {ch === " " ? " " : ch}
            </span>
          );
        })}
        {rest && <span className="text-neutral-700">{rest}</span>}
      </div>
      <div className="mt-2 flex items-center gap-3 text-[10px] text-neutral-500">
        <span>rendah</span>
        <div className="h-2 w-40 rounded-sm bg-gradient-to-r from-transparent via-red-500/40 to-red-500" />
        <span>tinggi</span>
        {r.truncated && (
          <span className="ml-auto text-amber-500">
            ⚠ dipotong di {r.arch.max_len} karakter (sisanya abu-abu)
          </span>
        )}
      </div>
    </div>
  );
}

/* ---- Detektor pola paling berpengaruh ---- */
function TopFilters({ r }: { r: ExplainResult }) {
  const max = Math.max(...r.top_filters.map((f) => Math.abs(f.contribution)), 0.001);
  return (
    <div className="rounded-lg border border-neutral-800 bg-neutral-900/60 p-4">
      <div className="mb-1 text-sm font-semibold text-neutral-100">
        🧠 Detektor pola paling menyala
      </div>
      <p className="mb-3 text-[11px] text-neutral-500">
        8 dari 128 filter dengan pengaruh terbesar + potongan teks yang memicunya.
      </p>
      <div className="space-y-2">
        {r.top_filters.map((f, i) => {
          const w = (Math.abs(f.contribution) / max) * 100;
          const atk = f.pushes === "serangan";
          return (
            <div key={i} className="flex items-center gap-2">
              <code
                className={`w-24 shrink-0 truncate rounded px-1.5 py-0.5 text-[11px] ${
                  atk ? "bg-red-500/10 text-red-300" : "bg-sky-500/10 text-sky-300"
                }`}
                title={f.window_text}
              >
                {f.window_text.replace(/ /g, "␣") || "∅"}
              </code>
              <div className="h-2 flex-1 overflow-hidden rounded-sm bg-neutral-800">
                <div
                  className={`h-full rounded-sm ${atk ? "bg-red-500/70" : "bg-sky-500/70"}`}
                  style={{ width: `${w}%` }}
                />
              </div>
              <span className="w-12 shrink-0 text-right font-mono text-[10px] text-neutral-500">
                {f.contribution > 0 ? "+" : ""}
                {f.contribution.toFixed(2)}
              </span>
            </div>
          );
        })}
      </div>
      <div className="mt-2 flex gap-4 text-[10px] text-neutral-500">
        <span>
          <span className="text-red-400">■</span> dorong ke serangan
        </span>
        <span>
          <span className="text-sky-400">■</span> dorong ke normal
        </span>
      </div>
    </div>
  );
}

/* ---- Kartu arsitektur ---- */
function ArchCard({ r }: { r: ExplainResult }) {
  const rows: [string, string | number][] = [
    ["Vocab (karakter unik)", r.arch.vocab_size],
    ["Panjang maks input", `${r.arch.max_len} char`],
    ["Dimensi embedding", r.arch.embed_dim],
    ["Jumlah filter Conv1D", r.arch.num_filters],
    ["Ukuran jendela (kernel)", `${r.arch.kernel} char`],
    ["Total parameter", r.arch.params.toLocaleString("id-ID")],
  ];
  return (
    <div className="rounded-lg border border-neutral-800 bg-neutral-900/60 p-4">
      <div className="mb-3 text-sm font-semibold text-neutral-100">📐 Spesifikasi model</div>
      <dl className="space-y-1.5">
        {rows.map(([k, v]) => (
          <div key={k} className="flex justify-between text-[11px]">
            <dt className="text-neutral-500">{k}</dt>
            <dd className="font-mono text-neutral-300">{v}</dd>
          </div>
        ))}
      </dl>
      <p className="mt-3 text-[10px] leading-relaxed text-neutral-600">
        Hanya ~46 ribu parameter — sangat ringan, namun mengalahkan Random Forest
        (F1 0.993 vs 0.977) sekaligus ~19× lebih cepat.
      </p>
    </div>
  );
}

/* ============================ PIPELINE ============================ */
function Pipeline({ r }: { r: ExplainResult }) {
  const canon = r.input.canonical;
  const unknown = r.tokens.filter((t) => !t.known).length;
  const nodes: { icon: string; title: string; desc: string; shape?: string; body: ReactNode }[] = [
    {
      icon: "📥",
      title: "1 · Input request",
      desc: "Request mentah yang masuk (method + URL + parameter).",
      body: (
        <code className="block break-all text-[11px] text-neutral-300">
          <span className="text-cyan-400">{r.input.method}</span> {r.input.raw}
        </code>
      ),
    },
    {
      icon: "🧼",
      title: "2 · Kanonikalisasi",
      desc: "URL-decode + huruf kecil — samakan bentuk dengan saat training (biar trik encoding tak mengelabui).",
      body: <code className="block break-all text-[11px] text-emerald-300">{canon}</code>,
    },
    {
      icon: "🔤",
      title: "3 · Tokenisasi karakter",
      desc: "Tiap karakter jadi satu angka indeks. Model baca per-huruf, bukan per-kata.",
      shape: `${r.n_chars_used} token`,
      body: (
        <div>
          <div className="flex flex-wrap gap-1">
            {r.tokens.slice(0, 30).map((t, i) => (
              <span
                key={i}
                className={`inline-flex flex-col items-center rounded border px-1 py-0.5 ${
                  t.known ? "border-neutral-700 bg-neutral-800/60" : "border-amber-700 bg-amber-500/10"
                }`}
              >
                <span className="font-mono text-[11px] text-neutral-200">
                  {t.ch === " " ? "␣" : t.ch}
                </span>
                <span className="font-mono text-[9px] text-neutral-500">{t.id}</span>
              </span>
            ))}
            {r.tokens.length > 30 && (
              <span className="self-center text-[10px] text-neutral-600">
                +{r.tokens.length - 30} lagi…
              </span>
            )}
          </div>
          <div className="mt-2 text-[10px] text-neutral-500">
            vocab {r.arch.vocab_size} karakter · {unknown > 0 ? (
              <span className="text-amber-500">{unknown} char tak dikenal (&lt;unk&gt;)</span>
            ) : (
              "semua karakter dikenal"
            )}
          </div>
        </div>
      ),
    },
    {
      icon: "🧬",
      title: "4 · Embedding",
      desc: "Tiap angka indeks ditukar jadi vektor 64 angka — 'makna' karakter yang dipelajari model.",
      shape: `${r.n_chars_used} × ${r.arch.embed_dim}`,
      body: <SchematicGrid rows={4} cols={16} label={`matriks ${r.arch.max_len} × ${r.arch.embed_dim} (ilustrasi bentuk)`} />,
    },
    {
      icon: "🔍",
      title: "5 · Conv1D + ReLU",
      desc: `${r.arch.num_filters} 'detektor pola' menggeser jendela ${r.arch.kernel} karakter di sepanjang teks, mencari potongan mencurigakan (mis. "union", "<scr", "../").`,
      shape: `${r.arch.num_filters} × ${r.arch.conv_len}`,
      body: <SchematicGrid rows={5} cols={20} label={`${r.arch.num_filters} peta fitur (ilustrasi)`} wave />,
    },
    {
      icon: "🗜️",
      title: "6 · MaxPooling",
      desc: "Ringkas tiap 2 langkah jadi sinyal terkuat — buang detail, simpan yang penting.",
      shape: `${r.arch.num_filters} × ${r.arch.pooled_len}`,
      body: <SchematicGrid rows={5} cols={10} label={`dipadatkan → ${r.arch.pooled_len} kolom`} />,
    },
    {
      icon: "🎯",
      title: "7 · Global Max-Pooling",
      desc: "Dari tiap detektor, ambil SATU nilai maksimum di seluruh teks. Hasil: 128 angka 'skor pola tertinggi'. Di sinilah posisi pemenang menentukan peta perhatian di atas.",
      shape: `${r.arch.num_filters} angka`,
      body: <ActivationBars filters={r.top_filters} />,
    },
    {
      icon: "⚖️",
      title: "8 · Dense (128 → 1)",
      desc: "128 skor ditimbang jadi satu angka mentah (logit). Positif → condong serangan.",
      body: (
        <div className="flex items-center gap-2 text-sm">
          <span className="text-neutral-500 text-[11px]">logit =</span>
          <span
            className={`font-mono text-lg font-bold ${
              r.logit > 0 ? "text-red-400" : "text-emerald-400"
            }`}
          >
            {r.logit > 0 ? "+" : ""}
            {r.logit}
          </span>
        </div>
      ),
    },
    {
      icon: "📈",
      title: "9 · Sigmoid",
      desc: "Logit dipadatkan ke rentang 0–1 jadi probabilitas.",
      body: <SigmoidCurve proba={r.proba} logit={r.logit} />,
    },
    {
      icon: r.attack ? "🚨" : "✅",
      title: "10 · Keputusan",
      desc: "Ambang 0.5 memisahkan normal vs serangan.",
      body: (
        <div className="text-[12px]">
          <span className="font-mono text-neutral-400">{(r.proba * 100).toFixed(2)}%</span>{" "}
          {r.proba >= 0.5 ? "≥" : "<"} 50% →{" "}
          <span className={r.attack ? "font-bold text-red-400" : "font-bold text-emerald-400"}>
            {r.attack ? `SERANGAN (${r.attack_type})` : "NORMAL"}
          </span>
        </div>
      ),
    },
  ];

  return (
    <div className="rounded-lg border border-neutral-800 bg-neutral-900/40 p-4">
      <div className="mb-4 text-sm font-semibold text-neutral-100">
        ⛓️ Alur berpikir model — 10 tahap
      </div>
      <div className="flex flex-col">
        {nodes.map((n, i) => (
          <div key={i}>
            <div
              className="dl-node rounded-lg border border-neutral-800 bg-neutral-900/70 p-3"
              style={{ animationDelay: `${i * 90}ms` }}
            >
              <div className="flex items-start gap-3">
                <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md bg-neutral-800 text-base">
                  {n.icon}
                </div>
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-[13px] font-semibold text-neutral-100">{n.title}</span>
                    {n.shape && (
                      <span className="rounded bg-cyan-500/10 px-1.5 py-0.5 font-mono text-[10px] text-cyan-300 ring-1 ring-cyan-500/30">
                        {n.shape}
                      </span>
                    )}
                  </div>
                  <p className="mt-0.5 text-[11px] leading-relaxed text-neutral-500">{n.desc}</p>
                  <div className="mt-2">{n.body}</div>
                </div>
              </div>
            </div>
            {i < nodes.length - 1 && <div className="dl-connector mx-auto h-6 w-px bg-neutral-700" />}
          </div>
        ))}
      </div>
    </div>
  );
}

/* ---- Ilustrasi grid (bentuk tensor, bukan nilai asli) ---- */
function SchematicGrid({
  rows,
  cols,
  label,
  wave = false,
}: {
  rows: number;
  cols: number;
  label: string;
  wave?: boolean;
}) {
  return (
    <div>
      <div
        className="grid gap-[2px]"
        style={{ gridTemplateColumns: `repeat(${cols}, minmax(0, 1fr))` }}
      >
        {Array.from({ length: rows * cols }).map((_, i) => {
          const r = Math.floor(i / cols);
          const c = i % cols;
          // pola deterministik hanya untuk ILUSTRASI (bukan aktivasi asli)
          const v = wave
            ? (Math.sin(c * 0.7 + r) + 1) / 2
            : ((i * 37) % 100) / 100;
          return (
            <div
              key={i}
              className="aspect-square rounded-[1px]"
              style={{ backgroundColor: `rgba(34,211,238,${(0.12 + v * 0.55).toFixed(2)})` }}
            />
          );
        })}
      </div>
      <div className="mt-1 text-[10px] italic text-neutral-600">{label}</div>
    </div>
  );
}

/* ---- Bar aktivasi filter teratas (nilai ASLI) ---- */
function ActivationBars({ filters }: { filters: ExplainResult["top_filters"] }) {
  const max = Math.max(...filters.map((f) => f.activation), 0.001);
  return (
    <div>
      <div className="flex items-end gap-1" style={{ height: 48 }}>
        {filters.map((f, i) => (
          <div
            key={i}
            className="flex-1 rounded-t bg-cyan-500/60"
            style={{ height: `${(f.activation / max) * 100}%` }}
            title={`filter #${f.filter}: aktivasi ${f.activation}`}
          />
        ))}
      </div>
      <div className="mt-1 text-[10px] italic text-neutral-600">
        aktivasi 8 filter terkuat (nilai asli, dari 128)
      </div>
    </div>
  );
}

/* ---- Kurva sigmoid dengan titik nyata ---- */
function SigmoidCurve({ proba, logit }: { proba: number; logit: number }) {
  const W = 220;
  const H = 60;
  const xmin = -10;
  const xmax = 10;
  const toX = (l: number) => ((l - xmin) / (xmax - xmin)) * W;
  const toY = (p: number) => H - p * H;
  const pts = Array.from({ length: 60 }, (_, i) => {
    const l = xmin + (i / 59) * (xmax - xmin);
    const p = 1 / (1 + Math.exp(-l));
    return `${toX(l).toFixed(1)},${toY(p).toFixed(1)}`;
  }).join(" ");
  const cl = Math.max(xmin, Math.min(xmax, logit));
  const px = toX(cl);
  const py = toY(proba);
  const color = proba >= 0.5 ? "#f87171" : "#34d399";
  return (
    <svg width={W} height={H} viewBox={`0 0 ${W} ${H}`} className="overflow-visible">
      <line x1="0" y1={toY(0.5)} x2={W} y2={toY(0.5)} stroke="#374151" strokeDasharray="3 3" />
      <polyline points={pts} fill="none" stroke="#64748b" strokeWidth="1.5" />
      <line x1={px} y1={H} x2={px} y2={py} stroke={color} strokeDasharray="2 2" />
      <circle cx={px} cy={py} r="4" fill={color} />
      <text x={Math.min(px + 6, W - 40)} y={Math.max(py - 4, 10)} fontSize="10" fill={color} className="font-mono">
        {(proba * 100).toFixed(1)}%
      </text>
    </svg>
  );
}
