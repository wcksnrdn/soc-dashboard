/**
 * Ekspor data analisis sensitivitas Certainty Factor ke CSV — memakai FUNGSI
 * ASLI dari rule base (bukan re-implementasi), agar grafik di skripsi konsisten
 * 1:1 dengan kode yang berjalan di sistem.
 *
 * Output CSV ditulis ke ../soc-mini-project/outputs/expertsystem/ :
 *   cf_curves.csv     -> kurva CF tiap sumber bukti terhadap input mentahnya
 *   final_ofat.csv    -> sensitivitas CF final (one-factor-at-a-time) + severity
 *
 * Jalankan (dari folder expertsystem-soc-dashboard):
 *   node --import tsx scripts/exportCfSensitivity.ts
 */
import { writeFileSync, mkdirSync } from "node:fs";
import { resolve } from "node:path";
import {
  calculateModelCF,
  calculateFrequencyCF,
  calculateReputationCF,
  calculateTimeCF,
  calculateFinalCF,
  mapCFToSeverity,
  recommendAction,
} from "../lib/expertSystem/rules.ts";

const OUT = resolve(process.cwd(), "../soc-mini-project/outputs/expertsystem");
mkdirSync(OUT, { recursive: true });

const round = (x: number) => Math.round(x * 1e6) / 1e6;
const range = (lo: number, hi: number, step: number) => {
  const out: number[] = [];
  for (let v = lo; v <= hi + 1e-9; v += step) out.push(round(v));
  return out;
};

// --- 1. Kurva CF tiap sumber bukti terhadap input mentah -----------------
const curves: string[] = ["source,x,cf"];
for (const c of range(0, 1, 0.02)) curves.push(`model,${c},${round(calculateModelCF(c))}`);
for (const r of range(0, 70, 1)) curves.push(`frequency,${r},${round(calculateFrequencyCF(r))}`);
for (const n of range(0, 8, 1)) curves.push(`reputation,${n},${round(calculateReputationCF(n))}`);
for (const h of range(0, 23, 1)) curves.push(`time,${h},${round(calculateTimeCF(h))}`);
writeFileSync(resolve(OUT, "cf_curves.csv"), curves.join("\n") + "\n");

// --- 2. Sensitivitas CF final: one-factor-at-a-time (OFAT) ---------------
// Baseline: model conf 0.75 (CF 0.5, MEDIUM), frekuensi & reputasi 0, siang hari.
// Tiap faktor divariasikan sendiri; lainnya dikunci di baseline → efek marginal.
const BASE = { conf: 0.75, freq: 0, rep: 0, hour: 12 };
const baseCF = () =>
  calculateFinalCF(
    calculateModelCF(BASE.conf),
    calculateFrequencyCF(BASE.freq),
    calculateReputationCF(BASE.rep),
    calculateTimeCF(BASE.hour)
  );

const ofat: string[] = ["factor,x,final_cf,severity"];
const push = (factor: string, x: number, cf: number) =>
  ofat.push(`${factor},${x},${round(cf)},${mapCFToSeverity(cf)}`);

for (const conf of range(0.5, 1, 0.02))
  push("model_confidence", conf,
    calculateFinalCF(calculateModelCF(conf), calculateFrequencyCF(BASE.freq),
      calculateReputationCF(BASE.rep), calculateTimeCF(BASE.hour)));

for (const freq of range(0, 70, 1))
  push("frequency_req_per_min", freq,
    calculateFinalCF(calculateModelCF(BASE.conf), calculateFrequencyCF(freq),
      calculateReputationCF(BASE.rep), calculateTimeCF(BASE.hour)));

for (const rep of range(0, 8, 1))
  push("reputation_incidents", rep,
    calculateFinalCF(calculateModelCF(BASE.conf), calculateFrequencyCF(BASE.freq),
      calculateReputationCF(rep), calculateTimeCF(BASE.hour)));

for (const hour of range(0, 23, 1))
  push("time_hour", hour,
    calculateFinalCF(calculateModelCF(BASE.conf), calculateFrequencyCF(BASE.freq),
      calculateReputationCF(BASE.rep), calculateTimeCF(hour)));

writeFileSync(resolve(OUT, "final_ofat.csv"), ofat.join("\n") + "\n");

// --- 3. Tabel skenario SOC (untuk lembar validasi rekan security) --------
type Scn = { nama: string; conf: number; freq: number; rep: number; hour: number };
const scenarios: Scn[] = [
  { nama: "Trafik normal siang, IP bersih", conf: 0.55, freq: 3, rep: 0, hour: 14 },
  { nama: "Model borderline (0.52), IP bersih, siang", conf: 0.52, freq: 5, rep: 0, hour: 13 },
  { nama: "SQLi confidence sedang, siang, bersih", conf: 0.75, freq: 6, rep: 0, hour: 11 },
  { nama: "Scanner: 40 req/mnt, model 0.60, 1 insiden", conf: 0.6, freq: 40, rep: 1, hour: 15 },
  { nama: "Low-and-slow: XSS yakin (0.92), sepi, bersih", conf: 0.92, freq: 2, rep: 0, hour: 10 },
  { nama: "Residivis: model 0.70, 4 insiden lampau", conf: 0.7, freq: 8, rep: 4, hour: 16 },
  { nama: "Brute force: model ragu (0.5), 55 req/mnt, 2 insiden, dini hari", conf: 0.5, freq: 55, rep: 2, hour: 2 },
  { nama: "SQLi sangat yakin (0.98), residivis (2), dini hari", conf: 0.98, freq: 5, rep: 2, hour: 3 },
];
const scnRows: string[] = [
  "skenario,confidence,req_per_min,insiden,jam,cf_model,cf_freq,cf_rep,cf_time,cf_final,severity,rekomendasi",
];
for (const s of scenarios) {
  const cm = calculateModelCF(s.conf), cf = calculateFrequencyCF(s.freq);
  const cr = calculateReputationCF(s.rep), ct = calculateTimeCF(s.hour);
  const fin = calculateFinalCF(cm, cf, cr, ct);
  const sev = mapCFToSeverity(fin);
  scnRows.push([
    `"${s.nama}"`, s.conf, s.freq, s.rep, s.hour,
    round(cm), round(cf), round(cr), round(ct), round(fin), sev,
    `"${recommendAction(sev)}"`,
  ].join(","));
}
writeFileSync(resolve(OUT, "scenarios.csv"), scnRows.join("\n") + "\n");

console.log(`Baseline CF = ${round(baseCF())} (${mapCFToSeverity(baseCF())})`);
console.log("CSV tersimpan di", OUT);
console.log("  - cf_curves.csv");
console.log("  - final_ofat.csv");
