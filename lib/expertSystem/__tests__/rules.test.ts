/**
 * Unit test rule base expert system SOC.
 * Menguji tiap fungsi CF pada nilai batas (boundary), clamping, monotonisitas,
 * pemetaan severity, dan rekomendasi aksi. Menjadi bukti verifikasi di BAB IV.
 *
 * Jalankan: npm test   (node --import tsx --test)
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  calculateModelCF,
  calculateFrequencyCF,
  calculateReputationCF,
  calculateTimeCF,
  calculateFinalCF,
  mapCFToSeverity,
  recommendAction,
} from "../rules.ts";
import { combineCF } from "../certaintyFactor.ts";

const approx = (a: number, b: number, eps = 1e-9) =>
  assert.ok(Math.abs(a - b) <= eps, `expected ${a} ≈ ${b}`);

// --- 1. Model CF ---------------------------------------------------------
test("modelCF: confidence 0.5 = ragu → CF 0", () => approx(calculateModelCF(0.5), 0));
test("modelCF: confidence 1.0 → CF 1.0", () => approx(calculateModelCF(1.0), 1));
test("modelCF: confidence 0.75 → CF 0.5 (linear)", () => approx(calculateModelCF(0.75), 0.5));
test("modelCF: confidence < 0.5 di-clamp ke 0 (tak ada bukti negatif)", () => {
  approx(calculateModelCF(0.2), 0);
  approx(calculateModelCF(0.0), 0);
});
test("modelCF: monoton naik terhadap confidence", () => {
  let prev = -1;
  for (let c = 0; c <= 1.0001; c += 0.05) {
    const v = calculateModelCF(c);
    assert.ok(v >= prev - 1e-12, `turun di c=${c}`);
    prev = v;
  }
});

// --- 2. Frequency CF -----------------------------------------------------
test("frequencyCF: < 10 req/mnt → 0 (lalu-lintas wajar)", () => {
  approx(calculateFrequencyCF(0), 0);
  approx(calculateFrequencyCF(9), 0);
  approx(calculateFrequencyCF(9.999), 0);
});
test("frequencyCF: anchor 10→0.3, 30→0.6, 50→0.9", () => {
  approx(calculateFrequencyCF(10), 0.3);
  approx(calculateFrequencyCF(30), 0.6);
  approx(calculateFrequencyCF(50), 0.9);
});
test("frequencyCF: interpolasi tengah 20→0.45, 40→0.75", () => {
  approx(calculateFrequencyCF(20), 0.45);
  approx(calculateFrequencyCF(40), 0.75);
});
test("frequencyCF: >= 50 di-plateau 0.9", () => {
  approx(calculateFrequencyCF(50), 0.9);
  approx(calculateFrequencyCF(1000), 0.9);
});
test("frequencyCF: monoton tak-turun", () => {
  let prev = -1;
  for (let r = 0; r <= 70; r += 1) {
    const v = calculateFrequencyCF(r);
    assert.ok(v >= prev - 1e-12, `turun di r=${r}`);
    prev = v;
  }
});

// --- 3. Reputation CF ----------------------------------------------------
test("reputationCF: 0 insiden → 0", () => approx(calculateReputationCF(0), 0));
test("reputationCF: tiap insiden +0.2 (1→0.2, 3→0.6)", () => {
  approx(calculateReputationCF(1), 0.2);
  approx(calculateReputationCF(3), 0.6);
});
test("reputationCF: di-cap 0.8 (riwayat saja tak pernah memvonis penuh)", () => {
  approx(calculateReputationCF(4), 0.8);
  approx(calculateReputationCF(5), 0.8);
  approx(calculateReputationCF(100), 0.8);
});

// --- 4. Time CF ----------------------------------------------------------
test("timeCF: jam 0..5 (dini hari) → 0.1", () => {
  approx(calculateTimeCF(0), 0.1);
  approx(calculateTimeCF(3), 0.1);
  approx(calculateTimeCF(5), 0.1);
});
test("timeCF: jam 6..23 → 0", () => {
  approx(calculateTimeCF(6), 0);
  approx(calculateTimeCF(12), 0);
  approx(calculateTimeCF(23), 0);
});

// --- 5. Final CF (kombinasi) --------------------------------------------
test("finalCF: sama dengan fold combineCF berurutan model→freq→rep→time", () => {
  const m = 0.8, f = 0.45, r = 0.2, t = 0.1;
  let expected = m;
  expected = combineCF(expected, f);
  expected = combineCF(expected, r);
  expected = combineCF(expected, t);
  approx(calculateFinalCF(m, f, r, t), expected);
});
test("finalCF: semua bukti 0 → 0; ada bukti penuh → 1", () => {
  approx(calculateFinalCF(0, 0, 0, 0), 0);
  approx(calculateFinalCF(1, 0.5, 0.2, 0.1), 1);
});
test("finalCF: selalu di [0,1]", () => {
  for (const m of [0, 0.5, 1])
    for (const f of [0, 0.45, 0.9])
      for (const r of [0, 0.4, 0.8])
        for (const t of [0, 0.1]) {
          const v = calculateFinalCF(m, f, r, t);
          assert.ok(v >= 0 && v <= 1 + 1e-12, `di luar batas m${m} f${f} r${r} t${t} = ${v}`);
        }
});

// --- 6. Severity mapping (batas ambang) ---------------------------------
test("severity: batas < 0.40 LOW", () => {
  assert.equal(mapCFToSeverity(0), "LOW");
  assert.equal(mapCFToSeverity(0.399), "LOW");
});
test("severity: 0.40 ≤ cf < 0.65 MEDIUM", () => {
  assert.equal(mapCFToSeverity(0.4), "MEDIUM");
  assert.equal(mapCFToSeverity(0.649), "MEDIUM");
});
test("severity: 0.65 ≤ cf ≤ 0.85 HIGH", () => {
  assert.equal(mapCFToSeverity(0.65), "HIGH");
  assert.equal(mapCFToSeverity(0.85), "HIGH");
});
test("severity: cf > 0.85 CRITICAL", () => {
  assert.equal(mapCFToSeverity(0.851), "CRITICAL");
  assert.equal(mapCFToSeverity(1), "CRITICAL");
});
test("severity: monoton (naik cf tak pernah menurunkan tingkat)", () => {
  const order = { LOW: 0, MEDIUM: 1, HIGH: 2, CRITICAL: 3 } as const;
  let prev = -1;
  for (let cf = 0; cf <= 1.0001; cf += 0.01) {
    const lvl = order[mapCFToSeverity(cf)];
    assert.ok(lvl >= prev, `tingkat turun di cf=${cf}`);
    prev = lvl;
  }
});

// --- 7. Rekomendasi aksi -------------------------------------------------
test("recommendAction: tiap severity punya aksi, CRITICAL wajib konfirmasi manual", () => {
  assert.match(recommendAction("LOW"), /log/i);
  assert.match(recommendAction("MEDIUM"), /monitor/i);
  assert.match(recommendAction("HIGH"), /review/i);
  assert.match(recommendAction("CRITICAL"), /manual confirmation/i);
});

// --- 8. Skenario end-to-end (integrasi) ---------------------------------
test("integrasi: SQLi yakin dari IP residivis dini hari → CRITICAL", () => {
  const cf = calculateFinalCF(
    calculateModelCF(0.98),      // model sangat yakin
    calculateFrequencyCF(5),     // frekuensi rendah
    calculateReputationCF(2),    // 2 insiden lampau
    calculateTimeCF(3)           // jam 03:00
  );
  assert.equal(mapCFToSeverity(cf), "CRITICAL");
});
test("integrasi: trafik normal siang hari, IP bersih → LOW", () => {
  const cf = calculateFinalCF(
    calculateModelCF(0.55),      // model nyaris ragu
    calculateFrequencyCF(3),     // sepi
    calculateReputationCF(0),    // bersih
    calculateTimeCF(14)          // jam 14:00
  );
  assert.equal(mapCFToSeverity(cf), "LOW");
});
test("integrasi: brute force (frekuensi tinggi) walau model ragu → minimal MEDIUM", () => {
  const cf = calculateFinalCF(
    calculateModelCF(0.5),       // model ragu (CF 0)
    calculateFrequencyCF(55),    // 55 req/mnt
    calculateReputationCF(1),    // 1 insiden
    calculateTimeCF(2)           // dini hari
  );
  const sev = mapCFToSeverity(cf);
  assert.ok(sev === "MEDIUM" || sev === "HIGH" || sev === "CRITICAL", `sev=${sev}`);
});
