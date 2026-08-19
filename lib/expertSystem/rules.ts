/**
 * Rule base expert system SOC — menghitung Certainty Factor (CF) tiap potongan
 * bukti, lalu menggabungkannya menjadi CF final + tingkat severity + rekomendasi.
 *
 * Empat sumber bukti (evidence) yang dipakai:
 *   1. Model ML       -> seberapa yakin model bahwa ini serangan.
 *   2. Frekuensi      -> banyaknya request/menit dari IP (indikasi brute force/scan).
 *   3. Reputasi       -> riwayat insiden IP tersebut sebelumnya.
 *   4. Waktu          -> aktivitas di jam tidak wajar (dini hari) sedikit menaikkan curiga.
 *
 * Semua fungsi mengembalikan CF di rentang [0, 1].
 */

import { combineCF } from "./certaintyFactor";

export type Severity = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

/**
 * CF dari keyakinan model ML.
 *
 * Formula: `max(0, (confidence - 0.5) * 2)`.
 *
 * Alasan (BAB III): confidence 0.5 pada klasifikasi berarti "ragu-ragu" —
 * tidak membawa bukti apa pun ke arah serangan, sehingga dipetakan ke CF 0.
 * Semakin jauh confidence di atas 0.5, semakin kuat buktinya, hingga
 * confidence 1.0 memberi CF 1.0. Confidence di bawah 0.5 (model condong
 * "normal") di-clamp ke 0 karena expert system ini hanya mengakumulasi bukti
 * KE ARAH serangan, bukan bukti negatif.
 *
 * @param confidence keyakinan model, 0..1.
 */
export function calculateModelCF(confidence: number): number {
  return Math.max(0, (confidence - 0.5) * 2);
}

/**
 * CF dari frekuensi request per menit dari satu IP.
 *
 * Titik jangkar (anchor): (10 → 0.3), (30 → 0.6), (50 → 0.9).
 *  - < 10 req/menit      : 0.0  (lalu-lintas wajar, bukan bukti)
 *  - 10..30 req/menit    : interpolasi linear 0.3 → 0.6
 *  - 30..50 req/menit    : interpolasi linear 0.6 → 0.9
 *  - >= 50 req/menit      : 0.9  (sangat mungkin brute force / flooding)
 *
 * Alasan (BAB III): memakai interpolasi linear antar-threshold — bukan step
 * function kasar — supaya kenaikan keyakinan proporsional terhadap intensitas
 * dan tidak "meloncat" tajam tepat di angka ambang.
 *
 * @param requestCountPerMinute jumlah request IP dalam 60 detik terakhir.
 */
export function calculateFrequencyCF(requestCountPerMinute: number): number {
  const r = requestCountPerMinute;
  if (r < 10) return 0.0;
  if (r < 30) return 0.3 + ((r - 10) / (30 - 10)) * (0.6 - 0.3);
  if (r < 50) return 0.6 + ((r - 30) / (50 - 30)) * (0.9 - 0.6);
  return 0.9;
}

/**
 * CF dari reputasi IP berdasarkan jumlah insiden sebelumnya.
 *
 * Formula: `min(0.8, previousIncidentCount * 0.2)`.
 *
 * Alasan (BAB III): 0 insiden = tidak ada bukti historis (CF 0). Tiap insiden
 * lampau menambah 0.2 keyakinan (recidivism), namun di-batasi maksimum 0.8
 * supaya riwayat saja tidak pernah cukup untuk memvonis 100% — keputusan akhir
 * tetap harus ditopang bukti dari model/frekuensi saat ini.
 *
 * @param previousIncidentCount jumlah insiden IP di masa lalu.
 */
export function calculateReputationCF(previousIncidentCount: number): number {
  return Math.min(0.8, previousIncidentCount * 0.2);
}

/**
 * CF dari waktu kejadian.
 *
 * Jam 00:00–05:59 (dini hari) → 0.1; selain itu → 0.0.
 *
 * Alasan (BAB III): serangan otomatis sering berjalan di luar jam kerja saat
 * pengawasan minim. Kontribusinya sengaja KECIL (0.1) karena aktivitas dini
 * hari sendiri bukanlah bukti kuat — hanya sedikit menaikkan kewaspadaan.
 *
 * @param hour jam lokal 0..23.
 */
export function calculateTimeCF(hour: number): number {
  return hour >= 0 && hour <= 5 ? 0.1 : 0.0;
}

/**
 * Menggabungkan keempat CF secara berurutan dengan {@link combineCF}:
 * model → frequency → reputation → time.
 *
 * @returns CF final di rentang [0, 1].
 */
export function calculateFinalCF(
  cfModel: number,
  cfFrequency: number,
  cfReputation: number,
  cfTime: number
): number {
  let cf = cfModel;
  cf = combineCF(cf, cfFrequency);
  cf = combineCF(cf, cfReputation);
  cf = combineCF(cf, cfTime);
  return cf;
}

/**
 * Memetakan CF final ke tingkat severity.
 *
 * Batas: < 0.40 LOW · 0.40–0.65 MEDIUM · 0.65–0.85 HIGH · > 0.85 CRITICAL.
 * (batas bawah inklusif ke tingkat yang lebih tinggi; 0.65 → HIGH, 0.85 → HIGH,
 *  di atas 0.85 → CRITICAL.)
 */
export function mapCFToSeverity(cf: number): Severity {
  if (cf < 0.4) return "LOW";
  if (cf < 0.65) return "MEDIUM";
  if (cf <= 0.85) return "HIGH";
  return "CRITICAL";
}

/**
 * Rekomendasi aksi SOC untuk tiap tingkat severity. Aksi berat (blokir IP)
 * selalu menyertakan syarat konfirmasi manual — expert system memberi saran,
 * keputusan akhir tetap di tangan analis.
 */
export function recommendAction(severity: Severity): string {
  switch (severity) {
    case "LOW":
      return "Log only, no alert";
    case "MEDIUM":
      return "Alert analyst, monitor IP";
    case "HIGH":
      return "Alert analyst, flag IP for review";
    case "CRITICAL":
      return "Alert analyst, recommend IP block (manual confirmation required)";
  }
}
