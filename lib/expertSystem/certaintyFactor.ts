/**
 * Certainty Factor (CF) — mesin kombinasi bukti klasik (MYCIN, Shortliffe 1975).
 *
 * Dipakai oleh expert system SOC untuk menggabungkan beberapa potongan bukti
 * (evidence) yang masing-masing punya derajat keyakinan sendiri menjadi SATU
 * derajat keyakinan akhir bahwa sebuah request adalah serangan.
 */

/**
 * Menggabungkan dua CF bernilai positif (0..1) dengan rumus paralel MYCIN:
 *
 *     CF_gabungan = CF1 + CF2 * (1 - CF1)
 *
 * Sifat penting rumus ini (alasan dipakai, untuk dikutip di BAB III):
 *  - Monoton naik: menambah bukti baru tidak pernah menurunkan keyakinan.
 *  - Ter-batas di 1: hasil tidak pernah melebihi 1 selama input 0..1
 *    (karena sisa ruang (1 - CF1) yang "diisi" oleh CF2).
 *  - Bersifat asosiatif/komutatif untuk bukti positif, sehingga urutan
 *    penggabungan tidak mengubah hasil akhir secara signifikan.
 *
 * @param cf1 CF pertama, diasumsikan berada di rentang [0, 1].
 * @param cf2 CF kedua, diasumsikan berada di rentang [0, 1].
 * @returns CF gabungan di rentang [0, 1].
 */
export function combineCF(cf1: number, cf2: number): number {
  return cf1 + cf2 * (1 - cf1);
}

/**
 * Menggabungkan sederet CF secara berurutan dengan {@link combineCF}.
 * Ekuivalen dengan memanggil combineCF berkali-kali (fold kiri).
 *
 * @param cfs daftar CF (0..1) yang akan digabung.
 * @returns CF gabungan; 0 jika daftar kosong.
 */
export function combineMany(cfs: number[]): number {
  return cfs.reduce((acc, cf) => combineCF(acc, cf), 0);
}
