/**
 * Unit test mesin Certainty Factor (combineCF / combineMany).
 * Menguji properti matematis yang jadi dasar klaim di BAB III:
 * identitas, batas [0,1], monotonisitas, komutativitas, ekivalensi fold.
 *
 * Jalankan: npm test   (node --import tsx --test)
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { combineCF, combineMany } from "../certaintyFactor.ts";

const approx = (a: number, b: number, eps = 1e-9) =>
  assert.ok(Math.abs(a - b) <= eps, `expected ${a} ≈ ${b}`);

test("combineCF: 0 adalah elemen identitas (bukti kosong tak mengubah keyakinan)", () => {
  approx(combineCF(0, 0.7), 0.7);
  approx(combineCF(0.7, 0), 0.7);
  approx(combineCF(0, 0), 0);
});

test("combineCF: nilai spesifik sesuai rumus MYCIN cf1+cf2*(1-cf1)", () => {
  approx(combineCF(0.5, 0.6), 0.8); // 0.5 + 0.6*0.5
  approx(combineCF(0.8, 0.5), 0.9); // 0.8 + 0.5*0.2
  approx(combineCF(0.3, 0.3), 0.51); // 0.3 + 0.3*0.7
});

test("combineCF: 1 bersifat menyerap (keyakinan penuh tetap penuh)", () => {
  approx(combineCF(1, 0.4), 1);
  approx(combineCF(0.4, 1), 1);
});

test("combineCF: hasil selalu di dalam [0,1] untuk input [0,1]", () => {
  for (let a = 0; a <= 1.0001; a += 0.1) {
    for (let b = 0; b <= 1.0001; b += 0.1) {
      const r = combineCF(a, b);
      assert.ok(r >= 0 && r <= 1 + 1e-12, `di luar batas: combineCF(${a},${b})=${r}`);
    }
  }
});

test("combineCF: monoton naik — menambah bukti tak pernah menurunkan keyakinan", () => {
  for (let a = 0; a <= 1.0001; a += 0.1) {
    for (let b = 0; b <= 1.0001; b += 0.1) {
      assert.ok(combineCF(a, b) >= a - 1e-12, `turun di combineCF(${a},${b})`);
    }
  }
});

test("combineCF: komutatif — urutan dua bukti tak mengubah hasil", () => {
  approx(combineCF(0.4, 0.7), combineCF(0.7, 0.4));
  approx(combineCF(0.15, 0.85), combineCF(0.85, 0.15));
});

test("combineMany: daftar kosong → 0; satu elemen → elemen itu sendiri", () => {
  approx(combineMany([]), 0);
  approx(combineMany([0.62]), 0.62);
});

test("combineMany: ekuivalen dengan fold combineCF berurutan", () => {
  const cfs = [0.5, 0.3, 0.2, 0.1];
  let manual = 0;
  for (const c of cfs) manual = combineCF(manual, c);
  approx(combineMany(cfs), manual);
});

test("combineMany: asosiatif/komutatif — permutasi bukti positif memberi hasil sama", () => {
  approx(combineMany([0.5, 0.3, 0.2]), combineMany([0.2, 0.5, 0.3]));
  approx(combineMany([0.9, 0.1, 0.4]), combineMany([0.4, 0.9, 0.1]));
});
