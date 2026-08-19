/**
 * Web contoh "Ardan Store" — mensimulasikan website pelanggan yang memasang SOC.
 *
 * Saat start, ia mendaftar ke SOC (dapat API key), lalu memasang socGuard.
 * Semua request yang masuk otomatis dilaporkan ke SOC.
 *
 * Jalankan: node server.mjs   (butuh SOC dashboard hidup di :3000)
 */

import express from "express";
import { socGuard } from "./soc-guard.mjs";

const SOC_URL = process.env.SOC_URL ?? "http://localhost:3000";
const PORT = 4000;

// 1) Daftar ke SOC -> dapat API key (idempoten).
const reg = await fetch(`${SOC_URL}/api/tenants/register`, {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({ name: "ardan-store", website: "localhost:4000" }),
}).then((r) => r.json());

console.log(`[ardan-store] terdaftar di SOC. tenantId=${reg.id} apiKey=${reg.apiKey}`);

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// 2) Pasang SOC Guard — cukup satu baris.
app.use(socGuard({ socUrl: SOC_URL, apiKey: reg.apiKey }));

// 3) Halaman-halaman toko (sederhana).
app.get("/", (_req, res) => res.send("Ardan Store — Selamat datang!"));
app.get("/product", (req, res) => res.send(`Produk id=${req.query.id ?? "?"}`));
app.get("/search", (req, res) => res.send(`Hasil pencarian untuk: ${req.query.q ?? ""}`));
app.post("/login", (req, res) => {
  // Login palsu: selalu gagal (untuk simulasi brute force).
  res.status(401).send(`Login gagal untuk user=${req.body?.username ?? "?"}`);
});

app.listen(PORT, () =>
  console.log(`[ardan-store] jalan di http://localhost:${PORT} (SOC: ${SOC_URL})`)
);
