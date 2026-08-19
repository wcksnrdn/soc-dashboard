# SOC Threat Console — Expert System + Dashboard

Dashboard SOC berbasis **Next.js (App Router + TypeScript + Tailwind v4)** dengan
**expert system Certainty Factor** yang menggabungkan output model ML (dari
`soc-mini-project`) dengan konteks perilaku IP (frekuensi, reputasi, waktu).

## Arsitektur

```
Browser ──▶ Next.js /dashboard ──poll 3s──▶ /api/alerts ──▶ SQLite (soc.db)
                                   ▲
Sumber ──▶ /api/analyze ──▶ Python FastAPI (:8000) ──▶ model RF/CNN-LSTM/MLP
                     └─▶ Certainty Factor (lib/expertSystem) ─▶ simpan alert
```

## Cara menjalankan (butuh 2 terminal)

**Terminal 1 — Python Model API** (folder `soc-mini-project/api-server`):
```bash
cd ../soc-mini-project/api-server
pip install -r requirements.txt        # sekali saja
python3 -m uvicorn main:app --port 8000
```

**Terminal 2 — Dashboard**:
```bash
node seed.mjs        # isi data dummy demo (sekali; aman diulang, idempoten)
npm run dev          # buka http://localhost:3000  (root auto-redirect ke /dashboard)
```

> URL Python API bisa diubah lewat env `PYTHON_API_URL` (default `http://localhost:8000`).
> Dashboard tetap bisa ditampilkan tanpa Python API (pakai data seed); Python API
> hanya diperlukan saat memanggil `POST /api/analyze`.

## Struktur kunci

| Path | Isi |
|---|---|
| `lib/expertSystem/certaintyFactor.ts` | Rumus kombinasi CF (`combineCF`) |
| `lib/expertSystem/rules.ts` | 4 penghitung CF + severity + rekomendasi (ber-JSDoc untuk BAB III) |
| `lib/store/ipTracker.ts` | SQLite: tabel `requests`, `incidents`, `alerts` |
| `lib/pythonApi.ts` | Klien ke FastAPI |
| `app/api/analyze/route.ts` | Orkestrasi: model → CF → simpan → respons |
| `app/api/alerts/route.ts` | Daftar alert + statistik untuk dashboard |
| `app/dashboard/page.tsx` | UI konsol SOC (dark, monospace, per-severity) |
| `seed.mjs` | Data demo (CF dihitung dari fakta, bukan dikarang) |

## Contoh memanggil `/api/analyze`

```bash
curl -X POST http://localhost:3000/api/analyze -H 'Content-Type: application/json' -d '{
  "type": "payload",
  "sourceIp": "203.0.113.10",
  "data": { "payload_text": "/p?id=1 UNION SELECT user,pass FROM users--", "method": "GET" }
}'
```

## Catatan metodologi (penting untuk skripsi)

- **CSIC 2010 hanya berlabel biner** (normal vs anomalous). Confidence pada
  respons adalah keyakinan ASLI model untuk itu. Pemisahan `sqli` vs `xss`
  berasal dari **heuristik signature** (ditandai `attack_subtype_source`), bukan
  dari model ML — karena datasetnya memang tak punya label sub-tipe.
- Model utama = **Random Forest** (payload F1 0.977 > CNN-LSTM 0.964; flow
  F1-macro 0.999 > MLP 0.953). Model DL tetap bisa dipanggil sebagai pembanding
  via `?model=cnn_lstm` / `?model=mlp` di Python API.
