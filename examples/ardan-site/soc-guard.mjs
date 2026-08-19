/**
 * SOC Guard — SDK/middleware SOC untuk dipasang di website pelanggan (Express).
 *
 * Cara pakai di aplikasi pelanggan:
 *
 *   import express from "express";
 *   import { socGuard } from "./soc-guard.mjs";
 *   const app = express();
 *   app.use(express.json());
 *   app.use(express.urlencoded({ extended: true }));
 *   app.use(socGuard({ socUrl: "http://localhost:3000", apiKey: "soc_live_xxx" }));
 *
 * Middleware ini "fire-and-forget": ia MENYALIN metadata request lalu mengirim
 * ke SOC di background — TIDAK menahan/menunda request user (non-blocking),
 * sehingga tidak memperlambat website pelanggan.
 */

export function socGuard({ socUrl = "http://localhost:3000", apiKey }) {
  if (!apiKey) throw new Error("socGuard: apiKey wajib diisi");

  return function (req, _res, next) {
    try {
      // Susun teks payload seperti format yang dikenali model (host + path + body).
      const host = req.headers.host ?? "site.local";
      const bodyStr =
        req.body && typeof req.body === "object" && Object.keys(req.body).length
          ? Object.entries(req.body)
              .map(([k, v]) => `${k}=${v}`)
              .join("&")
          : "";
      const payloadText = `http://${host}${req.originalUrl} http/1.1 ${bodyStr}`.trim();

      // IP penyerang (hormati x-forwarded-for bila di belakang proxy).
      const ip = (
        (req.headers["x-forwarded-for"]?.split(",")[0] || req.socket?.remoteAddress || "unknown") + ""
      ).replace("::ffff:", "");

      // Kirim ke SOC tanpa menunggu balasan.
      fetch(`${socUrl}/api/ingest`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-api-key": apiKey },
        body: JSON.stringify({
          type: "payload",
          data: { payload_text: payloadText, method: req.method },
          sourceIp: ip,
          target: req.path,
        }),
      }).catch(() => {
        /* jangan ganggu website pelanggan kalau SOC sedang down */
      });
    } catch {
      /* apa pun yang terjadi, request user tetap diteruskan */
    }
    next();
  };
}
