/**
 * Simulasi serangan ke "Ardan Store" (localhost:4000).
 *
 * Mengirim campuran lalu-lintas: normal, SQLi, XSS, dan brute-force login.
 * Semua request otomatis dilaporkan Ardan Store ke SOC lewat socGuard, jadi
 * hasilnya akan MUNCUL DI DASHBOARD SOC (pilih tenant "ardan-store").
 *
 * Jalankan setelah server.mjs hidup: node attack.mjs
 */

const SITE = process.env.SITE_URL ?? "http://localhost:4000";

// Header x-forwarded-for dipakai untuk memalsukan IP penyerang (seolah dari luar).
const hit = (pathAndQuery, { ip, method = "GET", body } = {}) =>
  fetch(`${SITE}${pathAndQuery}`, {
    method,
    headers: {
      "x-forwarded-for": ip ?? "10.0.0.1",
      ...(body ? { "content-type": "application/x-www-form-urlencoded" } : {}),
    },
    body,
  }).then((r) => r.text()).catch(() => {});

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function main() {
  console.log("→ lalu-lintas normal...");
  await hit("/", { ip: "8.8.8.8" });
  await hit("/product?id=42", { ip: "8.8.8.8" });
  await hit("/search?q=sepatu+lari", { ip: "8.8.8.8" });

  console.log("→ serangan SQLi...");
  await hit("/product?id=1%20UNION%20SELECT%20username,password%20FROM%20users--", {
    ip: "203.0.113.200",
  });

  console.log("→ serangan XSS...");
  await hit("/search?q=%3Cscript%3Ealert(document.cookie)%3C/script%3E", {
    ip: "198.51.100.99",
  });

  console.log("→ brute-force login (burst 25x cepat dari 1 IP)...");
  for (let i = 0; i < 25; i++) {
    await hit("/login", {
      ip: "45.140.10.10",
      method: "POST",
      body: `username=admin&password=guess${i}`,
    });
    await sleep(20);
  }

  console.log("Selesai. Buka dashboard SOC, pilih tenant 'ardan-store'.");
}

main();
