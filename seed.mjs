/**
 * Seed data dummy multi-tenant untuk demo dashboard.
 *
 * Membuat 1 tenant contoh "demo-corp" beserta alert-nya. Tenant lain (mis.
 * "ardan-store") akan terbentuk sendiri saat web contoh Ardan dijalankan dan
 * mendaftar via /api/tenants/register.
 *
 * Nilai CF DIHITUNG dari fakta (bukan dikarang). Jalankan: `node seed.mjs`
 */

import Database from "better-sqlite3";
import path from "node:path";

const db = new Database(path.join(process.cwd(), "soc.db"));
db.pragma("journal_mode = WAL");

// Skema berubah (multi-tenant) -> drop & buat ulang agar bersih.
db.exec(`
  DROP TABLE IF EXISTS alerts;
  DROP TABLE IF EXISTS requests;
  DROP TABLE IF EXISTS incidents;
  DROP TABLE IF EXISTS tenants;

  CREATE TABLE tenants (
    id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
    api_key TEXT NOT NULL UNIQUE, website TEXT, created INTEGER NOT NULL);
  CREATE TABLE requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id INTEGER NOT NULL, ip TEXT NOT NULL,
    timestamp INTEGER NOT NULL, attack_type TEXT NOT NULL, confidence REAL NOT NULL);
  CREATE INDEX idx_requests_tenant_ip_ts ON requests(tenant_id, ip, timestamp);
  CREATE TABLE incidents (
    tenant_id INTEGER NOT NULL, ip TEXT NOT NULL, incident_count INTEGER NOT NULL DEFAULT 0,
    last_seen INTEGER NOT NULL, PRIMARY KEY (tenant_id, ip));
  CREATE TABLE alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id INTEGER NOT NULL, timestamp INTEGER NOT NULL,
    source_ip TEXT NOT NULL, target TEXT, detection_type TEXT NOT NULL, attack_type TEXT NOT NULL,
    confidence REAL NOT NULL, severity TEXT NOT NULL, cf_model REAL NOT NULL,
    cf_frequency REAL NOT NULL, cf_reputation REAL NOT NULL, cf_time REAL NOT NULL,
    cf_final REAL NOT NULL, recommended_action TEXT NOT NULL);
  CREATE INDEX idx_alerts_tenant_ts ON alerts(tenant_id, timestamp);
`);

// --- Formula CF (identik dengan lib/expertSystem) ---
const combineCF = (a, b) => a + b * (1 - a);
const calcModelCF = (c) => Math.max(0, (c - 0.5) * 2);
const calcFreqCF = (r) =>
  r < 10 ? 0 : r < 30 ? 0.3 + ((r - 10) / 20) * 0.3 : r < 50 ? 0.6 + ((r - 30) / 20) * 0.3 : 0.9;
const calcReputCF = (n) => Math.min(0.8, n * 0.2);
const calcTimeCF = (h) => (h >= 0 && h <= 5 ? 0.1 : 0);
const calcFinal = (m, f, r, t) => combineCF(combineCF(combineCF(m, f), r), t);
const mapSeverity = (cf) =>
  cf < 0.4 ? "LOW" : cf < 0.65 ? "MEDIUM" : cf <= 0.85 ? "HIGH" : "CRITICAL";
const recommend = (s) =>
  ({
    LOW: "Log only, no alert",
    MEDIUM: "Alert analyst, monitor IP",
    HIGH: "Alert analyst, flag IP for review",
    CRITICAL: "Alert analyst, recommend IP block (manual confirmation required)",
  })[s];

// --- Tenant contoh ---
const tenant = db
  .prepare(`INSERT INTO tenants (name, api_key, website, created) VALUES (?,?,?,?)`)
  .run("demo-corp", "soc_live_demo0000demo", "demo-corp.example", Date.now());
const TID = Number(tenant.lastInsertRowid);

const scenarios = [
  { ip: "203.0.113.44", type: "payload", attack: "sqli", target: "/product?id=", conf: 0.99, rpm: 64, inc: 4, hour: 3, agoMin: 1 },
  { ip: "198.51.100.7", type: "flow", attack: "ssh_patator", target: "sshd:22", conf: 0.98, rpm: 55, inc: 3, hour: 2, agoMin: 4 },
  { ip: "203.0.113.44", type: "payload", attack: "xss", target: "/search?q=", conf: 0.95, rpm: 40, inc: 4, hour: 3, agoMin: 7 },
  { ip: "192.0.2.88", type: "flow", attack: "ftp_patator", target: "ftpd:21", conf: 0.93, rpm: 33, inc: 1, hour: 14, agoMin: 12 },
  { ip: "192.0.2.15", type: "payload", attack: "sqli", target: "/login", conf: 0.8, rpm: 12, inc: 0, hour: 15, agoMin: 18 },
  { ip: "198.51.100.23", type: "payload", attack: "xss", target: "/comment", conf: 0.86, rpm: 11, inc: 0, hour: 22, agoMin: 25 },
  { ip: "203.0.113.9", type: "flow", attack: "ftp_patator", target: "ftpd:21", conf: 0.77, rpm: 8, inc: 0, hour: 11, agoMin: 33 },
  { ip: "192.0.2.201", type: "payload", attack: "sqli", target: "/api/user", conf: 0.72, rpm: 4, inc: 0, hour: 10, agoMin: 41 },
  { ip: "198.51.100.60", type: "payload", attack: "normal", target: "/home", conf: 0.91, rpm: 6, inc: 0, hour: 9, agoMin: 49 },
  { ip: "192.0.2.34", type: "flow", attack: "benign", target: "/assets", conf: 0.99, rpm: 3, inc: 0, hour: 13, agoMin: 55 },
  { ip: "203.0.113.77", type: "payload", attack: "sqli", target: "/p?id=", conf: 0.58, rpm: 2, inc: 0, hour: 16, agoMin: 60 },
];

const now = Date.now();
const insA = db.prepare(`INSERT INTO alerts
  (tenant_id,timestamp,source_ip,target,detection_type,attack_type,confidence,severity,
   cf_model,cf_frequency,cf_reputation,cf_time,cf_final,recommended_action)
  VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`);
const insR = db.prepare(`INSERT INTO requests (tenant_id,ip,timestamp,attack_type,confidence) VALUES (?,?,?,?,?)`);
const insI = db.prepare(`INSERT INTO incidents (tenant_id,ip,incident_count,last_seen) VALUES (?,?,?,?)
  ON CONFLICT(tenant_id,ip) DO UPDATE SET incident_count=excluded.incident_count, last_seen=excluded.last_seen`);

db.transaction(() => {
  for (const s of scenarios) {
    const ts = now - s.agoMin * 60_000;
    const atk = s.attack !== "normal" && s.attack !== "benign";
    const m = atk ? calcModelCF(s.conf) : 0;
    const f = calcFreqCF(s.rpm), r = calcReputCF(s.inc), t = calcTimeCF(s.hour);
    const fin = calcFinal(m, f, r, t);
    const sev = mapSeverity(fin);
    insA.run(TID, ts, s.ip, s.target, s.type, s.attack, s.conf, sev, m, f, r, t, fin, recommend(sev));
    for (let i = 0; i < Math.min(s.rpm, 20); i++)
      insR.run(TID, s.ip, now - Math.floor(Math.random() * 59_000), s.attack, s.conf);
    if (s.inc > 0) insI.run(TID, s.ip, s.inc, ts);
  }
})();

const c = db.prepare("SELECT severity, COUNT(*) c FROM alerts GROUP BY severity").all();
console.log("Seed selesai untuk tenant 'demo-corp' (key: soc_live_demo0000demo)");
console.log("Alert per severity:", c);
db.close();
