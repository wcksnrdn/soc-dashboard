/**
 * Penyimpanan histori berbasis SQLite lokal (better-sqlite3) — MULTI-TENANT.
 *
 * Setiap pelanggan (mis. web Ardan) = 1 baris di tabel `tenants` dengan API key
 * unik. Semua request/incident/alert ditandai `tenant_id` sehingga tiap
 * pelanggan hanya melihat data miliknya sendiri.
 *
 * Tabel:
 *   - tenants   : pelanggan + API key
 *   - requests  : tiap request yang dianalisis (untuk hitung frekuensi/menit)
 *   - incidents : agregat insiden per (tenant, IP) untuk skor reputasi
 *   - alerts    : hasil analisis lengkap yang ditampilkan di dashboard
 *
 * Modul ini HANYA untuk sisi server (better-sqlite3 native module).
 */

import Database from "better-sqlite3";
import path from "node:path";
import crypto from "node:crypto";

const DB_PATH = path.join(process.cwd(), "soc.db");
const db = new Database(DB_PATH);
db.pragma("journal_mode = WAL");

db.exec(`
  CREATE TABLE IF NOT EXISTS tenants (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    name       TEXT NOT NULL,
    api_key    TEXT NOT NULL UNIQUE,
    website    TEXT,
    created    INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS requests (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id   INTEGER NOT NULL,
    ip          TEXT NOT NULL,
    timestamp   INTEGER NOT NULL,
    attack_type TEXT NOT NULL,
    confidence  REAL NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_requests_tenant_ip_ts ON requests(tenant_id, ip, timestamp);

  CREATE TABLE IF NOT EXISTS incidents (
    tenant_id      INTEGER NOT NULL,
    ip             TEXT NOT NULL,
    incident_count INTEGER NOT NULL DEFAULT 0,
    last_seen      INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, ip)
  );

  CREATE TABLE IF NOT EXISTS alerts (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id          INTEGER NOT NULL,
    timestamp          INTEGER NOT NULL,
    source_ip          TEXT NOT NULL,
    target             TEXT,
    detection_type     TEXT NOT NULL,
    attack_type        TEXT NOT NULL,
    confidence         REAL NOT NULL,
    severity           TEXT NOT NULL,
    cf_model           REAL NOT NULL,
    cf_frequency       REAL NOT NULL,
    cf_reputation      REAL NOT NULL,
    cf_time            REAL NOT NULL,
    cf_final           REAL NOT NULL,
    recommended_action TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_alerts_tenant_ts ON alerts(tenant_id, timestamp);
`);

// ============================================================
// TENANT
// ============================================================
export interface Tenant {
  id: number;
  name: string;
  api_key: string;
  website: string | null;
  created: number;
}

/** Buat API key acak bergaya `soc_live_xxxxxxxx`. */
export function generateApiKey(): string {
  return "soc_live_" + crypto.randomBytes(12).toString("hex");
}

/** Daftarkan tenant baru (idempoten berdasar nama). Kembalikan tenant + key. */
export function upsertTenant(name: string, website?: string): Tenant {
  const existing = db.prepare(`SELECT * FROM tenants WHERE name = ?`).get(name) as
    | Tenant
    | undefined;
  if (existing) return existing;
  const key = generateApiKey();
  const info = db
    .prepare(`INSERT INTO tenants (name, api_key, website, created) VALUES (?, ?, ?, ?)`)
    .run(name, key, website ?? null, Date.now());
  return db.prepare(`SELECT * FROM tenants WHERE id = ?`).get(info.lastInsertRowid) as Tenant;
}

/** Cari tenant dari API key (untuk autentikasi ingest). null bila tak valid. */
export function getTenantByKey(apiKey: string): Tenant | null {
  const t = db.prepare(`SELECT * FROM tenants WHERE api_key = ?`).get(apiKey) as
    | Tenant
    | undefined;
  return t ?? null;
}

/** Daftar semua tenant (untuk selector dashboard). */
export function listTenants(): Tenant[] {
  return db.prepare(`SELECT * FROM tenants ORDER BY name`).all() as Tenant[];
}

// ============================================================
// REQUESTS / INCIDENTS / ALERTS (semua tenant-scoped)
// ============================================================
export interface AlertRow {
  id: number;
  tenant_id: number;
  timestamp: number;
  source_ip: string;
  target: string | null;
  detection_type: string;
  attack_type: string;
  confidence: number;
  severity: string;
  cf_model: number;
  cf_frequency: number;
  cf_reputation: number;
  cf_time: number;
  cf_final: number;
  recommended_action: string;
}

export function recordRequest(
  tenantId: number,
  ip: string,
  attackType: string,
  confidence: number,
  timestamp: number = Date.now()
): void {
  db.prepare(
    `INSERT INTO requests (tenant_id, ip, timestamp, attack_type, confidence)
     VALUES (?, ?, ?, ?, ?)`
  ).run(tenantId, ip, timestamp, attackType, confidence);
}

export function getRequestCountLastMinute(
  tenantId: number,
  ip: string,
  now: number = Date.now()
): number {
  const row = db
    .prepare(
      `SELECT COUNT(*) AS c FROM requests
       WHERE tenant_id = ? AND ip = ? AND timestamp >= ?`
    )
    .get(tenantId, ip, now - 60_000) as { c: number };
  return row.c;
}

export function getPreviousIncidentCount(tenantId: number, ip: string): number {
  const row = db
    .prepare(`SELECT incident_count FROM incidents WHERE tenant_id = ? AND ip = ?`)
    .get(tenantId, ip) as { incident_count: number } | undefined;
  return row?.incident_count ?? 0;
}

export function incrementIncident(
  tenantId: number,
  ip: string,
  timestamp: number = Date.now()
): void {
  db.prepare(
    `INSERT INTO incidents (tenant_id, ip, incident_count, last_seen) VALUES (?, ?, 1, ?)
     ON CONFLICT(tenant_id, ip) DO UPDATE SET
       incident_count = incident_count + 1,
       last_seen = excluded.last_seen`
  ).run(tenantId, ip, timestamp);
}

export function insertAlert(a: Omit<AlertRow, "id">): number {
  const info = db
    .prepare(
      `INSERT INTO alerts
        (tenant_id, timestamp, source_ip, target, detection_type, attack_type,
         confidence, severity, cf_model, cf_frequency, cf_reputation, cf_time,
         cf_final, recommended_action)
       VALUES (@tenant_id, @timestamp, @source_ip, @target, @detection_type,
               @attack_type, @confidence, @severity, @cf_model, @cf_frequency,
               @cf_reputation, @cf_time, @cf_final, @recommended_action)`
    )
    .run(a);
  return Number(info.lastInsertRowid);
}

export function getAlerts(opts: {
  tenantId: number;
  severity?: string;
  limit?: number;
}): AlertRow[] {
  const limit = opts.limit ?? 100;
  if (opts.severity && opts.severity !== "ALL") {
    return db
      .prepare(
        `SELECT * FROM alerts WHERE tenant_id = ? AND severity = ?
         ORDER BY timestamp DESC LIMIT ?`
      )
      .all(opts.tenantId, opts.severity, limit) as AlertRow[];
  }
  return db
    .prepare(`SELECT * FROM alerts WHERE tenant_id = ? ORDER BY timestamp DESC LIMIT ?`)
    .all(opts.tenantId, limit) as AlertRow[];
}

export function getTodayStats(tenantId: number): {
  total: number;
  bySeverity: Record<string, number>;
} {
  const startOfDay = new Date();
  startOfDay.setHours(0, 0, 0, 0);
  const rows = db
    .prepare(
      `SELECT severity, COUNT(*) AS c FROM alerts
       WHERE tenant_id = ? AND timestamp >= ? GROUP BY severity`
    )
    .all(tenantId, startOfDay.getTime()) as { severity: string; c: number }[];

  const bySeverity: Record<string, number> = { LOW: 0, MEDIUM: 0, HIGH: 0, CRITICAL: 0 };
  let total = 0;
  for (const r of rows) {
    bySeverity[r.severity] = r.c;
    total += r.c;
  }
  return { total, bySeverity };
}

export default db;
