/**
 * Klien + tipe untuk Attack Log Collector (honeypot -> SOC store).
 * Semua data attack log berada di Python API (:8000, endpoint /logs*). File ini
 * dipakai oleh route proxy Next.js (app/api/logs/*) agar halaman /attack-logs
 * cukup memanggil same-origin dan tak menyentuh CORS.
 */

const PYTHON_API_URL = process.env.PYTHON_API_URL ?? "http://localhost:8000";

export interface AttackLog {
  id: number;
  timestamp: string;
  source: string; // honeypot | ingest | manual
  source_ip: string;
  method: string | null;
  url: string | null;
  headers: Record<string, string> | null;
  body: string | null;
  query_params: Record<string, string> | null;
  user_agent: string | null;
  attack_type: string;
  attack_category: string; // payload | flow | unknown
  ml_prediction: string | null;
  ml_confidence: number | null;
  ml_model_used: string | null;
  manual_label: string | null;
  is_verified: number;
  flow_features: Record<string, number> | null;
  session_id: string | null;
  notes: string | null;
  exported: number;
}

export interface LogStats {
  total: number;
  unique_ips: number;
  verified: number;
  by_type: Record<string, number>;
  by_category: Record<string, number>;
  by_source: Record<string, number>;
  top_ips: { ip: string; count: number }[];
  timeline: { hour: string; count: number }[];
}

/** GET passthrough ke Python API /logs* dengan query string apa adanya. */
export async function logsGet(path: string, search = ""): Promise<Response> {
  const qs = search ? (search.startsWith("?") ? search : `?${search}`) : "";
  return fetch(`${PYTHON_API_URL}/logs${path}${qs}`, { cache: "no-store" });
}

/** Kirim method non-GET (PATCH/DELETE) ke Python API /logs*. */
export async function logsSend(
  path: string,
  method: string,
  body?: unknown
): Promise<Response> {
  return fetch(`${PYTHON_API_URL}/logs${path}`, {
    method,
    headers: body ? { "Content-Type": "application/json" } : undefined,
    body: body ? JSON.stringify(body) : undefined,
    cache: "no-store",
  });
}
