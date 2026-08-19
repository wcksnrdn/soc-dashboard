/**
 * Klien untuk memanggil Python Model Serving API (FastAPI, BAGIAN 1).
 * URL bisa dioverride lewat env PYTHON_API_URL (default http://localhost:8000).
 */

const PYTHON_API_URL = process.env.PYTHON_API_URL ?? "http://localhost:8000";

export interface PayloadPrediction {
  attack_type: "sqli" | "xss" | "normal";
  confidence: number;
  model_used: string;
  attack_subtype_source: string;
}

export interface FlowPrediction {
  attack_type: "benign" | "ftp_patator" | "ssh_patator";
  confidence: number;
  model_used: string;
}

export async function predictPayload(
  payloadText: string,
  method: string,
  model = "random_forest"
): Promise<PayloadPrediction> {
  const res = await fetch(
    `${PYTHON_API_URL}/predict/payload?model=${encodeURIComponent(model)}`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ payload_text: payloadText, method }),
      cache: "no-store",
    }
  );
  if (!res.ok) {
    throw new Error(`Python API /predict/payload gagal: ${res.status} ${await res.text()}`);
  }
  return res.json();
}

export interface ExplainToken {
  ch: string;
  id: number;
  known: boolean;
}

export interface ExplainTopFilter {
  filter: number;
  contribution: number;
  activation: number;
  window_text: string;
  pushes: "serangan" | "normal";
}

export interface ExplainResult {
  input: { raw: string; method: string; canonical: string };
  arch: {
    vocab_size: number;
    max_len: number;
    embed_dim: number;
    num_filters: number;
    kernel: number;
    pool: number;
    params: number;
    conv_len: number;
    pooled_len: number;
  };
  tokens: ExplainToken[];
  n_chars_used: number;
  n_chars_total: number;
  truncated: boolean;
  saliency: number[];
  top_filters: ExplainTopFilter[];
  logit: number;
  proba: number;
  attack: boolean;
  confidence: number;
  attack_type: string;
  subtype_source: string;
  model_used: string;
}

/** Bongkar tahap-demi-tahap "isi kepala" CNN-only untuk halaman anatomi DL. */
export async function explainPayload(
  payloadText: string,
  method: string
): Promise<ExplainResult> {
  const res = await fetch(`${PYTHON_API_URL}/explain/payload`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ payload_text: payloadText, method }),
    cache: "no-store",
  });
  if (!res.ok) {
    throw new Error(`Python API /explain/payload gagal: ${res.status} ${await res.text()}`);
  }
  return res.json();
}

export async function predictFlow(
  features: Record<string, number>,
  model = "random_forest"
): Promise<FlowPrediction> {
  const res = await fetch(
    `${PYTHON_API_URL}/predict/flow?model=${encodeURIComponent(model)}`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(features),
      cache: "no-store",
    }
  );
  if (!res.ok) {
    throw new Error(`Python API /predict/flow gagal: ${res.status} ${await res.text()}`);
  }
  return res.json();
}
