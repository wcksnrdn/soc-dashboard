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

export interface TypePrediction {
  attack_type: string;
  confidence: number;
  top3: { type: string; prob: number }[];
  model_used: string;
  note: string;
}

/** ASISTEN penjenisan multi-class (10 kelas) via CNNMulti. Untuk demo "cara kerja". */
export async function predictType(
  payloadText: string,
  method: string
): Promise<TypePrediction> {
  const res = await fetch(`${PYTHON_API_URL}/predict/type`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ payload_text: payloadText, method }),
    cache: "no-store",
  });
  if (!res.ok) {
    throw new Error(`Python API /predict/type gagal: ${res.status} ${await res.text()}`);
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

export interface XaiRegion {
  start: number;
  end: number;
  text: string;
  peak: number;
}

export interface XaiResult {
  input: { raw: string; method: string; canonical: string };
  chars: string[];
  n_chars_used: number;
  n_chars_total: number;
  truncated: boolean;
  verdict: {
    target: string;
    attack?: boolean;
    attack_type: string;
    subtype_source?: string;
    attack_prob?: number;
    confidence: number;
    model_used: string;
    class_index?: number;
    decided_by?: string;
    type_desc?: string;
  };
  caveat: string;
  occlusion?: {
    scores: number[];
    raw_drop: number[];
    max_drop: number;
    silent: boolean;
    space?: string;
    window: number;
    top_regions: XaiRegion[];
    token_regions?: XaiRegion[];
    base_logit?: number;
    base_prob: number;
  };
  ig?: {
    scores: number[];
    raw: number[];
    top_regions: XaiRegion[];
    token_regions?: XaiRegion[];
    steps: number;
    smooth_samples?: number;
  };
  agreement?: { pearson: number; note: string };
  guard?: {
    model_used: string;
    attack: boolean;
    attack_prob: number;
  };
  contrastive?: {
    predicted: string;
    runner_up: string;
    runner_up_prob: number;
    scores: number[];
    token_regions: XaiRegion[];
    method: string;
    note: string;
  };
}

/**
 * XAI atribusi per-karakter (occlusion + Integrated Gradients) untuk highlight
 * "bagian request mana yang bikin model curiga". Default model biner cnn_v9_1.
 */
export async function explainAttribution(
  payloadText: string,
  method: string,
  opts: { model?: string; target?: "binary" | "multiclass"; methods?: string } = {}
): Promise<XaiResult> {
  const res = await fetch(`${PYTHON_API_URL}/explain`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      payload_text: payloadText,
      method,
      model: opts.model ?? "cnn_v9_1",
      target: opts.target ?? "binary",
      methods: opts.methods ?? "both",
    }),
    cache: "no-store",
  });
  if (!res.ok) {
    throw new Error(`Python API /explain gagal: ${res.status} ${await res.text()}`);
  }
  return res.json();
}

export interface AttackReason {
  attack_type: string;
  layer: string;
  how: string;
  explanation?: string;
  signatures_matched: { pattern: string; context: string }[];
  note?: string;
}

/** ALASAN kenapa sebuah log dilabeli jenis X (signature konten / aturan perilaku). */
export async function explainReason(input: {
  attack_type: string;
  method?: string;
  url?: string;
  body?: string;
  user_agent?: string;
}): Promise<AttackReason> {
  const res = await fetch(`${PYTHON_API_URL}/explain/reason`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      attack_type: input.attack_type,
      method: input.method ?? "GET",
      url: input.url ?? "",
      body: input.body ?? "",
      user_agent: input.user_agent ?? "",
    }),
    cache: "no-store",
  });
  if (!res.ok) {
    throw new Error(`Python API /explain/reason gagal: ${res.status} ${await res.text()}`);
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
