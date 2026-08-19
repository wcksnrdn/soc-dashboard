/**
 * Inti analisis expert system (dipakai bersama oleh /api/ingest & /api/analyze).
 * Alur: model ML -> ambil konteks IP (tenant-scoped) -> hitung CF -> simpan -> hasil.
 */

import { predictPayload, predictFlow } from "@/lib/pythonApi";
import {
  calculateModelCF,
  calculateFrequencyCF,
  calculateReputationCF,
  calculateTimeCF,
  calculateFinalCF,
  mapCFToSeverity,
  recommendAction,
} from "@/lib/expertSystem/rules";
import {
  recordRequest,
  getRequestCountLastMinute,
  getPreviousIncidentCount,
  incrementIncident,
  insertAlert,
} from "@/lib/store/ipTracker";

export interface AnalyzeInput {
  tenantId: number;
  type: "payload" | "flow";
  data: Record<string, unknown>;
  sourceIp: string;
  target?: string; // URL/endpoint yang diserang (opsional, untuk konteks)
}

export interface AnalyzeResult {
  attackType: string;
  confidence: number;
  modelUsed: string;
  severityLevel: string;
  cfBreakdown: {
    model: number;
    frequency: number;
    reputation: number;
    time: number;
    final: number;
  };
  context: { requestCountLastMinute: number; previousIncidents: number; hour: number };
  recommendedAction: string;
  timestamp: string;
  alertId: number;
}

export async function runAnalysis(input: AnalyzeInput): Promise<AnalyzeResult> {
  const { tenantId, type, data, sourceIp, target } = input;
  const now = Date.now();

  // 1. Prediksi model via Python API
  let attackType: string;
  let confidence: number;
  let modelUsed: string;
  if (type === "payload") {
    const p = await predictPayload(
      String(data.payload_text ?? ""),
      String(data.method ?? "GET")
    );
    attackType = p.attack_type;
    confidence = p.confidence;
    modelUsed = p.model_used;
  } else {
    const p = await predictFlow(data as Record<string, number>);
    attackType = p.attack_type;
    confidence = p.confidence;
    modelUsed = p.model_used;
  }

  const isAttack = attackType !== "normal" && attackType !== "benign";

  // 2. Konteks histori IP (dalam scope tenant ini saja)
  const requestCount = getRequestCountLastMinute(tenantId, sourceIp, now);
  const incidentCount = getPreviousIncidentCount(tenantId, sourceIp);
  const hour = new Date(now).getHours();

  // 3. Certainty Factor
  const cfModel = isAttack ? calculateModelCF(confidence) : 0;
  const cfFrequency = calculateFrequencyCF(requestCount);
  const cfReputation = calculateReputationCF(incidentCount);
  const cfTime = calculateTimeCF(hour);
  const cfFinal = calculateFinalCF(cfModel, cfFrequency, cfReputation, cfTime);
  const severity = mapCFToSeverity(cfFinal);
  const action = recommendAction(severity);

  // 4. Simpan (tenant-scoped)
  recordRequest(tenantId, sourceIp, attackType, confidence, now);
  if (isAttack) incrementIncident(tenantId, sourceIp, now);

  const alertId = insertAlert({
    tenant_id: tenantId,
    timestamp: now,
    source_ip: sourceIp,
    target: target ?? null,
    detection_type: type,
    attack_type: attackType,
    confidence,
    severity,
    cf_model: cfModel,
    cf_frequency: cfFrequency,
    cf_reputation: cfReputation,
    cf_time: cfTime,
    cf_final: cfFinal,
    recommended_action: action,
  });

  return {
    attackType,
    confidence,
    modelUsed,
    severityLevel: severity,
    cfBreakdown: {
      model: cfModel,
      frequency: cfFrequency,
      reputation: cfReputation,
      time: cfTime,
      final: cfFinal,
    },
    context: { requestCountLastMinute: requestCount, previousIncidents: incidentCount, hour },
    recommendedAction: action,
    timestamp: new Date(now).toISOString(),
    alertId,
  };
}
