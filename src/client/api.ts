import type {
  MissionFlowRecord,
  MissionRecord,
  MissionSnapshot,
  ProofBundle,
  TelemetryDelta,
} from '../shared/types';

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    headers: { 'content-type': 'application/json', ...(init?.headers ?? {}) },
    ...init,
  });
  const body = (await res.json()) as T & { error?: string; message?: string };
  if (!res.ok) {
    const err = new Error(body.message ?? `HTTP ${res.status}`) as Error & {
      status?: number;
      code?: string;
    };
    err.status = res.status;
    err.code = body.error;
    throw err;
  }
  return body;
}

export const api = {
  listMissions: () =>
    requestJson<{
      missions: MissionRecord[];
      revocations: Array<{ principalId: string; reason: string; revokedAt: string }>;
      verificationEngine: string;
    }>('/api/missions'),

  createMission: (payload: {
    title: string;
    domain?: string;
    brief: string;
    requirements: string[];
    budgetUsd?: number;
    principalId?: string;
  }) =>
    requestJson<MissionSnapshot>('/api/missions', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  getMission: (id: string) => requestJson<MissionSnapshot>(`/api/missions/${encodeURIComponent(id)}`),

  sealGateZero: (id: string, principalId: string) =>
    requestJson<MissionSnapshot>(`/api/missions/${encodeURIComponent(id)}/seal`, {
      method: 'POST',
      body: JSON.stringify({ principalId }),
    }),

  executeMission: (id: string, principalId?: string) =>
    requestJson<MissionSnapshot>(`/api/missions/${encodeURIComponent(id)}/execute`, {
      method: 'POST',
      body: JSON.stringify({ principalId, stepDelayMs: 60 }),
    }),

  injectArtifact: (missionId: string, flowId: string, artifactContent: string, claimSummary?: string) =>
    requestJson<MissionSnapshot>(
      `/api/missions/${encodeURIComponent(missionId)}/flows/${encodeURIComponent(flowId)}/artifact`,
      {
        method: 'POST',
        body: JSON.stringify({ artifactContent, claimSummary }),
      },
    ),

  registerWebhook: (missionId: string, targetUrl: string) =>
    requestJson<{ id: string; targetUrl: string }>(
      `/api/missions/${encodeURIComponent(missionId)}/webhooks`,
      {
        method: 'POST',
        body: JSON.stringify({ targetUrl }),
      },
    ),

  revokePrincipal: (principalId: string, reason: string) =>
    requestJson<{ principalId: string; reason: string; revokedAt: string }>('/api/scim/revoke', {
      method: 'POST',
      body: JSON.stringify({ principalId, reason }),
    }),

  getOperatorWorkspace: (operatorId: string) =>
    requestJson<{
      operatorId: string;
      flows: Array<MissionFlowRecord & { missionTitle: string; missionStatus: string }>;
      decisions: MissionSnapshot['decisions'];
      pausedCount: number;
      pendingDecisionsCount: number;
    }>(`/api/operators/${encodeURIComponent(operatorId)}/workspace`),

  togglePause: (flowId: string, operatorId: string, paused: boolean) =>
    requestJson<MissionFlowRecord>(`/api/flows/${encodeURIComponent(flowId)}/pause`, {
      method: 'POST',
      body: JSON.stringify({ operatorId, paused }),
    }),

  signDecision: (decisionId: string, operatorId: string, approve: boolean) =>
    requestJson<MissionSnapshot>(`/api/decisions/${encodeURIComponent(decisionId)}/sign`, {
      method: 'POST',
      body: JSON.stringify({ operatorId, approve }),
    }),

  verifyProofOffline: (bundle: ProofBundle) =>
    requestJson<{
      valid: boolean;
      computedSha256: string;
      expectedSha256: string;
      signatureValid: boolean;
      reason: string;
    }>('/api/proofs/verify', {
      method: 'POST',
      body: JSON.stringify(bundle),
    }),
};

export function openMissionSse(
  missionId: string,
  onDelta: (delta: TelemetryDelta) => void,
  onStatus?: (connected: boolean) => void,
  afterSeq = 0,
): () => void {
  const qs = afterSeq > 0 ? `?afterSeq=${encodeURIComponent(String(afterSeq))}` : '';
  const es = new EventSource(`/api/missions/${encodeURIComponent(missionId)}/events${qs}`);
  es.onopen = () => onStatus?.(true);
  es.onerror = () => onStatus?.(false);
  es.addEventListener('delta', (evt) => {
    try {
      const parsed = JSON.parse((evt as MessageEvent<string>).data) as TelemetryDelta;
      onDelta(parsed);
    } catch {
      // ignore malformed event
    }
  });
  return () => {
    es.close();
    onStatus?.(false);
  };
}
