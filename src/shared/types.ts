export type FlowMode = 'DIRECT' | 'DELEGATED' | 'HUMAN_ONLY';

export type FlowStatus =
  | 'PENDING'
  | 'RUNNING'
  | 'PAUSED'
  | 'AWAITING_HUMAN'
  | 'PROVEN'
  | 'POTEMKIN_REJECTED'
  | 'BUDGET_HALTED'
  | 'REJECTED';

export type MissionStatus =
  | 'DRAFT_UNSEALED'
  | 'SEALED_READY'
  | 'RUNNING'
  | 'ESCALATED'
  | 'COMPLETED';

export interface BoundedContextSpec {
  id: string;
  name: string;
  summary: string;
  commands: string[];
  events: string[];
  policies: string[];
  readModels: string[];
  hotspots: string[];
}

export interface FlowSpec {
  id: string;
  code: string;
  title: string;
  boundedContext: string;
  mode: FlowMode;
  dependsOn: string[];
  assignedActor: string;
  agentRole: string;
  estimatedCostUsd: number;
  rationale: string;
  sampleArtifact: string;
  claimSummary: string;
}

export interface EventStormingSpecV2 {
  schemaVersion: 'spec.dag.v2';
  productTitle: string;
  domain: string;
  compiledAt: string;
  boundedContexts: BoundedContextSpec[];
  flows: FlowSpec[];
  summary: {
    totalFlows: number;
    directZeroCostFlows: number;
    delegatedAgentFlows: number;
    humanOnlyFlows: number;
    estimatedTotalUsd: number;
  };
}

export interface GateZeroSeal {
  missionId: string;
  specHash: string;
  nonce: string;
  principalId: string;
  keyFingerprint: string;
  publicKeyPem: string;
  signatureB64: string;
  signedAt: string;
  keySource: 'VAULT_MANAGED' | 'EXTERNAL_ED25519';
}

export interface VerificationEvidence {
  engine: 'BUILTIN_SANDBOX' | 'EXTERNAL_CLI';
  status: 'PROVEN' | 'POTEMKIN_REJECTED';
  artifactSha256: string;
  findings: string[];
  checkedAt: string;
  durationMs: number;
}

export interface MissionFlowRecord {
  id: string;
  missionId: string;
  code: string;
  title: string;
  boundedContext: string;
  mode: FlowMode;
  status: FlowStatus;
  dependsOn: string[];
  assignedActor: string;
  agentRole: string;
  estimatedCostUsd: number;
  actualCostUsd: number;
  claimSummary: string;
  proofStatus: 'UNVERIFIED' | 'PROVEN' | 'POTEMKIN_REJECTED';
  proofEvidence: VerificationEvidence | null;
  artifactContent: string;
  pausedByHuman: boolean;
  updatedAt: string;
}

export interface HumanDecisionRecord {
  id: string;
  missionId: string;
  flowId: string;
  operatorId: string;
  prompt: string;
  status: 'PENDING' | 'APPROVED' | 'REJECTED';
  signature: {
    principalId: string;
    keyFingerprint: string;
    publicKeyPem: string;
    nonce: string;
    payloadHash: string;
    signatureB64: string;
    signedAt: string;
  } | null;
  decidedAt: string | null;
  createdAt: string;
}

export interface WebhookOutboxRecord {
  id: string;
  missionId: string;
  subscriptionId: string;
  eventType: string;
  targetUrl: string;
  status: 'PENDING' | 'DELIVERED' | 'DEAD_LETTER' | 'SSRF_BLOCKED';
  httpStatus: number | null;
  attempts: number;
  lastError: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface ProofBundle {
  bundleVersion: 'verdis.proof.v1';
  missionId: string;
  productTitle: string;
  specHash: string;
  gateZeroSeal: GateZeroSeal;
  flows: Array<{
    code: string;
    mode: FlowMode;
    status: FlowStatus;
    claimSummary: string;
    proofStatus: string;
    artifactSha256: string | null;
    actualCostUsd: number;
  }>;
  finops: {
    budgetUsd: number;
    spentUsd: number;
    budgetBreached: boolean;
  };
  decisions: Array<{
    id: string;
    flowId: string;
    operatorId: string;
    status: string;
    signatureHash: string | null;
  }>;
  assembledAt: string;
  payloadSha256: string;
  signature: {
    algorithm: 'Ed25519';
    keyFingerprint: string;
    publicKeyPem: string;
    signatureB64: string;
  };
}

export interface MissionRecord {
  id: string;
  title: string;
  domain: string;
  brief: string;
  requirements: string[];
  spec: EventStormingSpecV2;
  specHash: string;
  status: MissionStatus;
  budgetUsd: number;
  spentUsd: number;
  budgetBreached: boolean;
  seal: GateZeroSeal | null;
  proofBundle: ProofBundle | null;
  createdAt: string;
  updatedAt: string;
}

export interface MissionSnapshot {
  mission: MissionRecord;
  flows: MissionFlowRecord[];
  decisions: HumanDecisionRecord[];
  webhooks: WebhookOutboxRecord[];
  telemetryCount: number;
}

export interface TelemetryDelta {
  seq: number;
  missionId: string;
  eventType: string;
  flowId: string | null;
  payload: Record<string, unknown>;
  createdAt: string;
}
