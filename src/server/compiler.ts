import type {
  BoundedContextSpec,
  EventStormingSpecV2,
  FlowMode,
  FlowSpec,
} from '../shared/types.js';
import { canonicalJson, sha256Hex } from './crypto.js';

export interface CompileInput {
  title: string;
  domain?: string;
  brief: string;
  requirements: string[];
  humanOwners?: string[];
}

const DEFAULT_OWNERS = ['maya.lin@verdis.io', 'diego.costa@verdis.io'];

const DIRECT_KEYWORDS = [
  'schema',
  'contract',
  'lint',
  'scaffold',
  'openapi',
  'migration',
  'manifest',
  'format',
  'config',
  'validation',
  'checksum',
];

const HUMAN_KEYWORDS = [
  'compliance',
  'approve',
  'approval',
  'regulatory',
  'audit',
  'hipaa',
  'lgpd',
  'gdpr',
  'clinical',
  'safety',
  'sign-off',
  'release gate',
  'governance',
  'escalation',
  'legal',
];

function slugPascal(text: string): string {
  const words = text
    .replace(/[^a-zA-Z0-9\s]/g, ' ')
    .split(/\s+/)
    .filter((w) => w.length > 2)
    .slice(0, 3);
  if (words.length === 0) return 'DomainStep';
  return words
    .map((w) => w.charAt(0).toUpperCase() + w.slice(1).toLowerCase())
    .join('');
}

function inferDomain(title: string, brief: string, explicit?: string): string {
  if (explicit && explicit.trim().length > 0) return explicit.trim();
  const corpus = `${title} ${brief}`.toLowerCase();
  if (/(patient|clinic|triage|hospital|medical|health|diagnosis|pharmacy)/.test(corpus)) {
    return 'Healthcare Operations';
  }
  if (/(fleet|route|warehouse|shipment|cargo|logistics|supply|cold-chain)/.test(corpus)) {
    return 'Logistics & Supply Chain';
  }
  if (/(grid|solar|energy|substation|telemetry|turbine|smart-meter)/.test(corpus)) {
    return 'Energy & Infrastructure';
  }
  if (/(student|course|curriculum|grading|campus|learning|academy)/.test(corpus)) {
    return 'Education Platform';
  }
  if (/(ledger|settlement|invoice|treasury|payment|billing|payout)/.test(corpus)) {
    return 'Financial Systems';
  }
  return 'Enterprise Operations';
}

function classifyMode(requirement: string, index: number, total: number): FlowMode {
  const lower = requirement.toLowerCase();
  if (HUMAN_KEYWORDS.some((kw) => lower.includes(kw))) {
    return 'HUMAN_ONLY';
  }
  if (DIRECT_KEYWORDS.some((kw) => lower.includes(kw))) {
    return 'DIRECT';
  }
  // Always ensure first foundational contract/schema step can be deterministic if index === 0 and not explicitly human
  if (index === 0 && total >= 3) {
    return 'DIRECT';
  }
  return 'DELEGATED';
}

function buildSampleArtifact(code: string, title: string, mode: FlowMode, domain: string): string {
  if (mode === 'DIRECT') {
    return [
      `// ${code}: ${title} (${domain})`,
      `// Mode: $0 DIRECT deterministic runner`,
      `export function validateContract(payload: Record<string, unknown>): { ok: boolean; digest: string } {`,
      `  if (!payload || typeof payload !== 'object') throw new Error('Invalid payload');`,
      `  const keys = Object.keys(payload).sort();`,
      `  return { ok: keys.length > 0, digest: keys.join('|') };`,
      `}`,
    ].join('\n');
  }
  if (mode === 'HUMAN_ONLY') {
    return [
      `// ${code}: ${title} (${domain})`,
      `// Mode: HUMAN_ONLY cryptographic authority sign-off`,
      `export const GOVERNANCE_POLICY = Object.freeze({`,
      `  flowCode: '${code}',`,
      `  requiresEd25519Approval: true,`,
      `  auditTrailImmutable: true,`,
      `});`,
    ].join('\n');
  }
  return [
    `// ${code}: ${title} (${domain})`,
    `// Mode: DELEGATED scoped agent execution`,
    `export async function execute${slugPascal(title)}(input: { id: string; payload: string }): Promise<{ status: 'VERIFIED'; id: string }> {`,
    `  if (!input.id || !input.payload) throw new Error('Missing required fields');`,
    `  return { status: 'VERIFIED', id: input.id };`,
    `}`,
  ].join('\n');
}

/**
 * Deterministically compiles any business brief & list of requirements into a canonical spec.dag.v2
 * with Bounded Contexts, Commands, Domain Events, Policies, Read Models, Hotspots, and Flow Allocation.
 */
export function compileRequirementSpec(input: CompileInput): {
  spec: EventStormingSpecV2;
  specHash: string;
} {
  const domain = inferDomain(input.title, input.brief, input.domain);
  const owners = input.humanOwners && input.humanOwners.length > 0 ? input.humanOwners : DEFAULT_OWNERS;

  const cleanedReqs = input.requirements
    .map((r) => r.trim())
    .filter((r) => r.length > 0);

  if (cleanedReqs.length === 0) {
    throw new Error('At least one business requirement is required to compile a mission DAG.');
  }

  // Ensure every compiled plan includes a deterministic $0 DIRECT foundation and a HUMAN_ONLY governance gate
  // while preserving every user requirement verbatim as a flow.
  const flows: FlowSpec[] = [];
  const contextMap = new Map<string, BoundedContextSpec>();

  const ensureContext = (ctxName: string, summary: string): BoundedContextSpec => {
    const existing = contextMap.get(ctxName);
    if (existing) return existing;
    const created: BoundedContextSpec = {
      id: `BC-${String(contextMap.size + 1).padStart(2, '0')}`,
      name: ctxName,
      summary,
      commands: [],
      events: [],
      policies: [],
      readModels: [],
      hotspots: [],
    };
    contextMap.set(ctxName, created);
    return created;
  };

  let prevDirectId: string | null = null;
  const delegatedIds: string[] = [];

  cleanedReqs.forEach((req, idx) => {
    const mode = classifyMode(req, idx, cleanedReqs.length);
    const code = `FLW-${String(idx + 1).padStart(2, '0')}`;
    const id = `flow-${idx + 1}-${sha256Hex(`${code}:${req}`).slice(0, 8)}`;
    const stem = slugPascal(req);
    const ctxName =
      mode === 'DIRECT'
        ? `${domain} Contracts & Schema`
        : mode === 'HUMAN_ONLY'
          ? `${domain} Governance & Sign-Off`
          : `${domain} Core Execution`;

    const ctx = ensureContext(ctxName, `Bounded context derived from ${domain} requirements.`);
    const cmd = `Execute${stem}`;
    const evt = `${stem}Completed`;
    ctx.commands.push(cmd);
    ctx.events.push(evt);
    if (idx > 0) {
      const prevEvt = `${slugPascal(cleanedReqs[idx - 1] ?? 'Previous')}Completed`;
      ctx.policies.push(`Whenever ${prevEvt}, THEN ${cmd}`);
    }
    ctx.readModels.push(`${stem}Projection`);
    if (mode === 'HUMAN_ONLY') {
      ctx.hotspots.push(`High-impact decision boundary on ${code}: requires Ed25519 human approval.`);
    }

    const dependsOn: string[] = [];
    if (mode === 'DELEGATED' && prevDirectId) {
      dependsOn.push(prevDirectId);
    } else if (mode === 'HUMAN_ONLY') {
      if (delegatedIds.length > 0) {
        dependsOn.push(...delegatedIds);
      } else if (prevDirectId) {
        dependsOn.push(prevDirectId);
      }
    }

    if (mode === 'DIRECT' && !prevDirectId) {
      prevDirectId = id;
    }
    if (mode === 'DELEGATED') {
      delegatedIds.push(id);
    }

    const assignedActor = owners[idx % owners.length] ?? DEFAULT_OWNERS[0]!;
    const estimatedCostUsd =
      mode === 'DIRECT' ? 0 : mode === 'HUMAN_ONLY' ? 0 : Number((0.18 + (idx % 3) * 0.08).toFixed(2));

    const agentRole =
      mode === 'DIRECT'
        ? 'Deterministic Runner ($0)'
        : mode === 'HUMAN_ONLY'
          ? 'Human Authority Gate'
          : `Scoped Specialist Agent (${stem})`;

    const rationale =
      mode === 'DIRECT'
        ? 'Deterministic schema/contract/config work routed to $0 direct runner.'
        : mode === 'HUMAN_ONLY'
          ? 'Compliance or release-critical decision assigned to human authority.'
          : '1 scoped specialist agent allocated with explicit DAG dependency boundary.';

    flows.push({
      id,
      code,
      title: req,
      boundedContext: ctxName,
      mode,
      dependsOn,
      assignedActor,
      agentRole,
      estimatedCostUsd,
      rationale,
      sampleArtifact: buildSampleArtifact(code, req, mode, domain),
      claimSummary: `Implemented & verified ${code} (${mode}) for ${domain}.`,
    });
  });

  // Guarantee at least one HUMAN_ONLY gate if none was explicitly triggered by keywords
  if (!flows.some((f) => f.mode === 'HUMAN_ONLY')) {
    const code = `FLW-${String(flows.length + 1).padStart(2, '0')}`;
    const id = `flow-${flows.length + 1}-${sha256Hex(`${code}:${input.title.trim()}`).slice(0, 8)}`;
    const ctxName = `${domain} Governance & Sign-Off`;
    const ctx = ensureContext(ctxName, `Final cryptographic release gate for ${domain}.`);
    ctx.commands.push('ApproveReleaseGate');
    ctx.events.push('ReleaseGateApproved');
    ctx.policies.push('Whenever AllDelegatedFlowsProven, THEN ApproveReleaseGate');
    ctx.readModels.push('HumanDecisionInboxView');
    ctx.hotspots.push('Mandatory human sign-off before sealing final offline Proof Vault bundle.');

    flows.push({
      id,
      code,
      title: `Final human governance sign-off for ${input.title}`,
      boundedContext: ctxName,
      mode: 'HUMAN_ONLY',
      dependsOn: delegatedIds.length > 0 ? [...delegatedIds] : prevDirectId ? [prevDirectId] : [],
      assignedActor: owners[0] ?? DEFAULT_OWNERS[0]!,
      agentRole: 'Human Authority Gate',
      estimatedCostUsd: 0,
      rationale: 'Mandatory Ed25519 human approval gate before final proof sealing.',
      sampleArtifact: buildSampleArtifact(code, `Governance sign-off for ${input.title}`, 'HUMAN_ONLY', domain),
      claimSummary: `Awaiting Ed25519 human authority signature for ${code}.`,
    });
  }

  const directZeroCostFlows = flows.filter((f) => f.mode === 'DIRECT').length;
  const delegatedAgentFlows = flows.filter((f) => f.mode === 'DELEGATED').length;
  const humanOnlyFlows = flows.filter((f) => f.mode === 'HUMAN_ONLY').length;
  const estimatedTotalUsd = Number(
    flows.reduce((sum, f) => sum + f.estimatedCostUsd, 0).toFixed(2),
  );

  const spec: EventStormingSpecV2 = {
    schemaVersion: 'spec.dag.v2',
    productTitle: input.title.trim(),
    domain,
    compiledAt: new Date().toISOString(),
    boundedContexts: Array.from(contextMap.values()),
    flows,
    summary: {
      totalFlows: flows.length,
      directZeroCostFlows,
      delegatedAgentFlows,
      humanOnlyFlows,
      estimatedTotalUsd,
    },
  };

  // Hash deterministic canonical structure (excluding ephemeral compiledAt timestamp)
  const deterministicSpecBody = {
    schemaVersion: spec.schemaVersion,
    productTitle: spec.productTitle,
    domain: spec.domain,
    boundedContexts: spec.boundedContexts,
    flows: spec.flows,
    summary: spec.summary,
  };
  const specHash = `sha256:${sha256Hex(canonicalJson(deterministicSpecBody))}`;
  return { spec, specHash };
}
