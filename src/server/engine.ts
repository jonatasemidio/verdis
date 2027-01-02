import { randomUUID } from 'node:crypto';
import type {
  GateZeroSeal,
  HumanDecisionRecord,
  MissionFlowRecord,
  MissionRecord,
  MissionSnapshot,
  ProofBundle,
  TelemetryDelta,
} from '../shared/types.js';
import { compileRequirementSpec, type CompileInput } from './compiler.js';
import {
  canonicalJson,
  generateEd25519Keypair,
  KeyEncryptionService,
  sha256Hex,
  signEd25519,
  validateEd25519PublicKey,
  verifyEd25519,
} from './crypto.js';
import type { VerdisDatabase } from './db.js';
import type { VerificationEnginePort } from './verification-port.js';
import type { WebhookDispatcher } from './webhook.js';

export class VerdisDomainError extends Error {
  public readonly statusCode: number;
  public readonly code: string;

  constructor(statusCode: number, code: string, message: string) {
    super(message);
    this.statusCode = statusCode;
    this.code = code;
  }
}

type SseListener = (delta: TelemetryDelta) => void;

export class MissionEngine {
  private readonly database: VerdisDatabase;
  private readonly keyCrypto: KeyEncryptionService;
  private readonly verifier: VerificationEnginePort;
  private readonly webhooks: WebhookDispatcher;
  private readonly listeners = new Map<string, Set<SseListener>>();
  private readonly runningMissions = new Set<string>();

  constructor(
    database: VerdisDatabase,
    keyCrypto: KeyEncryptionService,
    verifier: VerificationEnginePort,
    webhooks: WebhookDispatcher,
  ) {
    this.database = database;
    this.keyCrypto = keyCrypto;
    this.verifier = verifier;
    this.webhooks = webhooks;
  }

  public getVerificationEngineName(): string {
    return this.verifier.engineName;
  }

  public subscribeTelemetry(missionId: string, listener: SseListener): () => void {
    let set = this.listeners.get(missionId);
    if (!set) {
      set = new Set();
      this.listeners.set(missionId, set);
    }
    set.add(listener);
    return () => {
      set?.delete(listener);
      if (set && set.size === 0) {
        this.listeners.delete(missionId);
      }
    };
  }

  private emitDelta(
    missionId: string,
    eventType: string,
    flowId: string | null,
    payload: Record<string, unknown>,
  ): TelemetryDelta {
    const now = new Date().toISOString();
    const payloadJson = JSON.stringify(payload);
    const result = this.database.db
      .prepare(
        `INSERT INTO telemetry_deltas (mission_id, event_type, flow_id, payload_json, created_at)
         VALUES (?, ?, ?, ?, ?)`,
      )
      .run(missionId, eventType, flowId, payloadJson, now);

    const delta: TelemetryDelta = {
      seq: Number(result.lastInsertRowid),
      missionId,
      eventType,
      flowId,
      payload,
      createdAt: now,
    };

    const set = this.listeners.get(missionId);
    if (set) {
      for (const fn of set) {
        try {
          fn(delta);
        } catch {
          // isolate subscriber failure
        }
      }
    }
    return delta;
  }

  public listTelemetrySince(missionId: string, afterSeq = 0): TelemetryDelta[] {
    const rows = this.database.db
      .prepare(
        `SELECT seq, mission_id, event_type, flow_id, payload_json, created_at
         FROM telemetry_deltas WHERE mission_id = ? AND seq > ? ORDER BY seq ASC LIMIT 500`,
      )
      .all(missionId, afterSeq) as Array<Record<string, unknown>>;

    return rows.map((r) => ({
      seq: Number(r['seq']),
      missionId: String(r['mission_id']),
      eventType: String(r['event_type']),
      flowId: r['flow_id'] === null ? null : String(r['flow_id']),
      payload: JSON.parse(String(r['payload_json'])) as Record<string, unknown>,
      createdAt: String(r['created_at']),
    }));
  }

  private assertNotRevoked(principalId: string): void {
    const row = this.database.db
      .prepare(`SELECT principal_id, reason FROM scim_revocations WHERE principal_id = ?`)
      .get(principalId) as { principal_id: string; reason: string } | undefined;
    if (row) {
      throw new VerdisDomainError(
        403,
        'PRINCIPAL_REVOKED',
        `Principal "${principalId}" has been revoked via SCIM (${row.reason}).`,
      );
    }
  }

  public revokePrincipalScim(
    principalId: string,
    reason: string,
    revokedBy = 'scim-admin@verdis.io',
  ): { principalId: string; reason: string; revokedAt: string } {
    const now = new Date().toISOString();
    this.database.runInTransaction(() => {
      this.database.db
        .prepare(
          `INSERT INTO scim_revocations (principal_id, reason, revoked_by, revoked_at)
           VALUES (?, ?, ?, ?)
           ON CONFLICT(principal_id) DO UPDATE SET reason = excluded.reason, revoked_by = excluded.revoked_by, revoked_at = excluded.revoked_at`,
        )
        .run(principalId, reason, revokedBy, now);
    });
    return { principalId, reason, revokedAt: now };
  }

  public listRevocations(): Array<{ principalId: string; reason: string; revokedBy: string; revokedAt: string }> {
    const rows = this.database.db
      .prepare(`SELECT principal_id, reason, revoked_by, revoked_at FROM scim_revocations ORDER BY revoked_at DESC`)
      .all() as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      principalId: String(r['principal_id']),
      reason: String(r['reason']),
      revokedBy: String(r['revoked_by']),
      revokedAt: String(r['revoked_at']),
    }));
  }

  public registerExternalPublicKey(
    principalId: string,
    publicKeyPem: string,
  ): { principalId: string; keyFingerprint: string; isExternal: true } {
    this.assertNotRevoked(principalId);
    const check = validateEd25519PublicKey(publicKeyPem);
    if (!check.valid || !check.fingerprint) {
      throw new VerdisDomainError(400, 'INVALID_ED25519_KEY', 'Provided key is not a valid Ed25519 SPKI PEM public key.');
    }
    const now = new Date().toISOString();
    this.database.runInTransaction(() => {
      this.database.db
        .prepare(
          `INSERT INTO key_vault
            (principal_id, public_key_pem, encrypted_private_key_b64, iv_b64, auth_tag_b64, is_external, key_fingerprint, created_at)
           VALUES (?, ?, NULL, NULL, NULL, 1, ?, ?)
           ON CONFLICT(principal_id) DO UPDATE SET
             public_key_pem = excluded.public_key_pem,
             encrypted_private_key_b64 = NULL,
             iv_b64 = NULL,
             auth_tag_b64 = NULL,
             is_external = 1,
             key_fingerprint = excluded.key_fingerprint,
             created_at = excluded.created_at`,
        )
        .run(principalId, publicKeyPem, check.fingerprint!, now);
    });
    return { principalId, keyFingerprint: check.fingerprint, isExternal: true };
  }

  private ensureVaultKeypair(principalId: string): {
    publicKeyPem: string;
    privateKeyPem: string;
    fingerprint: string;
  } {
    const existing = this.database.db
      .prepare(
        `SELECT public_key_pem, encrypted_private_key_b64, iv_b64, auth_tag_b64, is_external, key_fingerprint
         FROM key_vault WHERE principal_id = ?`,
      )
      .get(principalId) as
      | {
          public_key_pem: string;
          encrypted_private_key_b64: string | null;
          iv_b64: string | null;
          auth_tag_b64: string | null;
          is_external: number;
          key_fingerprint: string;
        }
      | undefined;

    if (existing && existing.is_external === 1) {
      throw new VerdisDomainError(
        409,
        'EXTERNAL_KEY_REQUIRED',
        `Principal "${principalId}" has a registered external Ed25519 key; vault-managed signing is forbidden.`,
      );
    }

    if (existing && existing.is_external === 0 && existing.encrypted_private_key_b64 && existing.iv_b64 && existing.auth_tag_b64) {
      const privateKeyPem = this.keyCrypto.decrypt(
        existing.encrypted_private_key_b64,
        existing.iv_b64,
        existing.auth_tag_b64,
      );
      return {
        publicKeyPem: existing.public_key_pem,
        privateKeyPem,
        fingerprint: existing.key_fingerprint,
      };
    }

    const pair = generateEd25519Keypair();
    const enc = this.keyCrypto.encrypt(pair.privateKeyPem);
    const now = new Date().toISOString();
    this.database.db
      .prepare(
        `INSERT INTO key_vault
          (principal_id, public_key_pem, encrypted_private_key_b64, iv_b64, auth_tag_b64, is_external, key_fingerprint, created_at)
         VALUES (?, ?, ?, ?, ?, 0, ?, ?)
         ON CONFLICT(principal_id) DO UPDATE SET
           public_key_pem = excluded.public_key_pem,
           encrypted_private_key_b64 = excluded.encrypted_private_key_b64,
           iv_b64 = excluded.iv_b64,
           auth_tag_b64 = excluded.auth_tag_b64,
           is_external = 0,
           key_fingerprint = excluded.key_fingerprint,
           created_at = excluded.created_at`,
      )
      .run(
        principalId,
        pair.publicKeyPem,
        enc.ciphertextB64,
        enc.ivB64,
        enc.authTagB64,
        pair.fingerprint,
        now,
      );
    return pair;
  }

  public createMission(input: CompileInput & { budgetUsd?: number; principalId?: string }): MissionSnapshot {
    const actor = input.principalId ?? 'maya.lin@verdis.io';
    this.assertNotRevoked(actor);

    const { spec, specHash } = compileRequirementSpec(input);
    const missionId = `msn-${randomUUID().slice(0, 10)}`;
    const now = new Date().toISOString();
    const budgetUsd =
      typeof input.budgetUsd === 'number' && input.budgetUsd >= 0
        ? Number(input.budgetUsd.toFixed(2))
        : Math.max(1.5, Number((spec.summary.estimatedTotalUsd * 2.5).toFixed(2)));

    this.database.runInTransaction(() => {
      this.database.db
        .prepare(
          `INSERT INTO missions
            (id, title, domain, brief, requirements_json, spec_json, spec_hash, status, budget_usd, spent_usd, budget_breached, seal_json, proof_bundle_json, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, 'DRAFT_UNSEALED', ?, 0, 0, NULL, NULL, ?, ?)`,
        )
        .run(
          missionId,
          spec.productTitle,
          spec.domain,
          input.brief.trim(),
          JSON.stringify(input.requirements),
          JSON.stringify(spec),
          specHash,
          budgetUsd,
          now,
          now,
        );

      const insertFlow = this.database.db.prepare(
        `INSERT INTO flows
          (id, mission_id, code, title, bounded_context, mode, status, depends_on_json, assigned_actor, agent_role, estimated_cost_usd, actual_cost_usd, claim_summary, proof_status, proof_evidence_json, artifact_content, paused_by_human, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, 'PENDING', ?, ?, ?, ?, 0, ?, 'UNVERIFIED', NULL, ?, 0, ?)`,
      );

      for (const f of spec.flows) {
        const scopedFlowId = `${missionId}:${f.id}`;
        const scopedDeps = f.dependsOn.map((d) => `${missionId}:${d}`);
        insertFlow.run(
          scopedFlowId,
          missionId,
          f.code,
          f.title,
          f.boundedContext,
          f.mode,
          JSON.stringify(scopedDeps),
          f.assignedActor,
          f.agentRole,
          f.estimatedCostUsd,
          f.claimSummary,
          f.sampleArtifact,
          now,
        );
      }

      this.emitDelta(missionId, 'PRODUCT_SPEC_COMPILED', null, {
        specHash,
        domain: spec.domain,
        totalFlows: spec.summary.totalFlows,
        directZeroCostFlows: spec.summary.directZeroCostFlows,
        delegatedAgentFlows: spec.summary.delegatedAgentFlows,
        humanOnlyFlows: spec.summary.humanOnlyFlows,
      });
    });

    return this.getMissionSnapshot(missionId);
  }

  public listMissions(): MissionRecord[] {
    const rows = this.database.db
      .prepare(`SELECT * FROM missions ORDER BY created_at DESC`)
      .all() as Array<Record<string, unknown>>;
    return rows.map((r) => this.mapMissionRow(r));
  }

  public getMissionSnapshot(missionId: string): MissionSnapshot {
    const row = this.database.db
      .prepare(`SELECT * FROM missions WHERE id = ?`)
      .get(missionId) as Record<string, unknown> | undefined;
    if (!row) {
      throw new VerdisDomainError(404, 'MISSION_NOT_FOUND', `Mission "${missionId}" not found.`);
    }

    const mission = this.mapMissionRow(row);
    const flowRows = this.database.db
      .prepare(`SELECT * FROM flows WHERE mission_id = ? ORDER BY code ASC`)
      .all(missionId) as Array<Record<string, unknown>>;
    const flows = flowRows.map((r) => this.mapFlowRow(r));

    const decisionRows = this.database.db
      .prepare(`SELECT * FROM human_decisions WHERE mission_id = ? ORDER BY created_at DESC`)
      .all(missionId) as Array<Record<string, unknown>>;
    const decisions = decisionRows.map((r) => this.mapDecisionRow(r));

    const countRow = this.database.db
      .prepare(`SELECT COUNT(*) as cnt FROM telemetry_deltas WHERE mission_id = ?`)
      .get(missionId) as { cnt: number };

    return {
      mission,
      flows,
      decisions,
      webhooks: this.webhooks.listOutbox(missionId),
      telemetryCount: Number(countRow.cnt),
    };
  }

  public getOperatorWorkspace(operatorId: string): {
    operatorId: string;
    flows: Array<MissionFlowRecord & { missionTitle: string; missionStatus: string }>;
    decisions: HumanDecisionRecord[];
    pausedCount: number;
    pendingDecisionsCount: number;
  } {
    const flowRows = this.database.db
      .prepare(
        `SELECT f.*, m.title as mission_title, m.status as mission_status
         FROM flows f
         JOIN missions m ON m.id = f.mission_id
         WHERE f.assigned_actor = ?
         ORDER BY f.updated_at DESC, f.code ASC`,
      )
      .all(operatorId) as Array<Record<string, unknown>>;

    const flows = flowRows.map((r) => ({
      ...this.mapFlowRow(r),
      missionTitle: String(r['mission_title']),
      missionStatus: String(r['mission_status']),
    }));

    const decisionRows = this.database.db
      .prepare(`SELECT * FROM human_decisions WHERE operator_id = ? ORDER BY created_at DESC`)
      .all(operatorId) as Array<Record<string, unknown>>;
    const decisions = decisionRows.map((r) => this.mapDecisionRow(r));

    return {
      operatorId,
      flows,
      decisions,
      pausedCount: flows.filter((f) => f.pausedByHuman).length,
      pendingDecisionsCount: decisions.filter((d) => d.status === 'PENDING').length,
    };
  }

  public sealGateZero(
    missionId: string,
    opts: {
      principalId: string;
      nonce?: string;
      externalSignatureB64?: string;
    },
  ): MissionSnapshot {
    this.assertNotRevoked(opts.principalId);
    const snap = this.getMissionSnapshot(missionId);
    const nonce = opts.nonce ?? `nonce-${randomUUID()}`;
    const canonicalPayload = canonicalJson({
      action: 'GATE_0_SEAL',
      missionId,
      nonce,
      principalId: opts.principalId,
      specHash: snap.mission.specHash,
    });

    const now = new Date().toISOString();

    this.database.runInTransaction(() => {
      // Single-use nonce protection against replay
      const existingNonce = this.database.db
        .prepare(`SELECT nonce FROM used_nonces WHERE nonce = ?`)
        .get(nonce);
      if (existingNonce) {
        throw new VerdisDomainError(409, 'NONCE_REPLAYED', 'Gate 0 signing nonce has already been used.');
      }

      let seal: GateZeroSeal;
      if (opts.externalSignatureB64) {
        const keyRow = this.database.db
          .prepare(`SELECT public_key_pem, key_fingerprint FROM key_vault WHERE principal_id = ?`)
          .get(opts.principalId) as { public_key_pem: string; key_fingerprint: string } | undefined;
        if (!keyRow) {
          throw new VerdisDomainError(
            400,
            'EXTERNAL_KEY_NOT_REGISTERED',
            `No external Ed25519 public key registered for "${opts.principalId}".`,
          );
        }
        const ok = verifyEd25519(canonicalPayload, opts.externalSignatureB64, keyRow.public_key_pem);
        if (!ok) {
          throw new VerdisDomainError(
            400,
            'INVALID_EXTERNAL_SIGNATURE',
            'External Ed25519 signature verification failed for bound nonce + spec_hash.',
          );
        }
        seal = {
          missionId,
          specHash: snap.mission.specHash,
          nonce,
          principalId: opts.principalId,
          keyFingerprint: keyRow.key_fingerprint,
          publicKeyPem: keyRow.public_key_pem,
          signatureB64: opts.externalSignatureB64,
          signedAt: now,
          keySource: 'EXTERNAL_ED25519',
        };
      } else {
        const pair = this.ensureVaultKeypair(opts.principalId);
        const signatureB64 = signEd25519(canonicalPayload, pair.privateKeyPem);
        seal = {
          missionId,
          specHash: snap.mission.specHash,
          nonce,
          principalId: opts.principalId,
          keyFingerprint: pair.fingerprint,
          publicKeyPem: pair.publicKeyPem,
          signatureB64,
          signedAt: now,
          keySource: 'VAULT_MANAGED',
        };
      }

      this.database.db
        .prepare(`INSERT INTO used_nonces (nonce, principal_id, mission_id, used_at) VALUES (?, ?, ?, ?)`)
        .run(nonce, opts.principalId, missionId, now);

      this.database.db
        .prepare(`UPDATE missions SET seal_json = ?, status = 'SEALED_READY', updated_at = ? WHERE id = ?`)
        .run(JSON.stringify(seal), now, missionId);

      this.emitDelta(missionId, 'GATE_ZERO_SEALED', null, {
        principalId: seal.principalId,
        keyFingerprint: seal.keyFingerprint,
        keySource: seal.keySource,
        specHash: seal.specHash,
        nonce: seal.nonce,
      });
    });

    return this.getMissionSnapshot(missionId);
  }

  public injectFlowArtifact(
    missionId: string,
    flowId: string,
    artifactContent: string,
    claimSummary?: string,
    principalId = 'maya.lin@verdis.io',
  ): MissionSnapshot {
    this.assertNotRevoked(principalId);
    const snap = this.getMissionSnapshot(missionId);
    if (snap.mission.seal !== null) {
      throw new VerdisDomainError(
        409,
        'ARTIFACT_LOCKED_AFTER_SEAL',
        'Flow artifacts cannot be mutated after Gate 0 has been cryptographically sealed.',
      );
    }
    const targetFlow = snap.flows.find((f) => f.id === flowId);
    if (!targetFlow) {
      throw new VerdisDomainError(404, 'FLOW_NOT_FOUND', `Flow "${flowId}" not found on mission "${missionId}".`);
    }
    if (targetFlow.status === 'PROVEN') {
      throw new VerdisDomainError(409, 'FLOW_ALREADY_PROVEN', 'Cannot mutate an already proven flow artifact.');
    }
    const now = new Date().toISOString();
    this.database.runInTransaction(() => {
      this.database.db
        .prepare(
          `UPDATE flows SET artifact_content = ?, claim_summary = COALESCE(?, claim_summary), updated_at = ?
           WHERE id = ? AND mission_id = ?`,
        )
        .run(artifactContent, claimSummary ?? null, now, flowId, missionId);
    });
    return this.getMissionSnapshot(missionId);
  }

  public toggleOperatorPause(
    operatorId: string,
    flowId: string,
    paused: boolean,
  ): MissionFlowRecord {
    this.assertNotRevoked(operatorId);
    const now = new Date().toISOString();
    let missionId = '';
    this.database.runInTransaction(() => {
      const row = this.database.db
        .prepare(`SELECT mission_id, assigned_actor, status FROM flows WHERE id = ?`)
        .get(flowId) as { mission_id: string; assigned_actor: string; status: string } | undefined;
      if (!row) {
        throw new VerdisDomainError(404, 'FLOW_NOT_FOUND', `Flow "${flowId}" not found.`);
      }
      if (row.assigned_actor !== operatorId) {
        throw new VerdisDomainError(403, 'FORBIDDEN_ACTOR', 'Operators may only pause or resume their own assigned flows.');
      }
      missionId = row.mission_id;
      const nextStatus = paused ? 'PAUSED' : row.status === 'PAUSED' ? 'PENDING' : row.status;
      this.database.db
        .prepare(`UPDATE flows SET paused_by_human = ?, status = ?, updated_at = ? WHERE id = ?`)
        .run(paused ? 1 : 0, nextStatus, now, flowId);

      this.emitDelta(missionId, paused ? 'OPERATOR_FLOW_PAUSED_ZERO_COST' : 'OPERATOR_FLOW_RESUMED', flowId, {
        operatorId,
        paused,
        costUsd: 0,
      });
    });

    const updated = this.database.db
      .prepare(`SELECT * FROM flows WHERE id = ?`)
      .get(flowId) as Record<string, unknown>;
    return this.mapFlowRow(updated);
  }

  public async executeMission(
    missionId: string,
    opts: { principalId?: string; stepDelayMs?: number } = {},
  ): Promise<MissionSnapshot> {
    const actor = opts.principalId ?? 'maya.lin@verdis.io';
    this.assertNotRevoked(actor);

    const initial = this.getMissionSnapshot(missionId);
    if (!initial.mission.seal) {
      throw new VerdisDomainError(
        409,
        'PRE_SEAL_BLOCKED',
        'Gate 0 is not sealed. Cryptographic Ed25519 seal is mandatory before mission execution.',
      );
    }

    if (this.runningMissions.has(missionId)) {
      throw new VerdisDomainError(
        409,
        'MISSION_ALREADY_RUNNING',
        `Mission "${missionId}" already has an active execution wave in progress.`,
      );
    }

    this.runningMissions.add(missionId);
    try {
      const delayMs = opts.stepDelayMs ?? 40;
      const now = new Date().toISOString();
      this.database.runInTransaction(() => {
        this.database.db
          .prepare(`UPDATE missions SET status = 'RUNNING', updated_at = ? WHERE id = ?`)
          .run(now, missionId);
        this.emitDelta(missionId, 'MISSION_EXECUTION_STARTED', null, {
          principalId: actor,
          budgetUsd: initial.mission.budgetUsd,
          engine: this.verifier.engineName,
        });
      });

      await this.runTopologicalWaves(missionId, delayMs);
      await this.reconcileMissionStatusAndProof(missionId);
      return this.getMissionSnapshot(missionId);
    } finally {
      this.runningMissions.delete(missionId);
    }
  }

  private async runTopologicalWaves(missionId: string, delayMs: number): Promise<void> {
    const initialSnap = this.getMissionSnapshot(missionId);
    const maxWaves = Math.max(1, initialSnap.flows.length + 1);
    for (let wave = 0; wave < maxWaves; wave++) {
      const snap = this.getMissionSnapshot(missionId);
      const statusById = new Map(snap.flows.map((f) => [f.id, f.status]));
      const ready = snap.flows.filter((f) => {
        if (f.status !== 'PENDING' || f.pausedByHuman) return false;
        return f.dependsOn.every((depId) => statusById.get(depId) === 'PROVEN');
      });

      if (ready.length === 0) break;

      await Promise.all(
        ready.map(async (flow) => {
          await this.executeSingleFlow(missionId, flow, delayMs);
        }),
      );
    }
  }

  private async executeSingleFlow(
    missionId: string,
    flow: MissionFlowRecord,
    delayMs: number,
  ): Promise<void> {
    const startedAt = new Date().toISOString();

    if (flow.mode === 'HUMAN_ONLY') {
      const decisionId = `dec-${randomUUID().slice(0, 10)}`;
      this.database.runInTransaction(() => {
        this.database.db
          .prepare(`UPDATE flows SET status = 'AWAITING_HUMAN', updated_at = ? WHERE id = ?`)
          .run(startedAt, flow.id);
        this.database.db
          .prepare(
            `INSERT INTO human_decisions (id, mission_id, flow_id, operator_id, prompt, status, signature_json, decided_at, created_at)
             VALUES (?, ?, ?, ?, ?, 'PENDING', NULL, NULL, ?)`,
          )
          .run(
            decisionId,
            missionId,
            flow.id,
            flow.assignedActor,
            `Sign Ed25519 approval for ${flow.code}: ${flow.title}`,
            startedAt,
          );
        this.emitDelta(missionId, 'HUMAN_DECISION_REQUIRED', flow.id, {
          decisionId,
          flowCode: flow.code,
          operatorId: flow.assignedActor,
        });
      });
      return;
    }

    // Check FinOps budget circuit-breaker before incurring delegated cost
    if (flow.mode === 'DELEGATED') {
      let breached = false;
      this.database.runInTransaction(() => {
        const m = this.database.db
          .prepare(`SELECT budget_usd, spent_usd FROM missions WHERE id = ?`)
          .get(missionId) as { budget_usd: number; spent_usd: number };
        const projected = Number((m.spent_usd + flow.estimatedCostUsd).toFixed(2));
        if (projected > m.budget_usd) {
          breached = true;
          const decisionId = `dec-${randomUUID().slice(0, 10)}`;
          this.database.db
            .prepare(`UPDATE missions SET budget_breached = 1, status = 'ESCALATED', updated_at = ? WHERE id = ?`)
            .run(startedAt, missionId);
          this.database.db
            .prepare(`UPDATE flows SET status = 'BUDGET_HALTED', updated_at = ? WHERE id = ?`)
            .run(startedAt, flow.id);
          this.database.db
            .prepare(
              `INSERT INTO human_decisions (id, mission_id, flow_id, operator_id, prompt, status, signature_json, decided_at, created_at)
               VALUES (?, ?, ?, ?, ?, 'PENDING', NULL, NULL, ?)`,
            )
            .run(
              decisionId,
              missionId,
              flow.id,
              flow.assignedActor,
              `ESCALATE.FINOPS_BUDGET_BREACH on ${flow.code}: projected $${projected.toFixed(2)} exceeds cap $${m.budget_usd.toFixed(2)}.`,
              startedAt,
            );
          this.emitDelta(missionId, 'ESCALATE.FINOPS_BUDGET_BREACH', flow.id, {
            flowCode: flow.code,
            projectedUsd: projected,
            budgetUsd: m.budget_usd,
            decisionId,
          });
        }
      });

      if (breached) {
        await this.webhooks.dispatchMissionEvent(missionId, 'ESCALATE.FINOPS_BUDGET_BREACH', {
          flowCode: flow.code,
          flowId: flow.id,
        });
        return;
      }
    }

    this.database.runInTransaction(() => {
      this.database.db
        .prepare(`UPDATE flows SET status = 'RUNNING', updated_at = ? WHERE id = ?`)
        .run(startedAt, flow.id);
      this.emitDelta(missionId, 'FLOW_STARTED', flow.id, {
        flowCode: flow.code,
        mode: flow.mode,
        agentRole: flow.agentRole,
      });
    });

    if (delayMs > 0) {
      await new Promise((resolve) => setTimeout(resolve, delayMs));
    }

    const evidence = await this.verifier.verifyFlow({
      missionId,
      flowCode: flow.code,
      mode: flow.mode,
      claimSummary: flow.claimSummary,
      artifactContent: flow.artifactContent,
    });

    const finishedAt = new Date().toISOString();
    const incurredCost = flow.mode === 'DIRECT' ? 0 : flow.estimatedCostUsd;
    const nextStatus = evidence.status === 'PROVEN' ? 'PROVEN' : 'POTEMKIN_REJECTED';

    this.database.runInTransaction(() => {
      this.database.db
        .prepare(
          `UPDATE flows
           SET status = ?, actual_cost_usd = ?, proof_status = ?, proof_evidence_json = ?, updated_at = ?
           WHERE id = ?`,
        )
        .run(nextStatus, incurredCost, evidence.status, JSON.stringify(evidence), finishedAt, flow.id);

      if (incurredCost > 0) {
        this.database.db
          .prepare(`UPDATE missions SET spent_usd = ROUND(spent_usd + ?, 2), updated_at = ? WHERE id = ?`)
          .run(incurredCost, finishedAt, missionId);
      }

      this.emitDelta(
        missionId,
        evidence.status === 'PROVEN' ? 'FLOW_PROOF_VERIFIED' : 'FLOW_POTEMKIN_REJECTED',
        flow.id,
        {
          flowCode: flow.code,
          mode: flow.mode,
          costUsd: incurredCost,
          artifactSha256: evidence.artifactSha256,
          findings: evidence.findings,
        },
      );
    });
  }

  public async submitHumanDecision(
    decisionId: string,
    opts: {
      operatorId: string;
      approve: boolean;
      nonce?: string;
    },
  ): Promise<MissionSnapshot> {
    this.assertNotRevoked(opts.operatorId);

    const row = this.database.db
      .prepare(`SELECT * FROM human_decisions WHERE id = ?`)
      .get(decisionId) as Record<string, unknown> | undefined;
    if (!row) {
      throw new VerdisDomainError(404, 'DECISION_NOT_FOUND', `Decision "${decisionId}" not found.`);
    }
    const decision = this.mapDecisionRow(row);
    if (decision.operatorId !== opts.operatorId) {
      throw new VerdisDomainError(403, 'FORBIDDEN_ACTOR', 'Only the assigned human operator can sign this decision.');
    }
    if (decision.status !== 'PENDING') {
      throw new VerdisDomainError(409, 'DECISION_ALREADY_FINALIZED', 'Decision has already been signed.');
    }

    const now = new Date().toISOString();
    const nonce = opts.nonce ?? `dec-nonce-${randomUUID()}`;
    const pair = this.ensureVaultKeypair(opts.operatorId);
    const payloadStr = canonicalJson({
      action: opts.approve ? 'HUMAN_APPROVE' : 'HUMAN_REJECT',
      decisionId,
      flowId: decision.flowId,
      missionId: decision.missionId,
      nonce,
      operatorId: opts.operatorId,
    });
    const payloadHash = `sha256:${sha256Hex(payloadStr)}`;
    const signatureB64 = signEd25519(payloadStr, pair.privateKeyPem);

    const sigObj = {
      principalId: opts.operatorId,
      keyFingerprint: pair.fingerprint,
      publicKeyPem: pair.publicKeyPem,
      nonce,
      payloadHash,
      signatureB64,
      signedAt: now,
    };

    const nextDecisionStatus = opts.approve ? 'APPROVED' : 'REJECTED';
    const nextFlowStatus = opts.approve ? 'PROVEN' : 'REJECTED';

    this.database.runInTransaction(() => {
      this.database.db
        .prepare(
          `UPDATE human_decisions SET status = ?, signature_json = ?, decided_at = ? WHERE id = ?`,
        )
        .run(nextDecisionStatus, JSON.stringify(sigObj), now, decisionId);

      this.database.db
        .prepare(
          `UPDATE flows
           SET status = ?, proof_status = ?, proof_evidence_json = ?, updated_at = ?
           WHERE id = ?`,
        )
        .run(
          nextFlowStatus,
          opts.approve ? 'PROVEN' : 'POTEMKIN_REJECTED',
          JSON.stringify({
            engine: 'BUILTIN_SANDBOX',
            status: opts.approve ? 'PROVEN' : 'POTEMKIN_REJECTED',
            artifactSha256: payloadHash,
            findings: opts.approve ? [] : ['HUMAN_AUTHORITY_REJECTED'],
            checkedAt: now,
            durationMs: 1,
          }),
          now,
          decision.flowId,
        );

      this.emitDelta(decision.missionId, 'HUMAN_DECISION_SIGNED', decision.flowId, {
        decisionId,
        operatorId: opts.operatorId,
        status: nextDecisionStatus,
        keyFingerprint: pair.fingerprint,
        payloadHash,
      });
    });

    await this.webhooks.dispatchMissionEvent(decision.missionId, 'HUMAN_DECISION_SIGNED', {
      decisionId,
      flowId: decision.flowId,
      operatorId: opts.operatorId,
      status: nextDecisionStatus,
      payloadHash,
    });

    // Automatically resume any downstream flows unblocked by this human approval
    if (opts.approve && !this.runningMissions.has(decision.missionId)) {
      this.runningMissions.add(decision.missionId);
      try {
        await this.runTopologicalWaves(decision.missionId, 0);
      } finally {
        this.runningMissions.delete(decision.missionId);
      }
    }

    await this.reconcileMissionStatusAndProof(decision.missionId);
    return this.getMissionSnapshot(decision.missionId);
  }

  private async reconcileMissionStatusAndProof(missionId: string): Promise<void> {
    const snap = this.getMissionSnapshot(missionId);
    const allDone = snap.flows.every((f) => f.status === 'PROVEN');
    const hasEscalation = snap.flows.some(
      (f) => f.status === 'AWAITING_HUMAN' || f.status === 'BUDGET_HALTED' || f.status === 'POTEMKIN_REJECTED',
    );
    const now = new Date().toISOString();

    if (allDone && snap.mission.seal) {
      const bundle = this.assembleProofBundle(snap);
      this.database.runInTransaction(() => {
        this.database.db
          .prepare(`UPDATE missions SET status = 'COMPLETED', proof_bundle_json = ?, updated_at = ? WHERE id = ?`)
          .run(JSON.stringify(bundle), now, missionId);
        this.emitDelta(missionId, 'PROOF_BUNDLE_SEALED', null, {
          payloadSha256: bundle.payloadSha256,
          keyFingerprint: bundle.signature.keyFingerprint,
        });
      });
      await this.webhooks.dispatchMissionEvent(missionId, 'PROOF_BUNDLE_SEALED', {
        payloadSha256: bundle.payloadSha256,
      });
    } else if (hasEscalation) {
      this.database.runInTransaction(() => {
        this.database.db
          .prepare(`UPDATE missions SET status = 'ESCALATED', updated_at = ? WHERE id = ?`)
          .run(now, missionId);
      });
    }
  }

  private assembleProofBundle(snap: MissionSnapshot): ProofBundle {
    const assembledAt = new Date().toISOString();
    const corePayload = {
      bundleVersion: 'verdis.proof.v1' as const,
      missionId: snap.mission.id,
      productTitle: snap.mission.title,
      specHash: snap.mission.specHash,
      gateZeroSeal: snap.mission.seal!,
      flows: snap.flows.map((f) => ({
        code: f.code,
        mode: f.mode,
        status: f.status,
        claimSummary: f.claimSummary,
        proofStatus: f.proofStatus,
        artifactSha256: f.proofEvidence?.artifactSha256 ?? null,
        actualCostUsd: f.actualCostUsd,
      })),
      finops: {
        budgetUsd: snap.mission.budgetUsd,
        spentUsd: snap.mission.spentUsd,
        budgetBreached: snap.mission.budgetBreached,
      },
      decisions: snap.decisions.map((d) => ({
        id: d.id,
        flowId: d.flowId,
        operatorId: d.operatorId,
        status: d.status,
        signatureHash: d.signature?.payloadHash ?? null,
      })),
      assembledAt,
    };

    const canonical = canonicalJson(corePayload);
    const payloadSha256 = `sha256:${sha256Hex(canonical)}`;
    const pair = this.ensureVaultKeypair('verdis-proof-vault@verdis.io');
    const signatureB64 = signEd25519(canonical, pair.privateKeyPem);

    return {
      ...corePayload,
      payloadSha256,
      signature: {
        algorithm: 'Ed25519',
        keyFingerprint: pair.fingerprint,
        publicKeyPem: pair.publicKeyPem,
        signatureB64,
      },
    };
  }

  /**
   * Cryptographic verification of a ProofBundle:
   * 1. Verifies canonical SHA-256 digest of payload
   * 2. Pins trust against registered Proof Vault issuer public key (rejecting forged self-signed bundles)
   * 3. Verifies Ed25519 signature of the bundle AND the inner Gate 0 seal against specHash + missionId + nonce
   */
  public verifyProofBundleOffline(
    bundle: ProofBundle,
    trustedIssuerPublicKeyPem?: string,
  ): {
    valid: boolean;
    computedSha256: string;
    expectedSha256: string;
    signatureValid: boolean;
    gateZeroSealValid: boolean;
    issuerTrusted: boolean;
    reason: string;
  } {
    const corePayload = {
      bundleVersion: bundle.bundleVersion,
      missionId: bundle.missionId,
      productTitle: bundle.productTitle,
      specHash: bundle.specHash,
      gateZeroSeal: bundle.gateZeroSeal,
      flows: bundle.flows,
      finops: bundle.finops,
      decisions: bundle.decisions,
      assembledAt: bundle.assembledAt,
    };
    const canonical = canonicalJson(corePayload);
    const computedSha256 = `sha256:${sha256Hex(canonical)}`;
    const digestMatches = computedSha256 === bundle.payloadSha256;

    // Pin trust anchor: explicit override OR registered vault root key in SQLite (fail-closed if neither exists)
    const vaultKeyRow = this.database.db
      .prepare(`SELECT public_key_pem FROM key_vault WHERE principal_id = 'verdis-proof-vault@verdis.io'`)
      .get() as { public_key_pem: string } | undefined;
    const pinnedPublicKey = trustedIssuerPublicKeyPem ?? vaultKeyRow?.public_key_pem;
    const bundlePublicKey = bundle.signature?.publicKeyPem ?? '';
    const issuerTrusted = Boolean(pinnedPublicKey && bundlePublicKey === pinnedPublicKey);

    const signatureValid =
      issuerTrusted &&
      verifyEd25519(canonical, bundle.signature?.signatureB64 ?? '', pinnedPublicKey!);

    // Also cryptographically verify inner Gate 0 seal bound to missionId + specHash + nonce
    const gate0Canonical = canonicalJson({
      action: 'GATE_0_SEAL',
      missionId: bundle.missionId,
      nonce: bundle.gateZeroSeal.nonce,
      principalId: bundle.gateZeroSeal.principalId,
      specHash: bundle.specHash,
    });
    const gateZeroSealValid =
      bundle.gateZeroSeal.missionId === bundle.missionId &&
      bundle.gateZeroSeal.specHash === bundle.specHash &&
      verifyEd25519(gate0Canonical, bundle.gateZeroSeal.signatureB64, bundle.gateZeroSeal.publicKeyPem);

    if (digestMatches && issuerTrusted && signatureValid && gateZeroSealValid) {
      return {
        valid: true,
        computedSha256,
        expectedSha256: bundle.payloadSha256,
        signatureValid: true,
        gateZeroSealValid: true,
        issuerTrusted: true,
        reason: 'CRYPTOGRAPHICALLY_VALID_OFFLINE',
      };
    }

    const reason = !digestMatches
      ? 'TAMPER_DETECTED_DIGEST_MISMATCH'
      : !issuerTrusted
        ? 'UNTRUSTED_ISSUER_KEY'
        : !gateZeroSealValid
          ? 'TAMPER_DETECTED_GATE0_SEAL_INVALID'
          : 'TAMPER_DETECTED_SIGNATURE_INVALID';

    return {
      valid: false,
      computedSha256,
      expectedSha256: bundle.payloadSha256,
      signatureValid,
      gateZeroSealValid,
      issuerTrusted,
      reason,
    };
  }

  private mapMissionRow(r: Record<string, unknown>): MissionRecord {
    return {
      id: String(r['id']),
      title: String(r['title']),
      domain: String(r['domain']),
      brief: String(r['brief']),
      requirements: JSON.parse(String(r['requirements_json'])) as string[],
      spec: JSON.parse(String(r['spec_json'])) as MissionRecord['spec'],
      specHash: String(r['spec_hash']),
      status: r['status'] as MissionRecord['status'],
      budgetUsd: Number(r['budget_usd']),
      spentUsd: Number(r['spent_usd']),
      budgetBreached: Number(r['budget_breached']) === 1,
      seal: r['seal_json'] ? (JSON.parse(String(r['seal_json'])) as GateZeroSeal) : null,
      proofBundle: r['proof_bundle_json']
        ? (JSON.parse(String(r['proof_bundle_json'])) as ProofBundle)
        : null,
      createdAt: String(r['created_at']),
      updatedAt: String(r['updated_at']),
    };
  }

  private mapFlowRow(r: Record<string, unknown>): MissionFlowRecord {
    return {
      id: String(r['id']),
      missionId: String(r['mission_id']),
      code: String(r['code']),
      title: String(r['title']),
      boundedContext: String(r['bounded_context']),
      mode: r['mode'] as MissionFlowRecord['mode'],
      status: r['status'] as MissionFlowRecord['status'],
      dependsOn: JSON.parse(String(r['depends_on_json'])) as string[],
      assignedActor: String(r['assigned_actor']),
      agentRole: String(r['agent_role']),
      estimatedCostUsd: Number(r['estimated_cost_usd']),
      actualCostUsd: Number(r['actual_cost_usd']),
      claimSummary: String(r['claim_summary']),
      proofStatus: r['proof_status'] as MissionFlowRecord['proofStatus'],
      proofEvidence: r['proof_evidence_json']
        ? (JSON.parse(String(r['proof_evidence_json'])) as MissionFlowRecord['proofEvidence'])
        : null,
      artifactContent: String(r['artifact_content']),
      pausedByHuman: Number(r['paused_by_human']) === 1,
      updatedAt: String(r['updated_at']),
    };
  }

  private mapDecisionRow(r: Record<string, unknown>): HumanDecisionRecord {
    return {
      id: String(r['id']),
      missionId: String(r['mission_id']),
      flowId: String(r['flow_id']),
      operatorId: String(r['operator_id']),
      prompt: String(r['prompt']),
      status: r['status'] as HumanDecisionRecord['status'],
      signature: r['signature_json']
        ? (JSON.parse(String(r['signature_json'])) as HumanDecisionRecord['signature'])
        : null,
      decidedAt: r['decided_at'] === null ? null : String(r['decided_at']),
      createdAt: String(r['created_at']),
    };
  }
}
