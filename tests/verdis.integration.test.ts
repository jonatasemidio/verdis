import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { buildApp } from '../src/server/app.js';
import { canonicalJson, generateEd25519Keypair, signEd25519 } from '../src/server/crypto.js';
import { buildSanitizedChildEnv } from '../src/server/verification-port.js';
import type { MissionSnapshot, ProofBundle } from '../src/shared/types.js';

const tempDirs: string[] = [];

function makeTempDb(): string {
  const dir = mkdtempSync(join(tmpdir(), 'verdis-test-'));
  tempDirs.push(dir);
  return join(dir, 'verdis.db');
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    rmSync(dir, { recursive: true, force: true });
  }
});

describe('Verdis End-to-End Deterministic Mission Control', () => {
  it('compiles non-payment domain, enforces Pre-Seal 409, runs parallel + HITL, delivers real HTTP 200 webhook, and detects 1-byte tamper', async () => {
    const dbPath = makeTempDb();
    const receivedWebhooks: Array<{ headers: IncomingMessage['headers']; body: string }> = [];

    const receiver = createServer((req: IncomingMessage, res: ServerResponse) => {
      if (req.url === '/redirect') {
        res.writeHead(302, { location: 'http://169.254.169.254/latest/meta-data/' });
        res.end();
        return;
      }
      let chunks = '';
      req.on('data', (c: Buffer) => {
        chunks += c.toString('utf8');
      });
      req.on('end', () => {
        receivedWebhooks.push({ headers: req.headers, body: chunks });
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
      });
    });

    await new Promise<void>((resolve) => receiver.listen(0, '127.0.0.1', resolve));
    const addr = receiver.address();
    const port = typeof addr === 'object' && addr ? addr.port : 0;

    const { app } = await buildApp({
      dbPath,
      masterKey: 'test-master-secret-key-2027',
      allowLoopbackWebhooksForTests: true,
    });

    try {
      // 1. Dynamic non-payment requirement compilation (Healthcare Cold-Chain Logistics)
      const createRes = await app.inject({
        method: 'POST',
        url: '/api/missions',
        payload: {
          title: 'Cold-Chain Vaccine Dispatch',
          brief: 'Monitor regional vaccine freezers and dispatch replacement cold-boxes with clinical QA approval.',
          requirements: [
            'Validate OpenAPI schema and sensor checksum contracts',
            'Compute cold-chain clinic routing under thermal constraints',
            'Require clinical compliance sign-off before releasing batch',
          ],
          budgetUsd: 2.5,
          principalId: 'maya.lin@verdis.io',
        },
      });
      expect(createRes.statusCode).toBe(201);
      const created = createRes.json<MissionSnapshot>();
      expect(created.mission.domain).toBe('Healthcare Operations');
      expect(created.mission.spec.schemaVersion).toBe('spec.dag.v2');
      expect(created.mission.spec.summary.directZeroCostFlows).toBeGreaterThanOrEqual(1);
      expect(created.mission.spec.summary.delegatedAgentFlows).toBeGreaterThanOrEqual(1);
      expect(created.mission.spec.summary.humanOnlyFlows).toBeGreaterThanOrEqual(1);

      const missionId = created.mission.id;

      // 2. Pre-Seal 409 guard
      const preSealRes = await app.inject({
        method: 'POST',
        url: `/api/missions/${missionId}/execute`,
        payload: { principalId: 'maya.lin@verdis.io', stepDelayMs: 0 },
      });
      expect(preSealRes.statusCode).toBe(409);
      expect(preSealRes.json<{ error: string }>().error).toBe('PRE_SEAL_BLOCKED');

      // 3. SSRF guard blocks metadata, RFC 1918, and internal hostnames
      for (const badUrl of [
        'http://169.254.169.254/latest/meta-data/',
        'http://10.0.0.5/internal-hook',
        'http://192.168.1.10/hook',
        'http://metadata.google.internal/computeMetadata/v1/',
      ]) {
        const ssrfRes = await app.inject({
          method: 'POST',
          url: `/api/missions/${missionId}/webhooks`,
          payload: { targetUrl: badUrl },
        });
        expect(ssrfRes.statusCode).toBe(400);
        expect(ssrfRes.json<{ error: string }>().error).toBe('SSRF_BLOCKED');
      }

      // Register valid local test webhook + redirect trap
      const regOk = await app.inject({
        method: 'POST',
        url: `/api/missions/${missionId}/webhooks`,
        payload: { targetUrl: `http://127.0.0.1:${port}/hook` },
      });
      expect(regOk.statusCode).toBe(201);

      const regRedirect = await app.inject({
        method: 'POST',
        url: `/api/missions/${missionId}/webhooks`,
        payload: { targetUrl: `http://127.0.0.1:${port}/redirect` },
      });
      expect(regRedirect.statusCode).toBe(201);

      // 4. External Ed25519 public key registration & Gate 0 sealing bound to nonce + spec_hash
      const extPair = generateEd25519Keypair();
      const regKeyRes = await app.inject({
        method: 'POST',
        url: '/api/principals/keys',
        payload: {
          principalId: 'ext-signer@verdis.io',
          publicKeyPem: extPair.publicKeyPem,
        },
      });
      expect(regKeyRes.statusCode).toBe(201);

      const nonce = 'nonce-ext-seal-001';
      const sealPayload = canonicalJson({
        action: 'GATE_0_SEAL',
        missionId,
        nonce,
        principalId: 'ext-signer@verdis.io',
        specHash: created.mission.specHash,
      });
      const extSig = signEd25519(sealPayload, extPair.privateKeyPem);

      const sealRes = await app.inject({
        method: 'POST',
        url: `/api/missions/${missionId}/seal`,
        payload: {
          principalId: 'ext-signer@verdis.io',
          nonce,
          externalSignatureB64: extSig,
        },
      });
      expect(sealRes.statusCode).toBe(200);
      expect(sealRes.json<MissionSnapshot>().mission.seal?.keySource).toBe('EXTERNAL_ED25519');

      // Nonce replay must be rejected (409 NONCE_REPLAYED)
      const replayRes = await app.inject({
        method: 'POST',
        url: `/api/missions/${missionId}/seal`,
        payload: {
          principalId: 'ext-signer@verdis.io',
          nonce,
          externalSignatureB64: extSig,
        },
      });
      expect(replayRes.statusCode).toBe(409);

      // 5. Execute parallel flows -> pauses at HUMAN_ONLY gate
      const execRes = await app.inject({
        method: 'POST',
        url: `/api/missions/${missionId}/execute`,
        payload: { principalId: 'maya.lin@verdis.io', stepDelayMs: 5 },
      });
      expect(execRes.statusCode).toBe(200);
      const afterExec = execRes.json<MissionSnapshot>();
      const pendingDecision = afterExec.decisions.find((d) => d.status === 'PENDING');
      expect(pendingDecision).toBeDefined();

      // 6. Sign HITL decision in My Missions -> delivers HTTP 200 webhook & seals Proof Vault
      const signRes = await app.inject({
        method: 'POST',
        url: `/api/decisions/${pendingDecision!.id}/sign`,
        payload: {
          operatorId: pendingDecision!.operatorId,
          approve: true,
        },
      });
      expect(signRes.statusCode).toBe(200);
      const completed = signRes.json<MissionSnapshot>();
      expect(completed.mission.status).toBe('COMPLETED');
      expect(completed.mission.proofBundle).not.toBeNull();

      // Verify real HTTP 200 webhook delivered AND 302 redirect was rejected (redirect: 'error')
      expect(receivedWebhooks.length).toBeGreaterThanOrEqual(1);
      expect(completed.webhooks.some((w) => w.status === 'DELIVERED' && w.httpStatus === 200)).toBe(true);
      expect(completed.webhooks.some((w) => w.targetUrl.endsWith('/redirect') && w.status === 'DEAD_LETTER')).toBe(
        true,
      );

      // 7. Offline Proof Vault verification & 1-byte tamper test
      const validVerify = await app.inject({
        method: 'POST',
        url: '/api/proofs/verify',
        payload: completed.mission.proofBundle!,
      });
      expect(validVerify.statusCode).toBe(200);
      expect(validVerify.json<{ valid: boolean }>().valid).toBe(true);

      const tampered = JSON.parse(JSON.stringify(completed.mission.proofBundle!)) as ProofBundle;
      tampered.productTitle = `X${tampered.productTitle.slice(1)}`;
      const tamperVerify = await app.inject({
        method: 'POST',
        url: '/api/proofs/verify',
        payload: tampered,
      });
      expect(tamperVerify.statusCode).toBe(200);
      const tamperBody = tamperVerify.json<{ valid: boolean; reason: string }>();
      expect(tamperBody.valid).toBe(false);
      expect(tamperBody.reason).toBe('TAMPER_DETECTED_DIGEST_MISMATCH');
    } finally {
      await app.close();
      await new Promise<void>((resolve) => receiver.close(() => resolve()));
    }
  });

  it('survives full server restart via SQLite WAL including SCIM 403 revocation, detects Potemkin stubs, and trips FinOps circuit-breaker', async () => {
    const dbPath = makeTempDb();
    const masterKey = 'restart-stable-master-key-2027';

    // Boot #1
    const boot1 = await buildApp({ dbPath, masterKey });
    let missionId = '';
    try {
      // Create mission with tight FinOps budget ($0.05) to trigger circuit-breaker
      const createRes = await boot1.app.inject({
        method: 'POST',
        url: '/api/missions',
        payload: {
          title: 'Grid Substation Telemetry',
          brief: 'Monitor smart-meter voltage harmonics and isolate substation faults.',
          requirements: [
            'Validate substation telemetry schema contracts',
            'Analyze harmonic drift and isolate faulty feeders',
            'Detect Potemkin stubbed anomaly handlers',
          ],
          budgetUsd: 0.05,
        },
      });
      expect(createRes.statusCode).toBe(201);
      const snap = createRes.json<MissionSnapshot>();
      missionId = snap.mission.id;

      // Seal Gate 0
      const sealRes = await boot1.app.inject({
        method: 'POST',
        url: `/api/missions/${missionId}/seal`,
        payload: { principalId: 'maya.lin@verdis.io' },
      });
      expect(sealRes.statusCode).toBe(200);

      // Execute -> trips ESCALATE.FINOPS_BUDGET_BREACH on delegated flows
      const execRes = await boot1.app.inject({
        method: 'POST',
        url: `/api/missions/${missionId}/execute`,
        payload: { principalId: 'maya.lin@verdis.io', stepDelayMs: 0 },
      });
      expect(execRes.statusCode).toBe(200);
      const breached = execRes.json<MissionSnapshot>();
      expect(breached.mission.budgetBreached).toBe(true);
      expect(breached.flows.some((f) => f.status === 'BUDGET_HALTED')).toBe(true);

      // SCIM revoke principal
      const revokeRes = await boot1.app.inject({
        method: 'POST',
        url: '/api/scim/revoke',
        payload: {
          principalId: 'revoked.user@verdis.io',
          reason: 'Employee terminated in IdP',
        },
      });
      expect(revokeRes.statusCode).toBe(200);
    } finally {
      await boot1.app.close();
    }

    // Boot #2 (Full server restart against same SQLite WAL file)
    const boot2 = await buildApp({ dbPath, masterKey });
    try {
      // Rehydrated mission still present
      const getRes = await boot2.app.inject({
        method: 'GET',
        url: `/api/missions/${missionId}`,
      });
      expect(getRes.statusCode).toBe(200);
      expect(getRes.json<MissionSnapshot>().mission.budgetBreached).toBe(true);

      // SCIM revocation survived restart -> 403 PRINCIPAL_REVOKED
      const blockedRes = await boot2.app.inject({
        method: 'POST',
        url: '/api/missions',
        payload: {
          title: 'Unauthorized Attempt',
          brief: 'Should be blocked by SCIM revocation.',
          requirements: ['Validate schema'],
          principalId: 'revoked.user@verdis.io',
        },
      });
      expect(blockedRes.statusCode).toBe(403);
      expect(blockedRes.json<{ error: string }>().error).toBe('PRINCIPAL_REVOKED');

      // Anti-Potemkin detection on stubbed artifact
      const m2Res = await boot2.app.inject({
        method: 'POST',
        url: '/api/missions',
        payload: {
          title: 'Potemkin Detection Proof',
          brief: 'Verify stubbed agent claims are rejected.',
          requirements: [
            'Validate contract schema',
            'Implement anomaly detector engine',
          ],
          budgetUsd: 5.0,
        },
      });
      const m2 = m2Res.json<MissionSnapshot>();
      const delegated = m2.flows.find((f) => f.mode === 'DELEGATED')!;

      await boot2.app.inject({
        method: 'POST',
        url: `/api/missions/${m2.mission.id}/flows/${delegated.id}/artifact`,
        payload: {
          artifactContent: '// TODO: not implemented stub placeholder',
          claimSummary: '100% implemented and all tests passing',
        },
      });
      await boot2.app.inject({
        method: 'POST',
        url: `/api/missions/${m2.mission.id}/seal`,
        payload: { principalId: 'maya.lin@verdis.io' },
      });
      const runM2 = await boot2.app.inject({
        method: 'POST',
        url: `/api/missions/${m2.mission.id}/execute`,
        payload: { principalId: 'maya.lin@verdis.io', stepDelayMs: 0 },
      });
      const afterM2 = runM2.json<MissionSnapshot>();
      const auditedFlow = afterM2.flows.find((f) => f.id === delegated.id)!;
      expect(auditedFlow.status).toBe('POTEMKIN_REJECTED');
      expect(auditedFlow.proofStatus).toBe('POTEMKIN_REJECTED');
      expect(auditedFlow.proofEvidence?.findings.length).toBeGreaterThan(0);

      // Verify CWE-526 child environment sanitization strips secrets
      process.env['VERDIS_MASTER_KEY'] = 'super-secret-must-not-leak';
      const sanitized = buildSanitizedChildEnv();
      expect(sanitized['VERDIS_MASTER_KEY']).toBeUndefined();
      delete process.env['VERDIS_MASTER_KEY'];
    } finally {
      await boot2.app.close();
    }
  });
});
