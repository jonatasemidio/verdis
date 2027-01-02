import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { buildApp } from '../src/server/app.js';
import { compileRequirementSpec } from '../src/server/compiler.js';
import { canonicalJson, generateEd25519Keypair, KeyEncryptionService, sha256Hex, signEd25519 } from '../src/server/crypto.js';
import { ExternalCliVerificationEngine } from '../src/server/verification-port.js';
import type { MissionSnapshot, ProofBundle } from '../src/shared/types.js';

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), 'verdis-hardening-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe('Verdis Security, Determinism & Operational Hardening', () => {
  it('produces identical deterministic specHash and flow IDs for identical requirements', () => {
    const input = {
      title: 'Substation Fault Isolation',
      brief: 'Detect harmonic anomalies and isolate substation feeders safely.',
      requirements: [
        'Validate telemetry schema contracts',
        'Isolate faulty feeder automatically',
        'Require operator compliance sign-off',
      ],
    };
    const first = compileRequirementSpec(input);
    const second = compileRequirementSpec(input);
    expect(first.specHash).toBe(second.specHash);
    expect(first.spec.flows.map((f) => f.id)).toEqual(second.spec.flows.map((f) => f.id));
  });

  it('fails fast in NODE_ENV=production when VERDIS_MASTER_KEY is unset or too short', () => {
    const prevEnv = process.env['NODE_ENV'];
    const prevKey = process.env['VERDIS_MASTER_KEY'];
    try {
      process.env['NODE_ENV'] = 'production';
      delete process.env['VERDIS_MASTER_KEY'];
      expect(() => new KeyEncryptionService()).toThrow(/VERDIS_MASTER_KEY is mandatory/);
      expect(() => new KeyEncryptionService('too-short')).toThrow(/at least 32 characters/);
      expect(() => new KeyEncryptionService('a'.repeat(32))).not.toThrow();
    } finally {
      if (prevEnv === undefined) delete process.env['NODE_ENV'];
      else process.env['NODE_ENV'] = prevEnv;
      if (prevKey === undefined) delete process.env['VERDIS_MASTER_KEY'];
      else process.env['VERDIS_MASTER_KEY'] = prevKey;
    }
  });

  it('executes ExternalCliVerificationEngine over stdin with CWE-526 sanitized child env', async () => {
    const dir = makeTempDir();
    const binPath = join(dir, 'mock-verifier.mjs');
    writeFileSync(
      binPath,
      [
        '#!/usr/bin/env node',
        'let raw = "";',
        'process.stdin.on("data", (c) => { raw += c.toString("utf8"); });',
        'process.stdin.on("end", () => {',
        '  const req = JSON.parse(raw);',
        '  const leakedSecret = Boolean(process.env.VERDIS_MASTER_KEY);',
        '  const ok = req.protocolVersion === "verdis.verifier.v1" && !leakedSecret;',
        '  process.stdout.write(JSON.stringify({ status: ok ? "PROVEN" : "POTEMKIN_REJECTED", findings: leakedSecret ? ["SECRET_LEAKED"] : [] }));',
        '});',
      ].join('\n'),
      'utf8',
    );
    chmodSync(binPath, 0o755);

    process.env['VERDIS_MASTER_KEY'] = 'top-secret-key-must-never-reach-child-0123456789';
    try {
      const engine = new ExternalCliVerificationEngine(binPath, 5000);
      const result = await engine.verifyFlow({
        missionId: 'msn-ext-1',
        flowCode: 'FLW-01',
        mode: 'DIRECT',
        claimSummary: 'Schema verified',
        artifactContent: 'export const ok = true; // substantive contract artifact',
      });
      expect(result.engine).toBe('EXTERNAL_CLI');
      expect(result.status).toBe('PROVEN');
      expect(result.findings).toEqual([]);
    } finally {
      delete process.env['VERDIS_MASTER_KEY'];
    }
  });

  it('enforces Bearer AuthN, Admin RBAC, bounded rate limiting per X-Forwarded-For, and /metrics', async () => {
    const dbPath = join(makeTempDir(), 'verdis.db');
    const { app } = await buildApp({
      dbPath,
      masterKey: 'test-master-secret-key-long-enough-2027',
      apiToken: 'api-secret-token',
      adminToken: 'admin-secret-token',
      rateLimitMax: 4,
    });

    try {
      // Unauthenticated mutation -> 401
      const unauth = await app.inject({
        method: 'POST',
        url: '/api/missions',
        payload: { title: 'Test', brief: 'Brief text here', requirements: ['Validate schema'] },
      });
      expect(unauth.statusCode).toBe(401);

      // Non-admin token on SCIM -> 403 ADMIN_REQUIRED
      const nonAdmin = await app.inject({
        method: 'POST',
        url: '/api/scim/revoke',
        headers: { authorization: 'Bearer api-secret-token' },
        payload: { principalId: 'x@verdis.io', reason: 'test' },
      });
      expect(nonAdmin.statusCode).toBe(403);

      // Admin token on /metrics -> 200 Prometheus text
      const metricsRes = await app.inject({
        method: 'GET',
        url: '/metrics',
        headers: { authorization: 'Bearer admin-secret-token' },
      });
      expect(metricsRes.statusCode).toBe(200);
      expect(metricsRes.body).toContain('verdis_missions_total');

      // Rate limit triggers 429 on 5th call from same X-Forwarded-For, while a different IP succeeds
      for (let i = 0; i < 4; i++) {
        const ok = await app.inject({
          method: 'GET',
          url: '/api/missions',
          headers: {
            authorization: 'Bearer api-secret-token',
            'x-forwarded-for': '203.0.113.10',
          },
        });
        expect(ok.statusCode).toBe(200);
      }
      const limited = await app.inject({
        method: 'GET',
        url: '/api/missions',
        headers: {
          authorization: 'Bearer api-secret-token',
          'x-forwarded-for': '203.0.113.10',
        },
      });
      expect(limited.statusCode).toBe(429);

      const otherIp = await app.inject({
        method: 'GET',
        url: '/api/missions',
        headers: {
          authorization: 'Bearer api-secret-token',
          'x-forwarded-for': '203.0.113.99',
        },
      });
      expect(otherIp.statusCode).toBe(200);
    } finally {
      await app.close();
    }
  });

  it('prevents external key overwrite (409), post-seal artifact tampering (409), operator cross-pause (403), and forged-issuer proof bundles', async () => {
    const dbPath = join(makeTempDir(), 'verdis.db');
    const { app } = await buildApp({
      dbPath,
      masterKey: 'test-master-secret-key-long-enough-2027',
    });

    try {
      const created = (
        await app.inject({
          method: 'POST',
          url: '/api/missions',
          payload: {
            title: 'Vault Integrity Mission',
            brief: 'Verify strict key ownership, operator isolation, and trusted-root proofs.',
            requirements: [
              'Validate schema contract',
              'Compute fleet route schedule',
              'Require safety compliance sign-off',
            ],
          },
        })
      ).json<MissionSnapshot>();

      // Register external key for external.op@verdis.io -> vault-managed seal without externalSignatureB64 must fail 409
      const extPair = generateEd25519Keypair();
      await app.inject({
        method: 'POST',
        url: '/api/principals/keys',
        payload: { principalId: 'external.op@verdis.io', publicKeyPem: extPair.publicKeyPem },
      });
      const overwriteAttempt = await app.inject({
        method: 'POST',
        url: `/api/missions/${created.mission.id}/seal`,
        payload: { principalId: 'external.op@verdis.io' },
      });
      expect(overwriteAttempt.statusCode).toBe(409);
      expect(overwriteAttempt.json<{ error: string }>().error).toBe('EXTERNAL_KEY_REQUIRED');

      // Operator $0 proactive pause & cross-operator 403 isolation
      const flow0 = created.flows[0]!;
      const crossPause = await app.inject({
        method: 'POST',
        url: `/api/flows/${flow0.id}/pause`,
        payload: { operatorId: 'intruder@verdis.io', paused: true },
      });
      expect(crossPause.statusCode).toBe(403);

      const ownPause = await app.inject({
        method: 'POST',
        url: `/api/flows/${flow0.id}/pause`,
        payload: { operatorId: flow0.assignedActor, paused: true },
      });
      expect(ownPause.statusCode).toBe(200);
      expect(ownPause.json<{ pausedByHuman: boolean }>().pausedByHuman).toBe(true);

      // Resume flow0, seal Gate 0, then verify post-seal artifact injection is blocked (409)
      await app.inject({
        method: 'POST',
        url: `/api/flows/${flow0.id}/pause`,
        payload: { operatorId: flow0.assignedActor, paused: false },
      });
      await app.inject({
        method: 'POST',
        url: `/api/missions/${created.mission.id}/seal`,
        payload: { principalId: 'maya.lin@verdis.io' },
      });
      const postSealTamper = await app.inject({
        method: 'POST',
        url: `/api/missions/${created.mission.id}/flows/${flow0.id}/artifact`,
        payload: { artifactContent: 'export const tampered = true;' },
      });
      expect(postSealTamper.statusCode).toBe(409);
      expect(postSealTamper.json<{ error: string }>().error).toBe('ARTIFACT_LOCKED_AFTER_SEAL');

      // Complete mission to obtain a real ProofBundle, then attempt a forged-keypair self-signed bundle
      const execSnap = (
        await app.inject({
          method: 'POST',
          url: `/api/missions/${created.mission.id}/execute`,
          payload: { principalId: 'maya.lin@verdis.io', stepDelayMs: 0 },
        })
      ).json<MissionSnapshot>();
      const dec = execSnap.decisions[0]!;
      const doneSnap = (
        await app.inject({
          method: 'POST',
          url: `/api/decisions/${dec.id}/sign`,
          payload: { operatorId: dec.operatorId, approve: true },
        })
      ).json<MissionSnapshot>();

      // Malformed proof payload -> 400 VALIDATION_ERROR
      const badProof = await app.inject({
        method: 'POST',
        url: '/api/proofs/verify',
        payload: { invalid: true },
      });
      expect(badProof.statusCode).toBe(400);

      // Forged self-signed bundle using attacker keypair -> UNTRUSTED_ISSUER_KEY
      const attacker = generateEd25519Keypair();
      const forged = JSON.parse(JSON.stringify(doneSnap.mission.proofBundle!)) as ProofBundle;
      forged.productTitle = 'Forged Mission Title';
      const core = {
        bundleVersion: forged.bundleVersion,
        missionId: forged.missionId,
        productTitle: forged.productTitle,
        specHash: forged.specHash,
        gateZeroSeal: forged.gateZeroSeal,
        flows: forged.flows,
        finops: forged.finops,
        decisions: forged.decisions,
        assembledAt: forged.assembledAt,
      };
      const canonical = canonicalJson(core);
      forged.payloadSha256 = `sha256:${sha256Hex(canonical)}`;
      forged.signature = {
        algorithm: 'Ed25519',
        keyFingerprint: attacker.fingerprint,
        publicKeyPem: attacker.publicKeyPem,
        signatureB64: signEd25519(canonical, attacker.privateKeyPem),
      };

      const forgedRes = await app.inject({
        method: 'POST',
        url: '/api/proofs/verify',
        payload: forged,
      });
      expect(forgedRes.statusCode).toBe(200);
      expect(forgedRes.json<{ valid: boolean; reason: string }>()).toMatchObject({
        valid: false,
        reason: 'UNTRUSTED_ISSUER_KEY',
      });

      // Creating a second mission with IDENTICAL requirements must succeed (scoped flow PK) and share identical specHash
      const duplicateMissionRes = await app.inject({
        method: 'POST',
        url: '/api/missions',
        payload: {
          title: 'Vault Integrity Mission',
          brief: 'Verify strict key ownership, operator isolation, and trusted-root proofs.',
          requirements: [
            'Validate schema contract',
            'Compute fleet route schedule',
            'Require safety compliance sign-off',
          ],
        },
      });
      expect(duplicateMissionRes.statusCode).toBe(201);
      const duplicateSnap = duplicateMissionRes.json<MissionSnapshot>();
      expect(duplicateSnap.mission.id).not.toBe(created.mission.id);
      expect(duplicateSnap.mission.specHash).toBe(created.mission.specHash);
      expect(duplicateSnap.flows[0]!.id).toContain(duplicateSnap.mission.id);

      // Verify O(delta) telemetry replay via /api/missions/:id/telemetry?afterSeq=
      const allDeltas = (
        await app.inject({
          method: 'GET',
          url: `/api/missions/${created.mission.id}/telemetry?afterSeq=0`,
        })
      ).json<{ deltas: Array<{ seq: number }> }>();
      expect(allDeltas.deltas.length).toBeGreaterThan(2);
      const midSeq = allDeltas.deltas[1]!.seq;
      const tailDeltas = (
        await app.inject({
          method: 'GET',
          url: `/api/missions/${created.mission.id}/telemetry?afterSeq=${midSeq}`,
        })
      ).json<{ deltas: Array<{ seq: number }> }>();
      expect(tailDeltas.deltas.every((d) => d.seq > midSeq)).toBe(true);
    } finally {
      await app.close();
    }
  });
});
