import { timingSafeEqual } from 'node:crypto';
import { existsSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import fastifyStatic from '@fastify/static';
import Fastify, { type FastifyInstance } from 'fastify';
import { z } from 'zod';
import type { ProofBundle } from '../shared/types.js';
import { KeyEncryptionService } from './crypto.js';
import { VerdisDatabase } from './db.js';
import { MissionEngine, VerdisDomainError } from './engine.js';
import { createVerificationEngine, type VerificationEnginePort } from './verification-port.js';
import { WebhookDispatcher } from './webhook.js';

export interface BuildAppOptions {
  dbPath?: string;
  masterKey?: string;
  verificationEngine?: VerificationEnginePort;
  allowLoopbackWebhooksForTests?: boolean;
  clientDistDir?: string;
  apiToken?: string;
  adminToken?: string;
  rateLimitMax?: number;
}

function safeTokenEquals(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

const ProofBundleSchema = z.object({
  bundleVersion: z.literal('verdis.proof.v1'),
  missionId: z.string().min(1),
  productTitle: z.string().min(1),
  specHash: z.string().min(1),
  gateZeroSeal: z.object({
    missionId: z.string().min(1),
    specHash: z.string().min(1),
    nonce: z.string().min(1),
    principalId: z.string().min(1),
    keyFingerprint: z.string().min(1),
    publicKeyPem: z.string().min(1),
    signatureB64: z.string().min(1),
    signedAt: z.string().min(1),
    keySource: z.enum(['VAULT_MANAGED', 'EXTERNAL_ED25519']),
  }),
  flows: z.array(z.any()),
  finops: z.object({
    budgetUsd: z.number(),
    spentUsd: z.number(),
    budgetBreached: z.boolean(),
  }),
  decisions: z.array(z.any()),
  assembledAt: z.string().min(1),
  payloadSha256: z.string().min(1),
  signature: z.object({
    algorithm: z.literal('Ed25519'),
    keyFingerprint: z.string().min(1),
    publicKeyPem: z.string().min(1),
    signatureB64: z.string().min(1),
  }),
});

const CreateMissionSchema = z.object({
  title: z.string().min(3).max(160),
  domain: z.string().max(80).optional(),
  brief: z.string().min(5).max(2000),
  requirements: z.array(z.string().min(3).max(400)).min(1).max(20),
  humanOwners: z.array(z.string().min(3).max(120)).optional(),
  budgetUsd: z.number().min(0).max(10_000).optional(),
  principalId: z.string().min(3).max(120).optional(),
});

const SealSchema = z.object({
  principalId: z.string().min(3).max(120),
  nonce: z.string().min(4).max(128).optional(),
  externalSignatureB64: z.string().min(16).max(512).optional(),
});

const ExecuteSchema = z.object({
  principalId: z.string().min(3).max(120).optional(),
  stepDelayMs: z.number().int().min(0).max(1000).optional(),
});

const RegisterKeySchema = z.object({
  principalId: z.string().min(3).max(120),
  publicKeyPem: z.string().min(32).max(2048),
});

const ScimRevokeSchema = z.object({
  principalId: z.string().min(3).max(120),
  reason: z.string().min(3).max(300),
  revokedBy: z.string().min(3).max(120).optional(),
});

const WebhookSchema = z.object({
  targetUrl: z.string().url().max(500),
});

const DecisionSchema = z.object({
  operatorId: z.string().min(3).max(120),
  approve: z.boolean(),
  nonce: z.string().min(4).max(128).optional(),
});

const PauseSchema = z.object({
  operatorId: z.string().min(3).max(120),
  paused: z.boolean(),
});

const InjectArtifactSchema = z.object({
  artifactContent: z.string().min(1).max(20_000),
  claimSummary: z.string().min(3).max(300).optional(),
});

export async function buildApp(options: BuildAppOptions = {}): Promise<{
  app: FastifyInstance;
  database: VerdisDatabase;
  engine: MissionEngine;
}> {
  const dataDir = process.env['VERDIS_DATA_DIR'] ?? join(process.cwd(), 'data');
  const dbPath = options.dbPath ?? join(dataDir, 'verdis.db');
  const database = new VerdisDatabase(dbPath);
  const keyCrypto = new KeyEncryptionService(options.masterKey);
  const verifier = options.verificationEngine ?? createVerificationEngine();
  const webhooks = new WebhookDispatcher(database, {
    allowLoopbackForTests: options.allowLoopbackWebhooksForTests === true,
  });
  const engine = new MissionEngine(database, keyCrypto, verifier, webhooks);

  const isProd = process.env['NODE_ENV'] === 'production';
  const app = Fastify({
    trustProxy: true,
    logger: isProd
      ? {
          level: 'info',
          redact: ['req.headers.authorization', 'req.headers["x-verdis-token"]'],
        }
      : false,
  });

  // Hardened edge protection: bounded sliding-window rate limiter + AuthN/RBAC + strict CORS
  const rateLimitMax =
    options.rateLimitMax ?? (Number.parseInt(process.env['VERDIS_RATE_LIMIT_MAX'] ?? '120', 10) || 120);
  const apiToken = options.apiToken ?? process.env['VERDIS_API_TOKEN']?.trim() ?? '';
  const adminToken = options.adminToken ?? process.env['VERDIS_ADMIN_TOKEN']?.trim() ?? '';
  const allowedOrigins = new Set(
    (process.env['VERDIS_ALLOWED_ORIGINS'] ?? '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean),
  );
  const MAX_TRACKED_IPS = 10_000;
  const ipWindows = new Map<string, { count: number; resetAt: number }>();

  app.addHook('onRequest', async (req, reply) => {
    const origin = req.headers.origin;
    if (origin && allowedOrigins.has(origin)) {
      reply.header('access-control-allow-origin', origin);
      reply.header('vary', 'Origin');
      reply.header('access-control-allow-methods', 'GET, POST, OPTIONS');
      reply.header('access-control-allow-headers', 'content-type, authorization');
    }
    if (req.method === 'OPTIONS') {
      return reply.status(204).send();
    }

    // Optional Bearer AuthN & RBAC when VERDIS_API_TOKEN or VERDIS_ADMIN_TOKEN is configured
    const pathOnly = req.url.split('?')[0] ?? req.url;
    const isAdminRoute = pathOnly.startsWith('/api/scim/') || pathOnly === '/metrics';
    const isApiRoute = pathOnly.startsWith('/api/');

    if (apiToken || adminToken) {
      const authHeader = req.headers.authorization ?? '';
      const bearer = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';

      if (isAdminRoute && adminToken) {
        if (!bearer || !safeTokenEquals(bearer, adminToken)) {
          return reply.status(bearer ? 403 : 401).send({
            type: 'https://verdis.dev/problems/admin-required',
            title: bearer ? 'ADMIN_REQUIRED' : 'UNAUTHORIZED',
            status: bearer ? 403 : 401,
            detail: 'Valid admin bearer token required for administrative endpoint.',
            error: bearer ? 'ADMIN_REQUIRED' : 'UNAUTHORIZED',
            message: 'Valid admin bearer token required for administrative endpoint.',
          });
        }
      } else if (isApiRoute && apiToken) {
        const matchesApi = bearer.length > 0 && safeTokenEquals(bearer, apiToken);
        const matchesAdmin =
          adminToken.length > 0 && bearer.length > 0 && safeTokenEquals(bearer, adminToken);
        if (!matchesApi && !matchesAdmin) {
          return reply.status(401).send({
            type: 'https://verdis.dev/problems/unauthorized',
            title: 'UNAUTHORIZED',
            status: 401,
            detail: 'Valid Bearer token required for API access.',
            error: 'UNAUTHORIZED',
            message: 'Valid Bearer token required for API access.',
          });
        }
      }
    }

    if (pathOnly.startsWith('/api/')) {
      const ip = req.ip || '127.0.0.1';
      const now = Date.now();
      if (ipWindows.size >= MAX_TRACKED_IPS) {
        for (const [k, v] of ipWindows) {
          if (now > v.resetAt) ipWindows.delete(k);
        }
        if (ipWindows.size >= MAX_TRACKED_IPS) {
          const oldestKey = ipWindows.keys().next().value;
          if (oldestKey) ipWindows.delete(oldestKey);
        }
      }
      const entry = ipWindows.get(ip);
      if (!entry || now > entry.resetAt) {
        ipWindows.set(ip, { count: 1, resetAt: now + 60_000 });
      } else {
        entry.count += 1;
        if (entry.count > rateLimitMax) {
          return reply.status(429).send({
            type: 'https://verdis.dev/problems/rate-limit-exceeded',
            title: 'Too Many Requests',
            status: 429,
            detail: 'Sliding-window API rate limit exceeded.',
            error: 'RATE_LIMIT_EXCEEDED',
            message: 'Sliding-window API rate limit exceeded.',
          });
        }
      }
    }
  });

  app.addHook('onSend', async (_req, reply, payload) => {
    reply.header('x-content-type-options', 'nosniff');
    reply.header('x-frame-options', 'DENY');
    reply.header('referrer-policy', 'strict-origin-when-cross-origin');
    reply.header(
      'content-security-policy',
      "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'",
    );
    return payload;
  });

  app.setErrorHandler((err, _req, reply) => {
    if (err instanceof VerdisDomainError) {
      return reply.status(err.statusCode).send({
        type: `https://verdis.dev/problems/${err.code.toLowerCase()}`,
        title: err.code,
        status: err.statusCode,
        detail: err.message,
        error: err.code,
        message: err.message,
      });
    }
    if (err instanceof z.ZodError) {
      const detail = err.issues.map((i) => `${i.path.join('.')}: ${i.message}`).join('; ');
      return reply.status(400).send({
        type: 'https://verdis.dev/problems/validation-error',
        title: 'VALIDATION_ERROR',
        status: 400,
        detail,
        error: 'VALIDATION_ERROR',
        message: detail,
      });
    }
    const msg = err instanceof Error ? err.message : 'Internal server error';
    if (msg.startsWith('SSRF_BLOCKED')) {
      return reply.status(400).send({
        type: 'https://verdis.dev/problems/ssrf-blocked',
        title: 'SSRF_BLOCKED',
        status: 400,
        detail: msg,
        error: 'SSRF_BLOCKED',
        message: msg,
      });
    }
    return reply.status(500).send({
      type: 'https://verdis.dev/problems/internal-error',
      title: 'INTERNAL_ERROR',
      status: 500,
      detail: msg,
      error: 'INTERNAL_ERROR',
      message: msg,
    });
  });

  app.get('/healthz', async () => ({
    status: 'ok',
    service: 'verdis',
    version: '1.0.0',
    verificationEngine: engine.getVerificationEngineName(),
    sqliteWal: true,
    timestamp: new Date().toISOString(),
  }));

  app.get('/metrics', async (_req, reply) => {
    const missionsCount = (
      database.db.prepare('SELECT COUNT(*) as c FROM missions').get() as { c: number }
    ).c;
    const provenFlows = (
      database.db
        .prepare("SELECT COUNT(*) as c FROM flows WHERE proof_status = 'PROVEN'")
        .get() as { c: number }
    ).c;
    const potemkinRejected = (
      database.db
        .prepare("SELECT COUNT(*) as c FROM flows WHERE proof_status = 'POTEMKIN_REJECTED'")
        .get() as { c: number }
    ).c;
    const webhooksDelivered = (
      database.db
        .prepare("SELECT COUNT(*) as c FROM webhook_outbox WHERE status = 'DELIVERED'")
        .get() as { c: number }
    ).c;
    const revocationsCount = (
      database.db.prepare('SELECT COUNT(*) as c FROM scim_revocations').get() as { c: number }
    ).c;

    const lines = [
      '# HELP verdis_missions_total Total compiled missions persisted in SQLite WAL',
      '# TYPE verdis_missions_total gauge',
      `verdis_missions_total ${missionsCount}`,
      '# HELP verdis_flows_proven_total Total flows cryptographically proven',
      '# TYPE verdis_flows_proven_total gauge',
      `verdis_flows_proven_total ${provenFlows}`,
      '# HELP verdis_flows_potemkin_rejected_total Total stubbed/Potemkin claims rejected',
      '# TYPE verdis_flows_potemkin_rejected_total gauge',
      `verdis_flows_potemkin_rejected_total ${potemkinRejected}`,
      '# HELP verdis_webhooks_delivered_total Total webhooks delivered with HTTP 2xx',
      '# TYPE verdis_webhooks_delivered_total gauge',
      `verdis_webhooks_delivered_total ${webhooksDelivered}`,
      '# HELP verdis_scim_revocations_total Active SCIM principal revocations',
      '# TYPE verdis_scim_revocations_total gauge',
      `verdis_scim_revocations_total ${revocationsCount}`,
      '# HELP verdis_process_uptime_seconds Server process uptime in seconds',
      '# TYPE verdis_process_uptime_seconds gauge',
      `verdis_process_uptime_seconds ${Math.floor(process.uptime())}`,
    ];
    return reply.header('content-type', 'text/plain; version=0.0.4; charset=utf-8').send(`${lines.join('\n')}\n`);
  });

  app.get('/api/missions', async () => ({
    missions: engine.listMissions(),
    revocations: engine.listRevocations(),
    verificationEngine: engine.getVerificationEngineName(),
  }));

  app.post('/api/missions', async (req, reply) => {
    const body = CreateMissionSchema.parse(req.body);
    const snapshot = engine.createMission(body);
    return reply.status(201).send(snapshot);
  });

  app.get('/api/missions/:id', async (req) => {
    const { id } = req.params as { id: string };
    return engine.getMissionSnapshot(id);
  });

  app.post('/api/missions/:id/seal', async (req) => {
    const { id } = req.params as { id: string };
    const body = SealSchema.parse(req.body);
    return engine.sealGateZero(id, body);
  });

  app.post('/api/missions/:id/execute', async (req) => {
    const { id } = req.params as { id: string };
    const body = ExecuteSchema.parse(req.body ?? {});
    return engine.executeMission(id, body);
  });

  app.post('/api/missions/:id/flows/:flowId/artifact', async (req) => {
    const { id, flowId } = req.params as { id: string; flowId: string };
    const body = InjectArtifactSchema.parse(req.body);
    return engine.injectFlowArtifact(id, flowId, body.artifactContent, body.claimSummary);
  });

  app.post('/api/missions/:id/webhooks', async (req, reply) => {
    const { id } = req.params as { id: string };
    const body = WebhookSchema.parse(req.body);
    // Ensure mission exists
    engine.getMissionSnapshot(id);
    const sub = await webhooks.registerSubscription(id, body.targetUrl);
    return reply.status(201).send(sub);
  });

  app.get('/api/missions/:id/telemetry', async (req) => {
    const { id } = req.params as { id: string };
    const query = req.query as { afterSeq?: string };
    const afterSeq = Number.parseInt(query.afterSeq ?? '0', 10) || 0;
    return { deltas: engine.listTelemetrySince(id, afterSeq) };
  });

  app.get('/api/missions/:id/events', async (req, reply) => {
    const { id } = req.params as { id: string };
    engine.getMissionSnapshot(id);
    const query = req.query as { afterSeq?: string };
    const afterSeq = Number.parseInt(query.afterSeq ?? '0', 10) || 0;

    reply.raw.writeHead(200, {
      'content-type': 'text/event-stream; charset=utf-8',
      'cache-control': 'no-cache, no-transform',
      connection: 'keep-alive',
    });

    const backlog = engine.listTelemetrySince(id, afterSeq);
    for (const delta of backlog) {
      reply.raw.write(`id: ${delta.seq}\nevent: delta\ndata: ${JSON.stringify(delta)}\n\n`);
    }

    const unsubscribe = engine.subscribeTelemetry(id, (delta) => {
      reply.raw.write(`id: ${delta.seq}\nevent: delta\ndata: ${JSON.stringify(delta)}\n\n`);
    });

    const keepalive = setInterval(() => {
      reply.raw.write(': keepalive\n\n');
    }, 15_000);

    req.raw.on('close', () => {
      clearInterval(keepalive);
      unsubscribe();
    });

    return reply;
  });

  app.get('/api/operators/:operatorId/workspace', async (req) => {
    const { operatorId } = req.params as { operatorId: string };
    return engine.getOperatorWorkspace(decodeURIComponent(operatorId));
  });

  app.post('/api/flows/:flowId/pause', async (req) => {
    const { flowId } = req.params as { flowId: string };
    const body = PauseSchema.parse(req.body);
    return engine.toggleOperatorPause(body.operatorId, flowId, body.paused);
  });

  app.post('/api/decisions/:decisionId/sign', async (req) => {
    const { decisionId } = req.params as { decisionId: string };
    const body = DecisionSchema.parse(req.body);
    return engine.submitHumanDecision(decisionId, body);
  });

  app.post('/api/principals/keys', async (req, reply) => {
    const body = RegisterKeySchema.parse(req.body);
    const res = engine.registerExternalPublicKey(body.principalId, body.publicKeyPem);
    return reply.status(201).send(res);
  });

  app.post('/api/scim/revoke', async (req) => {
    const body = ScimRevokeSchema.parse(req.body);
    return engine.revokePrincipalScim(body.principalId, body.reason, body.revokedBy);
  });

  app.get('/api/scim/revocations', async () => ({
    revocations: engine.listRevocations(),
  }));

  app.post('/api/proofs/verify', async (req) => {
    const bundle = ProofBundleSchema.parse(req.body) as ProofBundle;
    return engine.verifyProofBundleOffline(bundle);
  });

  // Serve built client static assets relative to compiled server module or cwd
  const moduleClientDir = fileURLToPath(new URL('../../client', import.meta.url));
  const cwdClientDir = resolve(process.cwd(), 'dist', 'client');
  const distDir =
    options.clientDistDir ?? (existsSync(moduleClientDir) ? moduleClientDir : cwdClientDir);
  if (existsSync(distDir)) {
    await app.register(fastifyStatic, {
      root: distDir,
      prefix: '/',
      wildcard: false,
    });

    app.get('/control-plane', async (_req, reply) => reply.sendFile('index.html'));
    app.get('/my-missions', async (_req, reply) => reply.sendFile('index.html'));
  }

  app.addHook('onClose', async () => {
    database.close();
  });

  return { app, database, engine };
}
