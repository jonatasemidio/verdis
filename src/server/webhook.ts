import { createHmac, randomUUID } from 'node:crypto';
import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import type { WebhookOutboxRecord } from '../shared/types.js';
import type { VerdisDatabase } from './db.js';

const BLOCKED_HOSTNAMES = new Set([
  'metadata.google.internal',
  'metadata.goog',
  'metadata',
  'instance-data',
  'instance-data.ec2.internal',
]);

export interface SsrfOptions {
  allowLoopbackForTests?: boolean;
}

function isBlockedIpv4(ip: string, allowLoopback: boolean): boolean {
  const parts = ip.split('.').map((p) => Number.parseInt(p, 10));
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts as [number, number, number, number];
  // 0.0.0.0/8 (unspecified)
  if (a === 0) return true;
  // 127.0.0.0/8 (loopback)
  if (a === 127) return !allowLoopback;
  // 10.0.0.0/8 (RFC 1918)
  if (a === 10) return true;
  // 172.16.0.0/12 (RFC 1918)
  if (a === 172 && b >= 16 && b <= 31) return true;
  // 192.168.0.0/16 (RFC 1918)
  if (a === 192 && b === 168) return true;
  // 169.254.0.0/16 (AWS/GCP/Azure link-local metadata)
  if (a === 169 && b === 254) return true;
  // 100.64.0.0/10 (CGNAT / Fly internal / Tailscale)
  if (a === 100 && b >= 64 && b <= 127) return true;
  // Multicast / reserved >= 224
  if (a >= 224) return true;
  return false;
}

function isBlockedIpv6(ip: string, allowLoopback: boolean): boolean {
  const normalized = ip.toLowerCase();
  if (normalized === '::1') return !allowLoopback;
  if (normalized === '::') return true;
  if (normalized.startsWith('::ffff:')) {
    const mappedV4 = normalized.slice('::ffff:'.length);
    if (isIP(mappedV4) === 4) {
      return isBlockedIpv4(mappedV4, allowLoopback);
    }
    return true;
  }
  // Link-local fe80::/10, ULA fc00::/7 (fc/fd), multicast ff00::/8
  if (
    normalized.startsWith('fe8') ||
    normalized.startsWith('fe9') ||
    normalized.startsWith('fea') ||
    normalized.startsWith('feb') ||
    normalized.startsWith('fc') ||
    normalized.startsWith('fd') ||
    normalized.startsWith('ff')
  ) {
    return true;
  }
  return false;
}

export function isBlockedIpAddress(ip: string, allowLoopback = false): boolean {
  const family = isIP(ip);
  if (family === 4) return isBlockedIpv4(ip, allowLoopback);
  if (family === 6) return isBlockedIpv6(ip, allowLoopback);
  return true;
}

/**
 * Strictly validates a webhook URL against SSRF vectors:
 * - Only http/https allowed
 * - Blocks metadata.google.internal, 169.254.*, RFC 1918, CGNAT, IPv6 ULA/link-local
 * - Blocks localhost/loopback in production (optional in-process test override only)
 * - Resolves DNS and validates every returned IP to prevent DNS rebinding
 */
export async function assertSafeWebhookUrl(
  rawUrl: string,
  options: SsrfOptions = {},
): Promise<URL> {
  const allowLoopback = options.allowLoopbackForTests === true;
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error('SSRF_BLOCKED: Malformed webhook URL.');
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`SSRF_BLOCKED: Unsupported protocol "${parsed.protocol}".`);
  }

  if (parsed.username || parsed.password) {
    throw new Error('SSRF_BLOCKED: Embedded credentials in webhook URL are forbidden.');
  }

  const hostname = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (BLOCKED_HOSTNAMES.has(hostname) || hostname.endsWith('.internal') || hostname.endsWith('.local')) {
    throw new Error(`SSRF_BLOCKED: Hostname "${hostname}" is blocked.`);
  }

  if (!allowLoopback && (hostname === 'localhost' || hostname.endsWith('.localhost'))) {
    throw new Error(`SSRF_BLOCKED: Loopback hostname "${hostname}" is blocked.`);
  }

  if (isIP(hostname) !== 0) {
    if (isBlockedIpAddress(hostname, allowLoopback)) {
      throw new Error(`SSRF_BLOCKED: IP address "${hostname}" is in a restricted range.`);
    }
    return parsed;
  }

  let resolved: Array<{ address: string }>;
  try {
    resolved = await lookup(hostname, { all: true });
  } catch {
    throw new Error(`SSRF_BLOCKED: DNS resolution failed for "${hostname}".`);
  }

  if (resolved.length === 0) {
    throw new Error(`SSRF_BLOCKED: No DNS records returned for "${hostname}".`);
  }

  for (const record of resolved) {
    if (isBlockedIpAddress(record.address, allowLoopback)) {
      throw new Error(
        `SSRF_BLOCKED: Hostname "${hostname}" resolved to restricted IP "${record.address}".`,
      );
    }
  }

  return parsed;
}

export class WebhookDispatcher {
  private readonly database: VerdisDatabase;
  private readonly ssrfOptions: SsrfOptions;

  constructor(database: VerdisDatabase, ssrfOptions: SsrfOptions = {}) {
    this.database = database;
    this.ssrfOptions = ssrfOptions;
  }

  async registerSubscription(missionId: string, targetUrl: string): Promise<{ id: string; targetUrl: string }> {
    await assertSafeWebhookUrl(targetUrl, this.ssrfOptions);
    const id = `whs-${randomUUID().slice(0, 12)}`;
    const now = new Date().toISOString();
    this.database.runInTransaction(() => {
      this.database.db
        .prepare(
          `INSERT INTO webhook_subscriptions (id, mission_id, target_url, active, created_at)
           VALUES (?, ?, ?, 1, ?)`,
        )
        .run(id, missionId, targetUrl, now);
    });
    return { id, targetUrl };
  }

  async dispatchMissionEvent(
    missionId: string,
    eventType: string,
    payload: Record<string, unknown>,
  ): Promise<WebhookOutboxRecord[]> {
    const subs = this.database.db
      .prepare(
        `SELECT id, target_url FROM webhook_subscriptions WHERE mission_id = ? AND active = 1`,
      )
      .all(missionId) as Array<{ id: string; target_url: string }>;

    const results: WebhookOutboxRecord[] = [];
    for (const sub of subs) {
      const record = await this.deliverSingle(missionId, sub.id, sub.target_url, eventType, payload);
      results.push(record);
    }
    return results;
  }

  async deliverSingle(
    missionId: string,
    subscriptionId: string,
    targetUrl: string,
    eventType: string,
    payload: Record<string, unknown>,
  ): Promise<WebhookOutboxRecord> {
    const id = `wh-${randomUUID().slice(0, 12)}`;
    const now = new Date().toISOString();
    const payloadJson = JSON.stringify({
      id,
      missionId,
      eventType,
      timestamp: now,
      data: payload,
    });

    this.database.runInTransaction(() => {
      this.database.db
        .prepare(
          `INSERT INTO webhook_outbox
            (id, mission_id, subscription_id, event_type, target_url, payload_json, status, http_status, attempts, last_error, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, 'PENDING', NULL, 0, NULL, ?, ?)`,
        )
        .run(id, missionId, subscriptionId, eventType, targetUrl, payloadJson, now, now);
    });

    let status: WebhookOutboxRecord['status'] = 'DEAD_LETTER';
    let httpStatus: number | null = null;
    let lastError: string | null = null;
    let attempts = 0;

    const hmacKey = process.env['VERDIS_WEBHOOK_SECRET'] ?? process.env['VERDIS_MASTER_KEY'] ?? 'verdis-webhook-hmac-v1';
    const signature = `sha256=${createHmac('sha256', hmacKey).update(payloadJson).digest('hex')}`;

    const maxAttempts = 2;
    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
      attempts = attempt;
      try {
        await assertSafeWebhookUrl(targetUrl, this.ssrfOptions);
        const response = await fetch(targetUrl, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            'x-verdis-event': eventType,
            'x-verdis-delivery': id,
            'x-verdis-signature-256': signature,
          },
          body: payloadJson,
          redirect: 'error',
          signal: AbortSignal.timeout(5000),
        });
        httpStatus = response.status;
        if (response.ok) {
          status = 'DELIVERED';
          lastError = null;
          break;
        }
        status = 'DEAD_LETTER';
        lastError = `HTTP_${response.status}`;
        if (response.status < 500) break;
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        lastError = msg;
        if (msg.startsWith('SSRF_BLOCKED')) {
          status = 'SSRF_BLOCKED';
          break;
        }
        status = 'DEAD_LETTER';
      }
      if (attempt < maxAttempts) {
        await new Promise((r) => setTimeout(r, 80 * attempt));
      }
    }

    const updatedAt = new Date().toISOString();
    this.database.runInTransaction(() => {
      this.database.db
        .prepare(
          `UPDATE webhook_outbox
           SET status = ?, http_status = ?, attempts = ?, last_error = ?, updated_at = ?
           WHERE id = ?`,
        )
        .run(status, httpStatus, attempts, lastError, updatedAt, id);
    });

    return {
      id,
      missionId,
      subscriptionId,
      eventType,
      targetUrl,
      status,
      httpStatus,
      attempts,
      lastError,
      createdAt: now,
      updatedAt,
    };
  }

  listOutbox(missionId: string): WebhookOutboxRecord[] {
    const rows = this.database.db
      .prepare(
        `SELECT id, mission_id, subscription_id, event_type, target_url, status, http_status, attempts, last_error, created_at, updated_at
         FROM webhook_outbox WHERE mission_id = ? ORDER BY created_at DESC`,
      )
      .all(missionId) as Array<Record<string, unknown>>;

    return rows.map((r) => ({
      id: String(r['id']),
      missionId: String(r['mission_id']),
      subscriptionId: String(r['subscription_id']),
      eventType: String(r['event_type']),
      targetUrl: String(r['target_url']),
      status: r['status'] as WebhookOutboxRecord['status'],
      httpStatus: r['http_status'] === null ? null : Number(r['http_status']),
      attempts: Number(r['attempts']),
      lastError: r['last_error'] === null ? null : String(r['last_error']),
      createdAt: String(r['created_at']),
      updatedAt: String(r['updated_at']),
    }));
  }
}
