import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

export class VerdisDatabase {
  public readonly db: DatabaseSync;
  public readonly dbPath: string;

  constructor(dbPath: string) {
    this.dbPath = dbPath;
    if (dbPath !== ':memory:') {
      mkdirSync(dirname(dbPath), { recursive: true });
    }
    this.db = new DatabaseSync(dbPath);
    this.db.exec('PRAGMA journal_mode = WAL;');
    this.db.exec('PRAGMA synchronous = FULL;');
    this.db.exec('PRAGMA foreign_keys = ON;');
    this.db.exec('PRAGMA busy_timeout = 5000;');
    this.migrate();
  }

  private migrate(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS schema_migrations (
        version INTEGER PRIMARY KEY,
        name TEXT NOT NULL,
        applied_at TEXT NOT NULL
      );
    `);

    const applied = new Set<number>(
      (
        this.db.prepare('SELECT version FROM schema_migrations').all() as Array<{ version: number }>
      ).map((r) => Number(r.version)),
    );

    const migrations: Array<{ version: number; name: string; sql: string }> = [
      {
        version: 1,
        name: '001_initial_mission_control_schema',
        sql: `
          CREATE TABLE IF NOT EXISTS missions (
            id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            domain TEXT NOT NULL,
            brief TEXT NOT NULL,
            requirements_json TEXT NOT NULL,
            spec_json TEXT NOT NULL,
            spec_hash TEXT NOT NULL,
            status TEXT NOT NULL,
            budget_usd REAL NOT NULL,
            spent_usd REAL NOT NULL DEFAULT 0,
            budget_breached INTEGER NOT NULL DEFAULT 0,
            seal_json TEXT,
            proof_bundle_json TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
          );

          CREATE TABLE IF NOT EXISTS flows (
            id TEXT PRIMARY KEY,
            mission_id TEXT NOT NULL REFERENCES missions(id) ON DELETE CASCADE,
            code TEXT NOT NULL,
            title TEXT NOT NULL,
            bounded_context TEXT NOT NULL,
            mode TEXT NOT NULL,
            status TEXT NOT NULL,
            depends_on_json TEXT NOT NULL,
            assigned_actor TEXT NOT NULL,
            agent_role TEXT NOT NULL,
            estimated_cost_usd REAL NOT NULL,
            actual_cost_usd REAL NOT NULL DEFAULT 0,
            claim_summary TEXT NOT NULL,
            proof_status TEXT NOT NULL DEFAULT 'UNVERIFIED',
            proof_evidence_json TEXT,
            artifact_content TEXT NOT NULL,
            paused_by_human INTEGER NOT NULL DEFAULT 0,
            updated_at TEXT NOT NULL
          );
          CREATE INDEX IF NOT EXISTS idx_flows_mission ON flows(mission_id);
          CREATE INDEX IF NOT EXISTS idx_flows_actor ON flows(assigned_actor);

          CREATE TABLE IF NOT EXISTS telemetry_deltas (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            mission_id TEXT NOT NULL REFERENCES missions(id) ON DELETE CASCADE,
            event_type TEXT NOT NULL,
            flow_id TEXT,
            payload_json TEXT NOT NULL,
            created_at TEXT NOT NULL
          );
          CREATE INDEX IF NOT EXISTS idx_telemetry_mission_seq ON telemetry_deltas(mission_id, seq);

          CREATE TABLE IF NOT EXISTS human_decisions (
            id TEXT PRIMARY KEY,
            mission_id TEXT NOT NULL REFERENCES missions(id) ON DELETE CASCADE,
            flow_id TEXT NOT NULL REFERENCES flows(id) ON DELETE CASCADE,
            operator_id TEXT NOT NULL,
            prompt TEXT NOT NULL,
            status TEXT NOT NULL,
            signature_json TEXT,
            decided_at TEXT,
            created_at TEXT NOT NULL
          );
          CREATE INDEX IF NOT EXISTS idx_decisions_operator ON human_decisions(operator_id, status);

          CREATE TABLE IF NOT EXISTS key_vault (
            principal_id TEXT PRIMARY KEY,
            public_key_pem TEXT NOT NULL,
            encrypted_private_key_b64 TEXT,
            iv_b64 TEXT,
            auth_tag_b64 TEXT,
            is_external INTEGER NOT NULL DEFAULT 0,
            key_fingerprint TEXT NOT NULL,
            created_at TEXT NOT NULL
          );

          CREATE TABLE IF NOT EXISTS used_nonces (
            nonce TEXT PRIMARY KEY,
            principal_id TEXT NOT NULL,
            mission_id TEXT NOT NULL,
            used_at TEXT NOT NULL
          );

          CREATE TABLE IF NOT EXISTS scim_revocations (
            principal_id TEXT PRIMARY KEY,
            reason TEXT NOT NULL,
            revoked_by TEXT NOT NULL,
            revoked_at TEXT NOT NULL
          );

          CREATE TABLE IF NOT EXISTS webhook_subscriptions (
            id TEXT PRIMARY KEY,
            mission_id TEXT NOT NULL REFERENCES missions(id) ON DELETE CASCADE,
            target_url TEXT NOT NULL,
            active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL
          );

          CREATE TABLE IF NOT EXISTS webhook_outbox (
            id TEXT PRIMARY KEY,
            mission_id TEXT NOT NULL REFERENCES missions(id) ON DELETE CASCADE,
            subscription_id TEXT NOT NULL,
            event_type TEXT NOT NULL,
            target_url TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            status TEXT NOT NULL,
            http_status INTEGER,
            attempts INTEGER NOT NULL DEFAULT 0,
            last_error TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
          );
          CREATE INDEX IF NOT EXISTS idx_webhook_outbox_mission ON webhook_outbox(mission_id);
        `,
      },
    ];

    for (const m of migrations) {
      if (applied.has(m.version)) continue;
      this.runInTransaction(() => {
        this.db.exec(m.sql);
        this.db
          .prepare('INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)')
          .run(m.version, m.name, new Date().toISOString());
      });
    }
  }

  /**
   * Executes a synchronous unit of work inside an atomic BEGIN IMMEDIATE / COMMIT / ROLLBACK transaction.
   */
  runInTransaction<T>(fn: () => T): T {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const result = fn();
      this.db.exec('COMMIT');
      return result;
    } catch (err) {
      try {
        this.db.exec('ROLLBACK');
      } catch {
        // ignore rollback error if transaction already closed
      }
      throw err;
    }
  }

  close(): void {
    this.db.close();
  }
}
