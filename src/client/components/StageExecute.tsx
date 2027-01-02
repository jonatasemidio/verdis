import { motion } from 'motion/react';
import { Cpu, Play, Webhook } from 'lucide-react';
import type { MissionFlowRecord, MissionRecord, TelemetryDelta } from '../../shared/types';

interface StageExecuteProps {
  mission: MissionRecord;
  flows: MissionFlowRecord[];
  telemetry: TelemetryDelta[];
  verificationEngine: string;
  budgetPct: number;
  webhookUrl: string;
  scimTarget: string;
  busy: boolean;
  onWebhookUrlChange: (v: string) => void;
  onScimTargetChange: (v: string) => void;
  onExecute: () => void;
  onInjectPotemkin: (flowId: string) => void;
  onRegisterWebhook: () => void;
  onScimRevoke: () => void;
  onNavigateMyMissions: () => void;
}

export function StageExecute({
  mission,
  flows,
  telemetry,
  verificationEngine,
  budgetPct,
  webhookUrl,
  scimTarget,
  busy,
  onWebhookUrlChange,
  onScimTargetChange,
  onExecute,
  onInjectPotemkin,
  onRegisterWebhook,
  onScimRevoke,
  onNavigateMyMissions,
}: StageExecuteProps) {
  return (
    <div className="split-grid">
      <section className="panel" aria-label="Claim vs Proof and Parallel Execution">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">Claim vs. Proof & Parallel Execution</h2>
            <p className="panel-desc">
              Every agent claim is audited by {verificationEngine} before promotion.
            </p>
          </div>
          <motion.button
            whileTap={{ scale: 0.97 }}
            type="button"
            className="btn btn-primary"
            disabled={busy}
            onClick={onExecute}
          >
            <Play size={16} />
            Run Parallel Wave
          </motion.button>
        </div>

        <div>
          <div className="budget-header">
            <span>FinOps Budget Meter</span>
            <span className="tabular mono">
              ${mission.spentUsd.toFixed(2)} / ${mission.budgetUsd.toFixed(2)} ({budgetPct}%)
            </span>
          </div>
          <div className="budget-track">
            <div
              className={`budget-fill ${mission.budgetBreached ? 'breached' : ''}`}
              style={{ width: `${budgetPct}%` }}
            />
          </div>
        </div>

        <div className="table-wrap">
          <table className="data-table">
            <caption>Claim vs. Proof Verification Matrix</caption>
            <thead>
              <tr>
                <th scope="col">Flow</th>
                <th scope="col">Status</th>
                <th scope="col">Proof</th>
                <th scope="col">Action</th>
              </tr>
            </thead>
            <tbody>
              {flows.map((f) => (
                <tr key={f.id}>
                  <td>
                    <div className="mono cell-code">{f.code}</div>
                    <div className="cell-sub">{f.claimSummary}</div>
                  </td>
                  <td>
                    <span
                      className={`badge ${
                        f.status === 'PROVEN'
                          ? 'badge-proven'
                          : f.status === 'POTEMKIN_REJECTED' || f.status === 'BUDGET_HALTED'
                            ? 'badge-danger'
                            : 'badge-neutral'
                      }`}
                    >
                      {f.status}
                    </span>
                  </td>
                  <td className="mono cell-mono-sm">
                    {f.proofEvidence ? f.proofEvidence.artifactSha256.slice(0, 18) : 'pending'}
                  </td>
                  <td>
                    {f.mode === 'DELEGATED' && f.status === 'PENDING' && (
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm"
                        onClick={() => onInjectPotemkin(f.id)}
                      >
                        Inject Stub
                      </button>
                    )}
                    {f.status === 'AWAITING_HUMAN' && (
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm"
                        onClick={onNavigateMyMissions}
                      >
                        Sign in My Missions
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section className="panel" aria-label="Live SSE Telemetry, SCIM and Webhooks">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">Live SSE Telemetry (O(delta))</h2>
            <p className="panel-desc">{telemetry.length} incremental events streamed</p>
          </div>
          <Cpu size={18} />
        </div>

        <div className="telemetry-feed" role="log" aria-live="polite">
          {telemetry.length === 0 ? (
            <div className="empty-note">Waiting for telemetry deltas…</div>
          ) : (
            telemetry
              .slice(-14)
              .reverse()
              .map((d) => (
                <div key={d.seq} className="telemetry-row">
                  <span className="mono telemetry-event">
                    #{d.seq} {d.eventType}
                  </span>
                  <span className="mono telemetry-time">{d.createdAt.slice(11, 19)}</span>
                </div>
              ))
          )}
        </div>

        <div className="field">
          <label htmlFor="webhook-url">SSRF-Guarded Webhook Subscription</label>
          <div className="btn-row">
            <input
              id="webhook-url"
              className="input mono input-grow"
              value={webhookUrl}
              onChange={(e) => onWebhookUrlChange(e.target.value)}
            />
            <button type="button" className="btn btn-secondary btn-sm" onClick={onRegisterWebhook}>
              <Webhook size={14} /> Add
            </button>
          </div>
        </div>

        <div className="field">
          <label htmlFor="scim-principal">SCIM Principal Revocation (403)</label>
          <div className="btn-row">
            <input
              id="scim-principal"
              className="input mono input-grow"
              value={scimTarget}
              onChange={(e) => onScimTargetChange(e.target.value)}
            />
            <button type="button" className="btn btn-danger btn-sm" onClick={onScimRevoke}>
              Revoke
            </button>
          </div>
        </div>
      </section>
    </div>
  );
}
