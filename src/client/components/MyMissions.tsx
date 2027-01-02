import { useEffect, useState } from 'react';
import { motion } from 'motion/react';
import { CheckCircle2, KeyRound, PauseCircle, PlayCircle, ShieldCheck, XCircle } from 'lucide-react';
import type { HumanDecisionRecord, MissionFlowRecord, MissionSnapshot } from '../../shared/types';
import { api } from '../api';

interface MyMissionsProps {
  onDecisionSigned: (snap: MissionSnapshot) => void;
}

const OPERATORS = ['maya.lin@verdis.io', 'diego.costa@verdis.io'];

export function MyMissions({ onDecisionSigned }: MyMissionsProps) {
  const [operatorId, setOperatorId] = useState(OPERATORS[0]!);
  const [flows, setFlows] = useState<Array<MissionFlowRecord & { missionTitle: string; missionStatus: string }>>([]);
  const [decisions, setDecisions] = useState<HumanDecisionRecord[]>([]);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ kind: 'success' | 'warning' | 'danger'; text: string } | null>(null);

  async function loadWorkspace(op: string) {
    try {
      const data = await api.getOperatorWorkspace(op);
      setFlows(data.flows);
      setDecisions(data.decisions);
    } catch (err) {
      setNotice({ kind: 'danger', text: err instanceof Error ? err.message : 'Failed to load workspace' });
    }
  }

  useEffect(() => {
    void loadWorkspace(operatorId);
  }, [operatorId]);

  async function handleTogglePause(flow: MissionFlowRecord) {
    setBusyId(flow.id);
    setNotice(null);
    try {
      const nextPaused = !flow.pausedByHuman;
      await api.togglePause(flow.id, operatorId, nextPaused);
      await loadWorkspace(operatorId);
      setNotice({
        kind: 'success',
        text: nextPaused
          ? `Proactive $0 pause enabled on ${flow.code} — delegated spend halted at $0.00.`
          : `Resumed ${flow.code}.`,
      });
    } catch (err) {
      setNotice({ kind: 'danger', text: err instanceof Error ? err.message : 'Pause toggle failed' });
    } finally {
      setBusyId(null);
    }
  }

  async function handleSignDecision(decision: HumanDecisionRecord, approve: boolean) {
    setBusyId(decision.id);
    setNotice(null);
    try {
      const snap = await api.signDecision(decision.id, operatorId, approve);
      onDecisionSigned(snap);
      await loadWorkspace(operatorId);
      setNotice({
        kind: approve ? 'success' : 'warning',
        text: approve
          ? `Signed Ed25519 approval for ${decision.id}. Mission status: ${snap.mission.status}.`
          : `Rejected ${decision.id} with Ed25519 audit signature.`,
      });
    } catch (err) {
      setNotice({ kind: 'danger', text: err instanceof Error ? err.message : 'Decision signing failed' });
    } finally {
      setBusyId(null);
    }
  }

  const pendingDecisions = decisions.filter((d) => d.status === 'PENDING');

  return (
    <>
      <header className="workbench-header">
        <div>
          <div className="workbench-kicker">Isolated Operator Workspace · /my-missions</div>
          <h1 className="workbench-title">My Missions & Decision Inbox</h1>
          <p className="workbench-subtitle">
            Scoped exclusively to flows assigned to your operator identity. Pause any flow at $0 cost or sign high-risk gates in 1 click with Ed25519.
          </p>
        </div>

        <div className="field operator-picker">
          <label htmlFor="operator-select">Signed-in Human Operator</label>
          <select
            id="operator-select"
            className="mission-select"
            value={operatorId}
            onChange={(e) => setOperatorId(e.target.value)}
          >
            {OPERATORS.map((op) => (
              <option key={op} value={op}>
                {op}
              </option>
            ))}
          </select>
        </div>
      </header>

      <section className="metric-strip" aria-label="Operator summary metrics">
        <div className="metric-tile">
          <span className="metric-label">Assigned Flows</span>
          <span className="metric-value tabular">{flows.length}</span>
          <span className="metric-hint">Isolated to {operatorId}</span>
        </div>
        <div className="metric-tile">
          <span className="metric-label">Pending Decisions</span>
          <span className="metric-value tabular">{pendingDecisions.length}</span>
          <span className="metric-hint">1-click Ed25519 approval</span>
        </div>
        <div className="metric-tile">
          <span className="metric-label">Proactive $0 Pauses</span>
          <span className="metric-value tabular">{flows.filter((f) => f.pausedByHuman).length}</span>
          <span className="metric-hint">Zero token burn while paused</span>
        </div>
        <div className="metric-tile">
          <span className="metric-label">Signed Decisions</span>
          <span className="metric-value tabular">
            {decisions.filter((d) => d.status !== 'PENDING').length}
          </span>
          <span className="metric-hint">Immutable audit trail</span>
        </div>
      </section>

      {notice && (
        <div
          className={`banner ${
            notice.kind === 'success'
              ? 'banner-success'
              : notice.kind === 'warning'
                ? 'banner-warning'
                : 'banner-danger'
          }`}
          role="status"
        >
          <span>{notice.text}</span>
        </div>
      )}

      <div className="split-grid">
        <section className="panel" aria-label="Human Decision Inbox">
          <div className="panel-header">
            <div>
              <h2 className="panel-title">Human Decision Inbox</h2>
              <p className="panel-desc">Cryptographic approvals routed exclusively to {operatorId}.</p>
            </div>
            <KeyRound size={18} />
          </div>

          {decisions.length === 0 ? (
            <p className="empty-note">
              No decisions assigned to {operatorId} yet. Run a sealed mission in Control Plane to route HUMAN_ONLY gates here.
            </p>
          ) : (
            decisions.map((dec) => (
              <div key={dec.id} className="decision-item">
                <div className="decision-header">
                  <span className="mono decision-id">{dec.id}</span>
                  <span
                    className={`badge ${
                      dec.status === 'APPROVED'
                        ? 'badge-proven'
                        : dec.status === 'REJECTED'
                          ? 'badge-danger'
                          : 'badge-human'
                    }`}
                  >
                    {dec.status}
                  </span>
                </div>
                <div className="decision-prompt">{dec.prompt}</div>

                {dec.status === 'PENDING' ? (
                  <div className="btn-row">
                    <motion.button
                      whileTap={{ scale: 0.97 }}
                      type="button"
                      className="btn btn-primary"
                      disabled={busyId === dec.id}
                      onClick={() => handleSignDecision(dec, true)}
                    >
                      <ShieldCheck size={16} />
                      Sign Ed25519 & Approve
                    </motion.button>
                    <button
                      type="button"
                      className="btn btn-secondary"
                      disabled={busyId === dec.id}
                      onClick={() => handleSignDecision(dec, false)}
                    >
                      <XCircle size={16} />
                      Reject
                    </button>
                  </div>
                ) : (
                  dec.signature && (
                    <div className="mono decision-sig">
                      <CheckCircle2 size={13} />
                      <span>
                        Signed {dec.signature.keyFingerprint} · {dec.signature.payloadHash.slice(0, 24)}…
                      </span>
                    </div>
                  )
                )}
              </div>
            ))
          )}
        </section>

        <section className="panel" aria-label="Assigned Flows">
          <div className="panel-header">
            <div>
              <h2 className="panel-title">My Assigned Flows</h2>
              <p className="panel-desc">Proactive $0 pause halts agent execution without spending tokens.</p>
            </div>
          </div>

          {flows.length === 0 ? (
            <p className="empty-note">No flows currently assigned to {operatorId}.</p>
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <caption>Flows assigned to {operatorId}</caption>
                <thead>
                  <tr>
                    <th scope="col">Flow</th>
                    <th scope="col">Status</th>
                    <th scope="col">$0 Pause</th>
                  </tr>
                </thead>
                <tbody>
                  {flows.map((f) => (
                    <tr key={f.id}>
                      <td>
                        <div className="mono cell-code">
                          {f.code} · {f.missionTitle}
                        </div>
                        <div className="cell-sub">{f.title}</div>
                      </td>
                      <td>
                        <span
                          className={`badge ${
                            f.status === 'PROVEN'
                              ? 'badge-proven'
                              : f.pausedByHuman
                                ? 'badge-human'
                                : 'badge-neutral'
                          }`}
                        >
                          {f.pausedByHuman ? 'PAUSED ($0)' : f.status}
                        </span>
                      </td>
                      <td>
                        <button
                          type="button"
                          className="btn btn-secondary btn-sm"
                          disabled={busyId === f.id || f.status === 'PROVEN'}
                          onClick={() => handleTogglePause(f)}
                        >
                          {f.pausedByHuman ? (
                            <>
                              <PlayCircle size={14} /> Resume
                            </>
                          ) : (
                            <>
                              <PauseCircle size={14} /> Pause ($0)
                            </>
                          )}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>
    </>
  );
}
