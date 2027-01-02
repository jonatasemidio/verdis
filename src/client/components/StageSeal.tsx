import { motion } from 'motion/react';
import { KeyRound, Play, ShieldAlert, ShieldCheck } from 'lucide-react';
import type { MissionFlowRecord, MissionRecord } from '../../shared/types';
import { DagCanvas } from './DagCanvas';

interface StageSealProps {
  mission: MissionRecord;
  flows: MissionFlowRecord[];
  selectedFlowId: string | null;
  principalId: string;
  busy: boolean;
  onSelectFlow: (id: string) => void;
  onPrincipalChange: (v: string) => void;
  onSeal: () => void;
  onTestPreSeal: () => void;
  onExecute: () => void;
}

export function StageSeal({
  mission,
  flows,
  selectedFlowId,
  principalId,
  busy,
  onSelectFlow,
  onPrincipalChange,
  onSeal,
  onTestPreSeal,
  onExecute,
}: StageSealProps) {
  return (
    <div className="split-grid">
      <section className="panel" aria-label="Interactive Event Storming DAG and Allocation Table">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">Event Storming DAG & Deterministic Allocation</h2>
            <p className="panel-desc mono">specHash: {mission.specHash.slice(0, 36)}…</p>
          </div>
        </div>

        <DagCanvas flows={flows} selectedFlowId={selectedFlowId} onSelectFlow={onSelectFlow} />

        <div className="table-wrap">
          <table className="data-table">
            <caption>Accessible Execution Plan Table ({flows.length} flows)</caption>
            <thead>
              <tr>
                <th scope="col">Code</th>
                <th scope="col">Flow</th>
                <th scope="col">Mode</th>
                <th scope="col">Owner</th>
                <th scope="col">Est. Cost</th>
              </tr>
            </thead>
            <tbody>
              {flows.map((f) => (
                <tr key={f.id}>
                  <td className="mono">{f.code}</td>
                  <td>{f.title}</td>
                  <td>
                    <span
                      className={`badge ${
                        f.mode === 'DIRECT'
                          ? 'badge-direct'
                          : f.mode === 'HUMAN_ONLY'
                            ? 'badge-human'
                            : 'badge-delegated'
                      }`}
                    >
                      {f.mode === 'DIRECT' ? '$0 DIRECT' : f.mode}
                    </span>
                  </td>
                  <td className="mono">{f.assignedActor}</td>
                  <td className="tabular mono">${f.estimatedCostUsd.toFixed(2)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section className="panel" aria-label="Cryptographic Pre-Run Seal">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">Cryptographic Pre-Run Seal (Ed25519)</h2>
            <p className="panel-desc">
              Gate 0 enforcement: execution is blocked (HTTP 409) until a human authority signs this specification hash.
            </p>
          </div>
        </div>

        {mission.seal ? (
          <motion.div
            initial={{ scale: 1.08, opacity: 0.4 }}
            animate={{ scale: 1, opacity: 1 }}
            transition={{ type: 'spring', stiffness: 300, damping: 20 }}
            className="seal-stamp"
          >
            <div className="btn-row">
              <ShieldCheck size={18} />
              <strong>SPECIFICATION SEALED (Ed25519)</strong>
            </div>
            <div className="mono seal-meta">Principal: {mission.seal.principalId}</div>
            <div className="mono seal-meta">Fingerprint: {mission.seal.keyFingerprint}</div>
            <div className="mono seal-meta">Nonce: {mission.seal.nonce}</div>
          </motion.div>
        ) : (
          <div className="banner banner-warning">
            <span>Unsealed specification — Pre-Seal 409 guard actively blocking execution.</span>
          </div>
        )}

        <div className="field">
          <label htmlFor="gate0-principal">Signing Principal</label>
          <input
            id="gate0-principal"
            className="input mono"
            value={principalId}
            onChange={(e) => onPrincipalChange(e.target.value)}
          />
        </div>

        <div className="btn-row">
          {!mission.seal ? (
            <>
              <motion.button
                whileTap={{ scale: 0.97 }}
                type="button"
                className="btn btn-primary"
                disabled={busy}
                onClick={onSeal}
              >
                <KeyRound size={16} />
                Seal Gate 0 (Ed25519)
              </motion.button>
              <button
                type="button"
                className="btn btn-secondary"
                disabled={busy}
                onClick={onTestPreSeal}
              >
                <ShieldAlert size={16} />
                Test Pre-Seal 409
              </button>
            </>
          ) : (
            <motion.button
              whileTap={{ scale: 0.97 }}
              type="button"
              className="btn btn-primary"
              disabled={busy}
              onClick={onExecute}
            >
              <Play size={16} />
              Launch Parallel Execution
            </motion.button>
          )}
        </div>

        <div>
          <h3 className="context-heading">Bounded Contexts ({mission.spec.boundedContexts.length})</h3>
          {mission.spec.boundedContexts.map((bc) => (
            <div key={bc.id} className="context-card">
              <strong>{bc.name}</strong>
              <div className="context-commands">Commands: {bc.commands.join(', ')}</div>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
