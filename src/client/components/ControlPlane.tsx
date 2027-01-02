import { useState } from 'react';
import { motion } from 'motion/react';
import { Activity, FileCheck2, KeyRound, Lock, ShieldCheck, Sparkles } from 'lucide-react';
import type { MissionSnapshot, ProofBundle, TelemetryDelta } from '../../shared/types';
import { api } from '../api';
import { StageConceive } from './StageConceive';
import { StageExecute } from './StageExecute';
import { StageSeal } from './StageSeal';
import { StageVault } from './StageVault';

type StageKey = 'conceive' | 'gate0' | 'execute' | 'vault';

interface ControlPlaneProps {
  snapshot: MissionSnapshot | null;
  telemetry: TelemetryDelta[];
  verificationEngine: string;
  onMissionUpdated: (snap: MissionSnapshot) => void;
  onNavigateMyMissions: () => void;
}

const DEFAULT_BRIEF =
  'Coordinate cold-chain vaccine logistics across regional clinics with strict temperature telemetry validation, automated route re-balancing, and mandatory clinical QA release sign-off.';

const DEFAULT_REQUIREMENTS = [
  'Validate OpenAPI schema and sensor telemetry contract checksums',
  'Compute optimal cold-chain delivery routes for regional clinics',
  'Detect thermal excursion anomalies and trigger cold-box replacement dispatch',
  'Require clinical safety compliance sign-off before releasing batch dispatch',
].join('\n');

export function ControlPlane({
  snapshot,
  telemetry,
  verificationEngine,
  onMissionUpdated,
  onNavigateMyMissions,
}: ControlPlaneProps) {
  const [stage, setStage] = useState<StageKey>(snapshot ? 'gate0' : 'conceive');
  const [title, setTitle] = useState('Cold-Chain Vaccine Dispatch');
  const [domain, setDomain] = useState('Healthcare Logistics');
  const [brief, setBrief] = useState(DEFAULT_BRIEF);
  const [requirementsText, setRequirementsText] = useState(DEFAULT_REQUIREMENTS);
  const [budgetUsd, setBudgetUsd] = useState('2.50');
  const [principalId, setPrincipalId] = useState('maya.lin@verdis.io');
  const [selectedFlowId, setSelectedFlowId] = useState<string | null>(null);
  const [webhookUrl, setWebhookUrl] = useState('https://hooks.example.org/verdis');
  const [scimTarget, setScimTarget] = useState('contractor.bob@verdis.io');

  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState<{ kind: 'success' | 'warning' | 'danger'; text: string } | null>(
    null,
  );
  const [verifyResult, setVerifyResult] = useState<{
    valid: boolean;
    reason: string;
    computedSha256: string;
    expectedSha256: string;
    tampered: boolean;
  } | null>(null);

  const mission = snapshot?.mission ?? null;
  const flows = snapshot?.flows ?? [];

  async function handleCompile(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setFeedback(null);
    try {
      const reqs = requirementsText
        .split('\n')
        .map((line) => line.trim())
        .filter(Boolean);
      const created = await api.createMission({
        title,
        domain,
        brief,
        requirements: reqs,
        budgetUsd: Number.parseFloat(budgetUsd) || 2.5,
        principalId,
      });
      onMissionUpdated(created);
      setStage('gate0');
      setFeedback({
        kind: 'success',
        text: `Compiled spec.dag.v2 (${created.mission.spec.summary.totalFlows} flows: ${created.mission.spec.summary.directZeroCostFlows} $0 DIRECT, ${created.mission.spec.summary.delegatedAgentFlows} DELEGATED, ${created.mission.spec.summary.humanOnlyFlows} HUMAN_ONLY).`,
      });
    } catch (err) {
      setFeedback({ kind: 'danger', text: err instanceof Error ? err.message : 'Compile failed' });
    } finally {
      setBusy(false);
    }
  }

  async function handleTestPreSealBlock() {
    if (!mission) return;
    setBusy(true);
    setFeedback(null);
    try {
      await api.executeMission(mission.id, principalId);
      setFeedback({ kind: 'warning', text: 'Mission was already sealed and started execution.' });
    } catch (err) {
      const typed = err as Error & { status?: number; code?: string };
      setFeedback({
        kind: 'warning',
        text: `Pre-Seal Guard Confirmed -> HTTP ${typed.status ?? 409} ${typed.code ?? 'PRE_SEAL_BLOCKED'}: ${typed.message}`,
      });
    } finally {
      setBusy(false);
    }
  }

  async function handleSealGateZero() {
    if (!mission) return;
    setBusy(true);
    setFeedback(null);
    try {
      const updated = await api.sealGateZero(mission.id, principalId);
      onMissionUpdated(updated);
      setFeedback({
        kind: 'success',
        text: `Gate 0 cryptographically sealed with Ed25519 (${updated.mission.seal?.keyFingerprint}). Ready for parallel execution.`,
      });
    } catch (err) {
      setFeedback({ kind: 'danger', text: err instanceof Error ? err.message : 'Seal failed' });
    } finally {
      setBusy(false);
    }
  }

  async function handleExecute() {
    if (!mission) return;
    setBusy(true);
    setFeedback(null);
    try {
      const updated = await api.executeMission(mission.id, principalId);
      onMissionUpdated(updated);
      setStage('execute');
      const awaitingHuman = updated.decisions.filter((d) => d.status === 'PENDING').length;
      if (updated.mission.budgetBreached) {
        setFeedback({
          kind: 'danger',
          text: 'ESCALATE.FINOPS_BUDGET_BREACH triggered! Delegated flows halted to protect budget cap.',
        });
      } else if (awaitingHuman > 0) {
        setFeedback({
          kind: 'warning',
          text: `Parallel wave proven. ${awaitingHuman} Human Authority decision(s) routed to My Missions for 1-click Ed25519 sign-off.`,
        });
      } else {
        setFeedback({
          kind: 'success',
          text: 'All flows proven and Offline Proof Vault bundle sealed.',
        });
      }
    } catch (err) {
      setFeedback({ kind: 'danger', text: err instanceof Error ? err.message : 'Execution failed' });
    } finally {
      setBusy(false);
    }
  }

  async function handleInjectPotemkin(flowId: string) {
    if (!mission) return;
    setBusy(true);
    try {
      const updated = await api.injectArtifact(
        mission.id,
        flowId,
        '// TODO: not implemented stub placeholder',
        'Claimed 100% production ready with full tests passing',
      );
      onMissionUpdated(updated);
      setFeedback({
        kind: 'warning',
        text: 'Injected Potemkin stub artifact. Run Execute Mission to watch the VerificationEnginePort catch & reject it.',
      });
    } catch (err) {
      setFeedback({ kind: 'danger', text: err instanceof Error ? err.message : 'Injection failed' });
    } finally {
      setBusy(false);
    }
  }

  async function handleRegisterWebhook() {
    if (!mission) return;
    setBusy(true);
    setFeedback(null);
    try {
      await api.registerWebhook(mission.id, webhookUrl);
      const refreshed = await api.getMission(mission.id);
      onMissionUpdated(refreshed);
      setFeedback({ kind: 'success', text: `Webhook subscription registered for ${webhookUrl}` });
    } catch (err) {
      setFeedback({ kind: 'danger', text: err instanceof Error ? err.message : 'Webhook rejected' });
    } finally {
      setBusy(false);
    }
  }

  async function handleScimRevoke() {
    setBusy(true);
    setFeedback(null);
    try {
      const res = await api.revokePrincipal(scimTarget, 'Offboarded via SCIM directory sync');
      setFeedback({
        kind: 'warning',
        text: `SCIM Revoked "${res.principalId}" — persisted in SQLite WAL (all future mutations return 403 PRINCIPAL_REVOKED).`,
      });
    } catch (err) {
      setFeedback({ kind: 'danger', text: err instanceof Error ? err.message : 'SCIM revoke failed' });
    } finally {
      setBusy(false);
    }
  }

  async function handleVerifyBundle(mutateOneByte: boolean) {
    if (!mission?.proofBundle) return;
    setBusy(true);
    try {
      const bundleClone = JSON.parse(JSON.stringify(mission.proofBundle)) as ProofBundle;
      if (mutateOneByte) {
        const firstChar = bundleClone.productTitle.charCodeAt(0);
        bundleClone.productTitle = String.fromCharCode(firstChar + 1) + bundleClone.productTitle.slice(1);
      }
      const res = await api.verifyProofOffline(bundleClone);
      setVerifyResult({
        valid: res.valid,
        reason: res.reason,
        computedSha256: res.computedSha256,
        expectedSha256: res.expectedSha256,
        tampered: mutateOneByte,
      });
    } catch (err) {
      setFeedback({ kind: 'danger', text: err instanceof Error ? err.message : 'Verification failed' });
    } finally {
      setBusy(false);
    }
  }

  const budgetPct = mission
    ? Math.min(100, mission.budgetUsd > 0 ? Math.round((mission.spentUsd / mission.budgetUsd) * 100) : 100)
    : 0;

  return (
    <>
      <header className="workbench-header">
        <div>
          <div className="workbench-kicker">Control Plane · {verificationEngine}</div>
          <h1 className="workbench-title">
            {mission ? mission.title : 'Compile & Prove Agent Work'}
          </h1>
          <p className="workbench-subtitle">
            Deterministic Event Storming DAG, Ed25519 Gate 0 sealing, live parallel SSE execution, FinOps budget circuit-breaker, and offline cryptographic Proof Vault.
          </p>
        </div>
        {mission && (
          <div className="btn-row">
            <span className={`badge ${mission.seal ? 'badge-proven' : 'badge-human'}`}>
              {mission.seal ? <ShieldCheck size={14} /> : <Lock size={14} />}
              {mission.status}
            </span>
          </div>
        )}
      </header>

      {mission && (
        <section className="metric-strip" aria-label="Mission telemetry summary">
          <div className="metric-tile">
            <span className="metric-label">Flows Allocated</span>
            <span className="metric-value tabular">{mission.spec.summary.totalFlows}</span>
            <span className="metric-hint">
              {mission.spec.summary.directZeroCostFlows} $0 Direct · {mission.spec.summary.delegatedAgentFlows} Agent · {mission.spec.summary.humanOnlyFlows} Human
            </span>
          </div>
          <div className="metric-tile">
            <span className="metric-label">FinOps Spend / Cap</span>
            <span className="metric-value tabular">
              ${mission.spentUsd.toFixed(2)} / ${mission.budgetUsd.toFixed(2)}
            </span>
            <span className="metric-hint">
              {mission.budgetBreached ? 'BREACHED · Circuit-Breaker Open' : `${budgetPct}% of budget cap`}
            </span>
          </div>
          <div className="metric-tile">
            <span className="metric-label">Proof Integrity</span>
            <span className="metric-value tabular">
              {flows.filter((f) => f.proofStatus === 'PROVEN').length}/{flows.length}
            </span>
            <span className="metric-hint">
              {flows.filter((f) => f.proofStatus === 'POTEMKIN_REJECTED').length} Potemkin rejected
            </span>
          </div>
          <div className="metric-tile">
            <span className="metric-label">Pre-Run Seal</span>
            <span className="metric-value mono metric-value-sm">
              {mission.seal ? mission.seal.keyFingerprint : 'UNSEALED'}
            </span>
            <span className="metric-hint">
              {mission.seal ? `Ed25519 (${mission.seal.keySource})` : '409 Pre-Seal Guard Active'}
            </span>
          </div>
        </section>
      )}

      <nav className="stage-rail" role="tablist" aria-label="Mission lifecycle stages">
        {(
          [
            { key: 'conceive', label: '1. Conceive & Compile', icon: Sparkles },
            { key: 'gate0', label: '2. DAG & Pre-Run Seal', icon: KeyRound },
            { key: 'execute', label: '3. Live Run & FinOps', icon: Activity },
            { key: 'vault', label: '4. Proof Vault', icon: FileCheck2 },
          ] as const
        ).map(({ key, label, icon: Icon }) => (
          <button
            key={key}
            type="button"
            role="tab"
            aria-selected={stage === key}
            aria-controls={`panel-${key}`}
            id={`tab-${key}`}
            className="stage-tab"
            onClick={() => setStage(key)}
          >
            {stage === key && (
              <motion.span
                layoutId="stageTabIndicator"
                className="stage-tab-pill"
                transition={{ type: 'spring', stiffness: 420, damping: 32 }}
              />
            )}
            <Icon size={15} />
            <span>{label}</span>
          </button>
        ))}
      </nav>

      {feedback && (
        <div
          className={`banner ${
            feedback.kind === 'success'
              ? 'banner-success'
              : feedback.kind === 'warning'
                ? 'banner-warning'
                : 'banner-danger'
          }`}
          role="status"
        >
          <span>{feedback.text}</span>
          {snapshot && snapshot.decisions.some((d) => d.status === 'PENDING') && (
            <button type="button" className="btn btn-secondary btn-sm" onClick={onNavigateMyMissions}>
              Open My Missions Inbox
            </button>
          )}
        </div>
      )}

      {stage === 'conceive' && (
        <div id="panel-conceive" role="tabpanel" aria-labelledby="tab-conceive">
          <StageConceive
            title={title}
            domain={domain}
            brief={brief}
            requirementsText={requirementsText}
            budgetUsd={budgetUsd}
            principalId={principalId}
            busy={busy}
            onTitleChange={setTitle}
            onDomainChange={setDomain}
            onBriefChange={setBrief}
            onRequirementsChange={setRequirementsText}
            onBudgetChange={setBudgetUsd}
            onPrincipalChange={setPrincipalId}
            onSubmit={handleCompile}
          />
        </div>
      )}

      {stage !== 'conceive' && !mission && (
        <section id={`panel-${stage}`} role="tabpanel" aria-labelledby={`tab-${stage}`} className="panel">
          <p className="empty-note">
            No active mission yet. Compile a product specification in Stage 1 to inspect its DAG, seal Gate 0, and execute flows.
          </p>
          <div className="btn-row">
            <button type="button" className="btn btn-secondary btn-sm" onClick={() => setStage('conceive')}>
              Go to 1. Conceive & Compile
            </button>
          </div>
        </section>
      )}

      {stage === 'gate0' && mission && (
        <div id="panel-gate0" role="tabpanel" aria-labelledby="tab-gate0">
          <StageSeal
            mission={mission}
            flows={flows}
            selectedFlowId={selectedFlowId}
            principalId={principalId}
            busy={busy}
            onSelectFlow={setSelectedFlowId}
            onPrincipalChange={setPrincipalId}
            onSeal={handleSealGateZero}
            onTestPreSeal={handleTestPreSealBlock}
            onExecute={handleExecute}
          />
        </div>
      )}

      {stage === 'execute' && mission && (
        <div id="panel-execute" role="tabpanel" aria-labelledby="tab-execute">
          <StageExecute
            mission={mission}
            flows={flows}
            telemetry={telemetry}
            verificationEngine={verificationEngine}
            budgetPct={budgetPct}
            webhookUrl={webhookUrl}
            scimTarget={scimTarget}
            busy={busy}
            onWebhookUrlChange={setWebhookUrl}
            onScimTargetChange={setScimTarget}
            onExecute={handleExecute}
            onInjectPotemkin={handleInjectPotemkin}
            onRegisterWebhook={handleRegisterWebhook}
            onScimRevoke={handleScimRevoke}
            onNavigateMyMissions={onNavigateMyMissions}
          />
        </div>
      )}

      {stage === 'vault' && mission && (
        <div id="panel-vault" role="tabpanel" aria-labelledby="tab-vault">
          <StageVault
            mission={mission}
            busy={busy}
            verifyResult={verifyResult}
            onVerify={handleVerifyBundle}
            onNavigateMyMissions={onNavigateMyMissions}
          />
        </div>
      )}
    </>
  );
}
