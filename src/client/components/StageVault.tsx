import { motion } from 'motion/react';
import { AlertTriangle, CheckCircle2 } from 'lucide-react';
import type { MissionRecord } from '../../shared/types';

interface StageVaultProps {
  mission: MissionRecord;
  busy: boolean;
  verifyResult: {
    valid: boolean;
    reason: string;
    computedSha256: string;
    expectedSha256: string;
    tampered: boolean;
  } | null;
  onVerify: (mutateOneByte: boolean) => void;
  onNavigateMyMissions: () => void;
}

export function StageVault({
  mission,
  busy,
  verifyResult,
  onVerify,
  onNavigateMyMissions,
}: StageVaultProps) {
  return (
    <section className="panel" aria-label="Offline Proof Vault and Anti-Tamper Verification">
      <div className="panel-header">
        <div>
          <h2 className="panel-title">Offline Proof Vault (verdis.proof.v1)</h2>
          <p className="panel-desc">
            Canonical JSON + Ed25519 proof bundle verifiable offline. Mutating even 1 byte immediately fails cryptographic verification.
          </p>
        </div>
        {mission.proofBundle && (
          <div className="btn-row">
            <motion.button
              whileTap={{ scale: 0.97 }}
              type="button"
              className="btn btn-primary"
              disabled={busy}
              onClick={() => onVerify(false)}
            >
              <CheckCircle2 size={16} />
              Verify Offline (Ed25519)
            </motion.button>
            <button
              type="button"
              className="btn btn-danger"
              disabled={busy}
              onClick={() => onVerify(true)}
            >
              <AlertTriangle size={16} />
              Simulate 1-Byte Tamper
            </button>
          </div>
        )}
      </div>

      {!mission.proofBundle ? (
        <div className="banner banner-warning">
          <span>
            Proof bundle seals automatically once all flows are PROVEN and pending Human Decisions are signed in My Missions.
          </span>
          <button type="button" className="btn btn-secondary btn-sm" onClick={onNavigateMyMissions}>
            Go to My Missions
          </button>
        </div>
      ) : (
        <>
          {verifyResult && (
            <div className={`banner ${verifyResult.valid ? 'banner-success' : 'banner-danger'}`}>
              <div>
                <strong>
                  {verifyResult.valid ? 'VERIFIED OFFLINE' : '1-BYTE TAMPER DETECTED'} — {verifyResult.reason}
                </strong>
                <div className="mono verify-detail">
                  Expected: {verifyResult.expectedSha256} | Computed: {verifyResult.computedSha256}
                </div>
              </div>
            </div>
          )}

          <pre className="proof-pre">{JSON.stringify(mission.proofBundle, null, 2)}</pre>
        </>
      )}
    </section>
  );
}
