import { spawn } from 'node:child_process';
import type { VerificationEvidence } from '../shared/types.js';
import { sha256Hex } from './crypto.js';

export interface VerificationRequest {
  missionId: string;
  flowCode: string;
  mode: string;
  claimSummary: string;
  artifactContent: string;
}

export interface VerificationEnginePort {
  readonly engineName: 'BUILTIN_SANDBOX' | 'EXTERNAL_CLI';
  verifyFlow(req: VerificationRequest): Promise<VerificationEvidence>;
}

const POTEMKIN_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: 'POTEMKIN_TODO_MARKER', regex: /\b(TODO|FIXME|XXX)\b/i },
  { label: 'POTEMKIN_NOT_IMPLEMENTED', regex: /not\s+implemented|unimplemented/i },
  { label: 'POTEMKIN_STUB_RETURN', regex: /\b(stub|placeholder|mock_only|fake_pass|dummy_impl)\b/i },
  { label: 'POTEMKIN_EMPTY_BODY', regex: /=>\s*\{\s*\}\s*;?$/m },
];

/**
 * Built-in deterministic verification sandbox for standalone out-of-the-box operation (e.g. Fly.io).
 * Audits claim-vs-proof integrity and rejects Potemkin/stubbed artifacts.
 */
export class BuiltinSandboxVerificationEngine implements VerificationEnginePort {
  public readonly engineName = 'BUILTIN_SANDBOX' as const;

  async verifyFlow(req: VerificationRequest): Promise<VerificationEvidence> {
    const start = Date.now();
    const content = req.artifactContent.trim();
    const artifactSha256 = `sha256:${sha256Hex(content)}`;
    const findings: string[] = [];

    if (content.length < 32) {
      findings.push('ARTIFACT_TOO_SHORT: Artifact lacks substantive verifiable implementation.');
    }

    for (const rule of POTEMKIN_PATTERNS) {
      if (rule.regex.test(content)) {
        findings.push(
          `${rule.label}: Detected unverified stub or placeholder pattern despite claim "${req.claimSummary}".`,
        );
      }
    }

    if (findings.length === 0 && !/(export\s+|function\s+|const\s+|class\s+)/.test(content)) {
      findings.push('NO_EXECUTABLE_CONTRACT: Artifact does not export a verifiable symbol or contract.');
    }

    return {
      engine: this.engineName,
      status: findings.length === 0 ? 'PROVEN' : 'POTEMKIN_REJECTED',
      artifactSha256,
      findings,
      checkedAt: new Date().toISOString(),
      durationMs: Math.max(1, Date.now() - start),
    };
  }
}

/**
 * Sanitizes process environment before spawning an external verification binary (CWE-526).
 * Strips all secrets (VERDIS_MASTER_KEY, API tokens, credentials) and passes only minimal POSIX keys.
 */
export function buildSanitizedChildEnv(): NodeJS.ProcessEnv {
  const safeKeys = ['PATH', 'HOME', 'TMPDIR', 'LANG', 'LC_ALL', 'NO_COLOR'] as const;
  const clean: NodeJS.ProcessEnv = {};
  for (const key of safeKeys) {
    const val = process.env[key];
    if (typeof val === 'string' && val.length > 0) {
      clean[key] = val;
    }
  }
  return clean;
}

/**
 * Out-of-process VerificationEnginePort adapter invoking VERDIS_ENGINE_BIN without a shell.
 * Streams JSON payload over stdin (avoiding argv leakage and OS ARG_MAX limits) with sanitized env (CWE-526).
 */
export class ExternalCliVerificationEngine implements VerificationEnginePort {
  public readonly engineName = 'EXTERNAL_CLI' as const;
  private readonly binaryPath: string;
  private readonly timeoutMs: number;

  constructor(binaryPath: string, timeoutMs = 15_000) {
    this.binaryPath = binaryPath;
    this.timeoutMs = timeoutMs;
  }

  async verifyFlow(req: VerificationRequest): Promise<VerificationEvidence> {
    const start = Date.now();
    const artifactSha256 = `sha256:${sha256Hex(req.artifactContent.trim())}`;
    const payload = JSON.stringify({
      protocolVersion: 'verdis.verifier.v1',
      missionId: req.missionId,
      flowCode: req.flowCode,
      mode: req.mode,
      claimSummary: req.claimSummary,
      artifactContent: req.artifactContent,
    });

    try {
      const stdout = await new Promise<string>((resolve, reject) => {
        const child = spawn(this.binaryPath, ['verify-stdin'], {
          env: buildSanitizedChildEnv(),
          shell: false,
          stdio: ['pipe', 'pipe', 'pipe'],
        });

        let out = '';
        let errOut = '';
        let settled = false;

        const timer = setTimeout(() => {
          if (!settled) {
            settled = true;
            child.kill('SIGKILL');
            reject(new Error(`External verifier timed out after ${this.timeoutMs}ms`));
          }
        }, this.timeoutMs);

        child.stdout.on('data', (chunk: Buffer) => {
          out += chunk.toString('utf8');
        });
        child.stderr.on('data', (chunk: Buffer) => {
          errOut += chunk.toString('utf8');
        });
        child.on('error', (err) => {
          if (!settled) {
            settled = true;
            clearTimeout(timer);
            reject(err);
          }
        });
        child.on('close', (code) => {
          if (!settled) {
            settled = true;
            clearTimeout(timer);
            if (code === 0) {
              resolve(out);
            } else {
              reject(new Error(`External verifier exited with code ${code}: ${errOut.trim()}`));
            }
          }
        });

        child.stdin.write(payload, 'utf8');
        child.stdin.end();
      });

      const parsed = JSON.parse(stdout.trim()) as {
        status?: 'PROVEN' | 'POTEMKIN_REJECTED';
        findings?: string[];
      };

      const status = parsed.status === 'PROVEN' ? 'PROVEN' : 'POTEMKIN_REJECTED';
      return {
        engine: this.engineName,
        status,
        artifactSha256,
        findings: Array.isArray(parsed.findings) ? parsed.findings : [],
        checkedAt: new Date().toISOString(),
        durationMs: Math.max(1, Date.now() - start),
      };
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      return {
        engine: this.engineName,
        status: 'POTEMKIN_REJECTED',
        artifactSha256,
        findings: [`EXTERNAL_ENGINE_ERROR: ${message}`],
        checkedAt: new Date().toISOString(),
        durationMs: Math.max(1, Date.now() - start),
      };
    }
  }
}

export function createVerificationEngine(overrideBin?: string): VerificationEnginePort {
  const bin = overrideBin ?? process.env['VERDIS_ENGINE_BIN'];
  if (bin && bin.trim().length > 0) {
    return new ExternalCliVerificationEngine(bin.trim());
  }
  return new BuiltinSandboxVerificationEngine();
}
