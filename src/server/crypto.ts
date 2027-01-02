import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  sign as cryptoSign,
  verify as cryptoVerify,
} from 'node:crypto';

/**
 * Deterministic RFC 8785-inspired canonical JSON serialization.
 * Sorts object keys recursively so hashes and Ed25519 signatures are 100% reproducible.
 */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort();
  const pairs = keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`);
  return `{${pairs.join(',')}}`;
}

export function sha256Hex(input: string | Buffer): string {
  return createHash('sha256').update(input).digest('hex');
}

export function publicKeyFingerprint(publicKeyPem: string): string {
  const der = createPublicKey(publicKeyPem).export({ type: 'spki', format: 'der' });
  return `SHA256:${sha256Hex(der).slice(0, 16)}`;
}

export function generateEd25519Keypair(): {
  publicKeyPem: string;
  privateKeyPem: string;
  fingerprint: string;
} {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  return {
    publicKeyPem,
    privateKeyPem,
    fingerprint: publicKeyFingerprint(publicKeyPem),
  };
}

export function signEd25519(payload: string, privateKeyPem: string): string {
  const key = createPrivateKey(privateKeyPem);
  const sig = cryptoSign(null, Buffer.from(payload, 'utf8'), key);
  return sig.toString('base64');
}

export function verifyEd25519(payload: string, signatureB64: string, publicKeyPem: string): boolean {
  try {
    const key = createPublicKey(publicKeyPem);
    const sigBuf = Buffer.from(signatureB64, 'base64');
    return cryptoVerify(null, Buffer.from(payload, 'utf8'), key, sigBuf);
  } catch {
    return false;
  }
}

export function validateEd25519PublicKey(publicKeyPem: string): { valid: boolean; fingerprint?: string } {
  try {
    const key = createPublicKey(publicKeyPem);
    if (key.asymmetricKeyType !== 'ed25519') {
      return { valid: false };
    }
    return { valid: true, fingerprint: publicKeyFingerprint(publicKeyPem) };
  } catch {
    return { valid: false };
  }
}

/**
 * In-memory AES-256-GCM key derivation (zero key files ever written to disk — CWE-732 clean).
 */
export class KeyEncryptionService {
  private readonly keyBytes: Buffer;

  constructor(masterSecret?: string) {
    const secret = masterSecret ?? process.env['VERDIS_MASTER_KEY'];
    const isProd = process.env['NODE_ENV'] === 'production';
    if (secret && secret.trim().length > 0) {
      if (isProd && secret.trim().length < 32) {
        throw new Error(
          'VERDIS_MASTER_KEY must be at least 32 characters when NODE_ENV=production.',
        );
      }
      this.keyBytes = createHash('sha256').update(`verdis-aes-256-gcm-v1:${secret}`).digest();
    } else {
      if (isProd) {
        throw new Error(
          'VERDIS_MASTER_KEY is mandatory when NODE_ENV=production to preserve key_vault across restarts.',
        );
      }
      // Ephemeral CSPRNG key in memory only for local dev/tests — never written to filesystem
      this.keyBytes = randomBytes(32);
    }
  }

  encrypt(plaintext: string): { ciphertextB64: string; ivB64: string; authTagB64: string } {
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', this.keyBytes, iv);
    const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
    const authTag = cipher.getAuthTag();
    return {
      ciphertextB64: encrypted.toString('base64'),
      ivB64: iv.toString('base64'),
      authTagB64: authTag.toString('base64'),
    };
  }

  decrypt(ciphertextB64: string, ivB64: string, authTagB64: string): string {
    const decipher = createDecipheriv(
      'aes-256-gcm',
      this.keyBytes,
      Buffer.from(ivB64, 'base64'),
    );
    decipher.setAuthTag(Buffer.from(authTagB64, 'base64'));
    const decrypted = Buffer.concat([
      decipher.update(Buffer.from(ciphertextB64, 'base64')),
      decipher.final(),
    ]);
    return decrypted.toString('utf8');
  }
}
