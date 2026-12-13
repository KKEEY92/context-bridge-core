import crypto from 'node:crypto';
import { reject } from './errors.js';

/**
 * Computes the lowercase hexadecimal SHA-256 digest of a Buffer or UTF-8 string.
 */
export const sha256 = (data: Buffer | string): string =>
  crypto.createHash('sha256').update(data).digest('hex');

/**
 * Serializes any JSON-compatible value into deterministic, sorted-key canonical JSON
 * terminated by a single newline.
 */
export function canonical(value: unknown): string {
  const sort = (v: unknown): unknown => {
    if (Array.isArray(v)) return v.map(sort);
    if (v && typeof v === 'object') {
      const record = v as Record<string, unknown>;
      return Object.fromEntries(
        Object.keys(record)
          .sort()
          .map((key) => [key, sort(record[key])])
      );
    }
    return v;
  };
  return `${JSON.stringify(sort(value))}\n`;
}

/**
 * Computes the SHA-256 fingerprint of an Ed25519 SPKI public key PEM block.
 * Rejects private keys, malformed PEM blocks, and non-Ed25519 keys.
 */
export function keyFingerprint(pem: string): string {
  if (
    !pem.startsWith('-----BEGIN PUBLIC KEY-----\n') ||
    !pem.trimEnd().endsWith('-----END PUBLIC KEY-----')
  ) {
    reject('INVALID_KEY');
  }
  try {
    const key = crypto.createPublicKey(pem);
    if (key.asymmetricKeyType !== 'ed25519') {
      return reject('INVALID_KEY');
    }
    return sha256(key.export({ type: 'spki', format: 'der' }));
  } catch {
    return reject('INVALID_KEY');
  }
}

/**
 * Signs the canonical JSON representation of a payload using an Ed25519 private key.
 */
export function signCanonicalPayload(payload: unknown, privateKey: crypto.KeyObject): string {
  return crypto.sign(null, Buffer.from(canonical(payload)), privateKey).toString('base64');
}

/**
 * Verifies a base64-encoded Ed25519 detached signature against a canonical JSON payload.
 */
export function verifyCanonicalSignature(
  payload: unknown,
  signatureBase64: string,
  publicKeyPem: string
): boolean {
  try {
    return crypto.verify(
      null,
      Buffer.from(canonical(payload)),
      publicKeyPem,
      Buffer.from(signatureBase64, 'base64')
    );
  } catch {
    return false;
  }
}
