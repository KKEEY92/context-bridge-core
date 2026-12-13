import { keyFingerprint } from '../core/crypto.js';
import { reject } from '../core/errors.js';
import { readSafe } from '../core/fsSafe.js';
import { BridgeReader } from '../core/reader.js';
import { parsePolicy, type BridgeEvent, type Policy } from '../core/schemas.js';
import { LocalTransport, type Transport } from '../core/transport.js';

export type BridgeHostOptions = {
  observe?: (event: BridgeEvent) => void;
  consumer: string;
  policyPath: string;
  stateRoot: string;
  now?: () => number;
  transport: { kind: 'local'; root: string } | { kind: 'custom'; instance: Transport };
};

/**
 * Explicit host binding for a BridgeReader. Pins `destination_folder_id` across
 * policy reloads so a running host never silently rebinds to a different store.
 */
export async function createBridgeReader(options: BridgeHostOptions): Promise<BridgeReader> {
  const policyProvider = async () =>
    parsePolicy(JSON.parse((await readSafe(options.policyPath)).toString('utf8')));
  const initialPolicy = await policyProvider();
  const transport =
    options.transport.kind === 'local'
      ? new LocalTransport(options.transport.root)
      : options.transport.instance;

  const boundPolicy = async () => {
    const current = await policyProvider();
    if (current.destination_folder_id !== initialPolicy.destination_folder_id) {
      reject('DESTINATION_MISMATCH');
    }
    return current;
  };

  return new BridgeReader(
    transport,
    options.stateRoot,
    options.consumer,
    boundPolicy,
    options.now,
    options.observe
  );
}

/**
 * Configuration-only diagnostic check (`doctor`). Never writes consumer state
 * or contacts any external transport.
 */
export function inspectBridgePolicy(policy: Policy, consumer: string, document?: string) {
  const blockers: string[] = [];
  const profile = policy.consumers.find((c) => c.consumer_id === consumer);
  const activeKeys = policy.keys.filter((k) => k.status === 'active');

  if (!activeKeys.length) blockers.push('SIGNING_KEY_MISSING');
  for (const key of activeKeys) {
    try {
      if (keyFingerprint(key.public_key_pem) !== key.fingerprint) {
        blockers.push('UNTRUSTED_SIGNING_KEY');
      }
    } catch {
      blockers.push('INVALID_SIGNING_KEY');
    }
  }
  if (!policy.genesis_release_sha256) blockers.push('TRUST_ANCHOR_MISSING');
  if (!policy.human_grants.length) blockers.push('HUMAN_APPROVAL_MISSING');
  if (!profile?.enabled) blockers.push('CONSUMER_NOT_AUTHORIZED');
  if (
    profile &&
    (!profile.scopes.length ||
      !profile.document_ids.length ||
      (document && !profile.document_ids.includes(document)))
  ) {
    blockers.push('DOCUMENT_OR_SCOPE_NOT_AUTHORIZED');
  }

  return {
    configuration_ready: blockers.length === 0,
    live_access_verified: false,
    release_verified: false,
    consumer_id: consumer,
    enabled: profile?.enabled ?? false,
    document_ids: profile?.document_ids ?? [],
    scopes: profile?.scopes ?? [],
    active_signing_keys: activeKeys.length,
    human_grants: policy.human_grants.length,
    blockers: [...new Set(blockers)],
    next_verification: 'read_signed_release_with_actual_consumer',
  };
}
