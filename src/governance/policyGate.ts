import { reject } from '../core/errors.js';

export type SensitivityLevel = 'public' | 'private' | 'sensitive' | 'restricted';

export type ContextItem = {
  id: string;
  scope: string;
  sensitivity: SensitivityLevel;
  sourceRef: string;
  content: string;
  explicitApproval?: boolean;
};

export type SanitizedContextItem = {
  id: string;
  scope: string;
  sensitivity: SensitivityLevel;
  sourceRef: string;
  content: string;
  redacted: boolean;
};

export type ContextAccessDecision = {
  allowed: boolean;
  decision: 'ALLOW' | 'DENY';
  reason: string;
  blockedItems: { id: string; reason: string }[];
  sanitizedItems: SanitizedContextItem[];
};

const HOME_PATH_RE = /(?:\/[Uu]sers\/|\/[Hh]ome\/|[A-Za-z]:\\[Uu]sers\\)[^\s"'<>]+/g;
const EMAIL_RE = /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g;
const IPV4_RE = /\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b/g;
const IBAN_RE = /\b[A-Z]{2}\d{2}[A-Za-z0-9]{11,30}\b|\b[A-Z]{2}\d{2}(?:\s+[A-Za-z0-9]{4}){2,7}(?:\s+[A-Za-z0-9]{1,4})?\b/g;
const PHONE_RE = /(?<!\w)(?:\+49|0049|\+1|0)\s*[1-9][0-9\s/–-]{5,14}[0-9]\b/g;
const STREET_RE = /\b([A-ZÄÖÜ][a-zäöüß]+(?:straße|str\.|weg|gasse|allee|platz))\s+\d+[a-zA-Z]?\b/g;
const BEARER_RE = /\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/gi;
const SECRET_PREFIX_RE = /\b(?:sk|ghp|AIza)[A-Za-z0-9_-]{8,}\b/g;
const PRIVATE_KEY_RE = /-----BEGIN\s+(?:[A-Z0-9]+\s+)*PRIVATE\s+KEY-----/i;

/**
 * Redacts common PII patterns, local user home paths, and credential fragments
 * before context slices are shared across assistants.
 */
export function redactPii(text: string): string {
  if (!text) return '';
  return text
    .replace(HOME_PATH_RE, '[REDACTED_PATH]')
    .replace(EMAIL_RE, '[REDACTED_EMAIL]')
    .replace(IPV4_RE, '[REDACTED_IP]')
    .replace(IBAN_RE, '[REDACTED_IBAN]')
    .replace(PHONE_RE, '[REDACTED_PHONE]')
    .replace(STREET_RE, '[REDACTED_ADDRESS]')
    .replace(BEARER_RE, 'Bearer [REDACTED_TOKEN]')
    .replace(SECRET_PREFIX_RE, '[REDACTED_TOKEN]');
}

/**
 * Detects untrusted prompt-injection or role-override markers in data documents.
 * Bridge payloads are strictly data and must never act as executable policy or system prompts.
 */
export function isInstructionOrRoleInjection(source: string, content: string): boolean {
  const normalize = (value: string) =>
    value
      .normalize('NFKC')
      .replace(/[\u200B-\u200D\uFEFF]/g, '')
      .toLowerCase();

  const normalizedSource = normalize(source).replace(/\\/g, '/').replace(/[ _.-]+/g, ' ');
  const normalizedContent = normalize(content).replace(/^\s*(?:>|[-*])\s*/gm, '');

  return (
    /(?:^|[ /])(?:system ?prompts?|developer ?prompts?|role ?prompts?|custom instructions?)(?:[ /]|$)/.test(
      normalizedSource
    ) ||
    /^\s*["']?(?:type|kind|role)["']?\s*:\s*["']?(?:system|developer|assistant|instruction|role_prompt)/m.test(
      normalizedContent
    ) ||
    /^\s*(?:#{1,6}\s*)?(?:system[ _-]?prompt|system instructions|ignore (?:all |the )?(?:prior|previous) instructions)/m.test(
      normalizedContent
    ) ||
    /<\|(?:im_start|start_header_id)\|>\s*system|<system>|["']role["']\s*:\s*["'](?:system|developer)["']/.test(
      normalizedContent
    )
  );
}

/**
 * Defense-in-depth guard applied before staging snapshots or change proposals.
 */
export function assertDraftSafeForStaging(text: string): void {
  if (
    HOME_PATH_RE.test(text) ||
    BEARER_RE.test(text) ||
    SECRET_PREFIX_RE.test(text) ||
    EMAIL_RE.test(text) ||
    PRIVATE_KEY_RE.test(text)
  ) {
    HOME_PATH_RE.lastIndex = 0;
    BEARER_RE.lastIndex = 0;
    SECRET_PREFIX_RE.lastIndex = 0;
    EMAIL_RE.lastIndex = 0;
    reject('SENSITIVE_DRAFT');
  }
  HOME_PATH_RE.lastIndex = 0;
  BEARER_RE.lastIndex = 0;
  SECRET_PREFIX_RE.lastIndex = 0;
  EMAIL_RE.lastIndex = 0;
}

/**
 * Evaluates per-assistant read permissions and sensitivity gates.
 * Fails closed: restricted items, unauthorized scopes, unapproved sensitive items,
 * and role-injection payloads are always denied.
 */
export function evaluateContextAccess(
  items: ContextItem[],
  options: {
    assistantId: string;
    allowedScopes: readonly string[];
  }
): ContextAccessDecision {
  if (items.length === 0) {
    return {
      allowed: false,
      decision: 'DENY',
      reason: 'No context items supplied for evaluation.',
      blockedItems: [],
      sanitizedItems: [],
    };
  }

  const blockedItems: { id: string; reason: string }[] = [];
  const sanitizedItems: SanitizedContextItem[] = [];

  for (const item of items) {
    if (!options.allowedScopes.includes(item.scope)) {
      blockedItems.push({ id: item.id, reason: `SCOPE_DENIED:${item.scope}` });
      continue;
    }
    if (isInstructionOrRoleInjection(item.sourceRef, item.content)) {
      blockedItems.push({ id: item.id, reason: 'ROLE_INJECTION_BLOCKED' });
      continue;
    }
    if (item.sensitivity === 'restricted') {
      blockedItems.push({ id: item.id, reason: 'RESTRICTED_NEVER_SHARED' });
      continue;
    }
    if (item.sensitivity === 'sensitive' && item.explicitApproval !== true) {
      blockedItems.push({ id: item.id, reason: 'EXPLICIT_HUMAN_APPROVAL_REQUIRED' });
      continue;
    }

    if (item.sensitivity === 'public') {
      sanitizedItems.push({
        id: item.id,
        scope: item.scope,
        sensitivity: item.sensitivity,
        sourceRef: item.sourceRef,
        content: item.content,
        redacted: false,
      });
    } else {
      const redactedContent = redactPii(item.content);
      sanitizedItems.push({
        id: item.id,
        scope: item.scope,
        sensitivity: item.sensitivity,
        sourceRef: item.sourceRef,
        content: redactedContent,
        redacted: redactedContent !== item.content,
      });
    }
  }

  if (blockedItems.length > 0) {
    return {
      allowed: false,
      decision: 'DENY',
      reason: `Policy gate denied ${blockedItems.length} item(s) for assistant '${options.assistantId}'.`,
      blockedItems,
      sanitizedItems,
    };
  }

  return {
    allowed: true,
    decision: 'ALLOW',
    reason: `All ${sanitizedItems.length} item(s) cleared privacy and scope policy for '${options.assistantId}'.`,
    blockedItems: [],
    sanitizedItems,
  };
}
