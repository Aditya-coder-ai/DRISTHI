/**
 * Defense-in-depth redaction helpers for Threat Intelligence & Security Alert surfaces.
 * Builds on `bridgeCore.ts` redactPayload while preserving benign prose words (e.g., "Password Guessing")
 * and scrubbing embedded DRISHTI token prefixes, bearer tokens, credential assignments, and opaque secrets.
 */

import { redactPayload } from '../lib/bridgeCore';

const DRISHTI_TOKEN_RE = /drishti_(?:ing|edl)_[A-Za-z0-9_-]{6,}/gi;
const BEARER_RE = /\b(Bearer)\s+[A-Za-z0-9._~+/-]{6,}/gi;
const KV_SECRET_RE = /\b(password|passwd|secret|api[_-]?key|auth[_-]?token|access[_-]?key|token_value|connection_string)\s*([:=])\s*(?:"[^"]*"|'[^']*'|[^\s,;]+)/gi;
const LONG_OPAQUE_RE = /\b[A-Za-z0-9_-]{32,}\b/g;

export function redactIntelText(value: unknown, fallback = '', maxLen = 512): string {
  if (typeof value !== 'string') return fallback;
  let cleaned = value
    .replace(/[\u0000-\u001f\u007f]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  if (!cleaned) return fallback;

  cleaned = cleaned
    .replace(DRISHTI_TOKEN_RE, '[redacted]')
    .replace(BEARER_RE, '$1 [redacted]')
    .replace(KV_SECRET_RE, '$1$2[redacted]')
    .replace(LONG_OPAQUE_RE, '[redacted]');

  return cleaned.length > maxLen ? `${cleaned.slice(0, maxLen - 1)}…` : cleaned;
}

export function redactIntelValue(value: unknown, depth = 0): unknown {
  if (depth > 4) return '[truncated]';
  if (value === null || value === undefined) return value;
  if (typeof value === 'string') return redactIntelText(value, '', 260);
  if (typeof value !== 'object') return value;
  if (Array.isArray(value)) {
    return value.slice(0, 20).map((item) => redactIntelValue(item, depth + 1));
  }
  const base = redactPayload(value, depth) as Record<string, unknown>;
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(base)) {
    out[k] = typeof v === 'string' ? redactIntelText(v, '', 260) : redactIntelValue(v, depth + 1);
  }
  return out;
}

export function extractRuleIdsFromEvidence(evidence: Record<string, unknown> | null | undefined): string[] {
  if (!evidence || typeof evidence !== 'object') return [];
  const ids = new Set<string>();
  const addOne = (raw: unknown) => {
    if (typeof raw === 'string' && raw.trim()) ids.add(redactIntelText(raw, '', 64));
  };
  addOne(evidence.rule_id);
  for (const key of ['rule_ids', 'matched_rule_ids', 'rules']) {
    const val = evidence[key];
    if (Array.isArray(val)) {
      val.forEach(addOne);
    }
  }
  return [...ids];
}
