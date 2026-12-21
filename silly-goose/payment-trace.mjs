// Read-only PNPK payment evidence verifier. No network, wallet or payment actions.
import { createHash, createPublicKey, verify } from 'node:crypto';
import { auditStripeClaims } from './stripe-payment-guard.mjs';

const INTENT = [
  'case_id', 'rail', 'account_ref', 'payee_ref', 'subject_ref',
  'amount_minor', 'currency', 'reference',
];
const FIELDS = [
  'kind', 'issuer', 'intent_digest', 'observed_at', 'valid_until', 'decision',
];
const KINDS = ['payment', 'identity', 'authorization', 'settlement'];
const DECISIONS = { confirmed: 'VERIFIED', pending: 'PENDING', denied: 'DENIED' };
const token = v => typeof v === 'string' && /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/.test(v);
const digest = v => typeof v === 'string' && /^[a-f0-9]{64}$/.test(v);
const iso = v => {
  if (typeof v !== 'string' || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{3})?Z$/.test(v)) return NaN;
  const n = Date.parse(v);
  return Number.isFinite(n) && new Date(n).toISOString() ===
    (v.length === 20 ? v.replace('Z', '.000Z') : v) ? n : NaN;
};
const record = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const own = (obj, k) => Object.hasOwn(obj, k);
const exact = (obj, keys) => record(obj) && Object.keys(obj).length === keys.length &&
  keys.every(k => own(obj, k));
const scopedRail = v => v === 'stripe' || (typeof v === 'string' && /^eip155:[1-9][0-9]{0,19}$/.test(v));
const referenceValid = (rail, ref) => ref === null ||
  (rail === 'stripe' ? typeof ref === 'string' && /^pi_[A-Za-z0-9_]{1,100}$/.test(ref)
    : typeof ref === 'string' && /^0x[0-9a-f]{64}$/.test(ref));
const amountValid = v => (Number.isSafeInteger(v) && v > 0) ||
  (typeof v === 'string' && /^[1-9][0-9]{0,77}$/.test(v));
const validIntent = i => exact(i, INTENT) && token(i.case_id) && /^case[-_]/.test(i.case_id) && scopedRail(i.rail) &&
  token(i.account_ref) && token(i.payee_ref) && token(i.subject_ref) &&
  amountValid(i.amount_minor) &&
  typeof i.currency === 'string' && (i.rail === 'stripe' ? /^[A-Z]{3}$/.test(i.currency) : /^(?:native|erc20:0x[0-9a-f]{40})$/.test(i.currency)) &&
  referenceValid(i.rail, i.reference);

// Fixed field order and a versioned domain prevent ambiguous serialization.
// Intended for this schema, not a general JSON canonicalization standard.
const bytes = (domain, obj, fields) =>
  Buffer.from(JSON.stringify([domain, ...fields.map(k => obj[k])]), 'utf8');

export function intentDigest(intent) {
  if (!validIntent(intent)) throw new TypeError('INVALID_INTENT');
  return createHash('sha256').update(bytes('silly-goose:payment-intent:v1', { ...intent, amount_minor: String(intent.amount_minor) }, INTENT)).digest('hex');
}

export function evidencePayload(evidence) {
  if (!exact(evidence, FIELDS) && !exact(evidence, [...FIELDS, 'signature'])) {
    throw new TypeError('INVALID_EVIDENCE_SCHEMA');
  }
  return bytes('silly-goose:payment-evidence:v1', evidence, FIELDS);
}

function checkEvidence(e, intent, trust, clock) {
  if (!exact(e, [...FIELDS, 'signature']) || !token(e.issuer) || !digest(e.intent_digest) ||
      !KINDS.includes(e.kind) || typeof e.decision !== 'string' || !own(DECISIONS, e.decision) ||
      typeof e.signature !== 'string' || !/^[A-Za-z0-9+/]{86}==$/.test(e.signature)) {
    return 'INVALID';
  }
  const key = own(trust, e.issuer) ? trust[e.issuer] : null;
  if (!record(key) || key.kind !== e.kind || key.rail !== intent.rail ||
      key.account_ref !== intent.account_ref || key.revoked === true) return 'INVALID';
  const observed = iso(e.observed_at), expires = iso(e.valid_until);
  const keyFrom = iso(key.valid_from), keyUntil = iso(key.valid_until);
  if (![observed, expires, keyFrom, keyUntil, clock].every(Number.isFinite) ||
      observed > clock || observed >= expires || clock >= expires ||
      keyFrom > observed || clock >= keyUntil || expires > keyUntil) return 'INVALID';
  try {
    // Accept only pinned Ed25519 public keys, never private keys supplied with evidence.
    if (typeof key.public_key !== 'string' || !key.public_key.startsWith('-----BEGIN PUBLIC KEY-----')) return 'INVALID';
    const publicKey = createPublicKey(key.public_key);
    if (publicKey.asymmetricKeyType !== 'ed25519') return 'INVALID';
    const signature = Buffer.from(e.signature, 'base64');
    if (signature.length !== 64 || signature.toString('base64') !== e.signature ||
        !verify(null, evidencePayload(e), publicKey, signature)) return 'INVALID';
    return DECISIONS[e.decision];
  } catch {
    return 'INVALID';
  }
}

function summarize(states) {
  if (!states.length) return 'MISSING';
  if (states.includes('DENIED')) return 'DENIED';
  if (states.includes('INVALID')) return 'INVALID';
  if (states.includes('PENDING')) return 'PENDING'; // conflicting/pending claims do not clear a hold
  return 'VERIFIED';
}
function tally(values) {
  const result = new Map();
  for (const v of values) if (v !== null) result.set(v, (result.get(v) ?? 0) + 1);
  return result;
}
const paymentKey = i => i.reference === null ? null : JSON.stringify(
  i.rail === 'stripe' ? [i.rail, i.account_ref, i.reference] : [i.rail, i.reference]);

/**
 * Caller provides expected intents and source-signed evidence from authorized reads.
 * The trust registry and UTC clock must be provisioned outside the evidence bundle.
 * VERIFIED is an evidence-set conclusion, not permission to move money or recover funds.
 */
export function auditPayments({ intents, evidence = [], trust = {}, now = new Date().toISOString() } = {}) {
  if (!Array.isArray(intents) || !Array.isArray(evidence) || !record(trust) ||
      !Number.isFinite(iso(now))) throw new TypeError('INVALID_AUDIT_INPUT');
  const valid = intents.filter(validIntent);
  const caseCounts = tally(intents.map(i => record(i) && token(i.case_id) && /^case[-_]/.test(i.case_id) ? i.case_id : null));
  const refCounts = tally(intents.map(i => record(i) && scopedRail(i.rail) &&
    token(i.account_ref) && referenceValid(i.rail, i.reference) ? paymentKey(i) : null));
  const knownDigests = new Set(valid.map(intentDigest));
  const unmatched = evidence.filter(e => !record(e) || !knownDigests.has(e.intent_digest)).length;
  const clock = iso(now);
  const cases = intents.map((i, index) => {
    const row = { case_id: record(i) && token(i.case_id) && /^case[-_]/.test(i.case_id) ? i.case_id : 'invalid-case-' + (index + 1),
      status: 'HOLD', payment: 'MISSING', identity: 'MISSING',
      authorization: 'MISSING', settlement: 'MISSING', reasons: [] };
    if (!validIntent(i)) {
      row.reasons.push('INVALID_INTENT');
      return row;
    }
    const hash = intentDigest(i);
    row.intent_digest = hash;
    row.evidence_refs = [];
    const scoped = evidence.filter(e => record(e) && e.intent_digest === hash);
    for (const kind of KINDS) {
      const states = scoped.filter(e => e.kind === kind).map(e => {
        const state = checkEvidence(e, i, trust, clock);
        if (state !== 'INVALID') {
          // Digest the exact signed statement plus signature; keep the evidence privately.
          const sha256 = createHash('sha256').update(evidencePayload(e)).update(Buffer.from(e.signature, 'base64')).digest('hex');
          row.evidence_refs.push({ kind, sha256, state, issuer: e.issuer,
            observed_at: e.observed_at, valid_until: e.valid_until });
        }
        return state;
      });
      row[kind] = summarize(states);
    }
    if (i.reference === null) {
      row.payment = 'MISSING';
      row.settlement = 'MISSING';
      row.reasons.push('TRANSACTION_REFERENCE_MISSING');
    }
    if (caseCounts.get(i.case_id) > 1) row.reasons.push('DUPLICATE_CASE');
    if (i.reference !== null && refCounts.get(paymentKey(i)) > 1) row.reasons.push('DUPLICATE_TRANSACTION');
    if (scoped.some(e => !KINDS.includes(e.kind))) row.reasons.push('UNKNOWN_EVIDENCE_KIND');
    for (const kind of KINDS) if (row[kind] !== 'VERIFIED') row.reasons.push(kind.toUpperCase() + '_' + row[kind]);
    if (!row.reasons.length) row.status = 'VERIFIED';
    return row;
  });
  // Receipts contain only opaque case identifiers, digest and statuses. Do not
  // include private keys, full bank/card/account/wallet data, or signed raw evidence.
  return {
    format: 'aura.pnpk', version: '0.1.0',
    name: 'Silly Goose payment evidence review', purpose: 'Trace and reconcile expected payments',
    created_at: now, created_by: 'Silly Goose Detective Service offline verifier v1',
    mode: 'local', openai_required: false, raw_shell_execution: false, wallet_mode: 'read-only',
    permitted_actions: ['read_authorized_evidence', 'verify_signatures', 'record_receipt'],
    blocked_actions: ['raw_shell', 'push', 'deploy', 'wallet_sign', 'wallet_send', 'secret_print',
      'payment', 'refund', 'payout', 'trade', 'bank_transfer'],
    inputs: ['Private expected payment intents', 'Source-signed evidence', 'Pinned public-key registry'],
    expected_outputs: ['Per-case payment, identity, authorization and settlement states'],
    proof_files: [],
    checkpoint_recommendation: 'Reconcile holds with authorized sources; persist reference deduplication across batches before live use.',
    evidence: { cases, unmatched_evidence_count: unmatched,
      verified_case_count: cases.filter(c => c.status === 'VERIFIED').length,
      held_case_count: cases.filter(c => c.status === 'HOLD').length,
      settlement_gate: 'HOLD', batch_only: true, live_enforcement_verified: false },
  };
}

/**
 * Correlate separately signed attestations with the existing Stripe guard.
 * read(path) MUST be an operator-configured, authenticated, GET-only reader
 * for the expected account. This function never converts a processor match
 * into an authorization, identity or bank-settlement assertion.
 */
export async function auditStripePaymentTraces({
  intents, evidence = [], trust = {}, now = new Date().toISOString(), claims, expectedAccount, read,
} = {}) {
  const receipt = auditPayments({ intents, evidence, trust, now });
  const processorResults = await auditStripeClaims(claims, { expectedAccount, read });
  const rows = receipt.evidence.cases;
  for (let n = 0; n < rows.length; n += 1) {
    const row = rows[n], intent = intents[n];
    const matches = processorResults.filter(r => r.case_id === row.case_id);
    const match = matches.length === 1 ? matches[0] : null;
    row.processor = 'UNVERIFIED';
    if (validIntent(intent) && intent.rail === 'stripe' &&
        intent.account_ref === expectedAccount && intent.currency === 'USD' &&
        match?.status === 'PROCESSOR_MATCH' &&
        match.canonical_ref === expectedAccount + ':' + intent.reference &&
        String(match.confirmed_processor_gross_cents) === String(intent.amount_minor)) {
      row.processor = 'MATCHED';
      row.processor_balance_status = match.balance_status;
    } else {
      row.status = 'HOLD';
      if (row.payment === 'VERIFIED') row.payment = 'INVALID';
      row.reasons.push('PROCESSOR_CHAIN_UNVERIFIED');
    }
  }
  receipt.evidence.verified_case_count = rows.filter(c => c.status === 'VERIFIED').length;
  receipt.evidence.held_case_count = rows.filter(c => c.status === 'HOLD').length;
  return receipt;
}
