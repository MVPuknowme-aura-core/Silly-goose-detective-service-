import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { auditPayments, auditStripePaymentTraces, evidencePayload, intentDigest } from './payment-trace.mjs';

// All keys and records below are ephemeral, synthetic fixtures. No services,
// wallets, credentials, transactions or external network calls are involved.
const KINDS = ['payment', 'identity', 'authorization', 'settlement'];
const NOW = '2026-01-15T12:00:00.000Z';
const OBSERVED = '2026-01-15T11:59:00.000Z';
const EXPIRES = '2026-01-16T12:00:00.000Z';

function makeIntent(overrides = {}) {
  return {
    case_id: 'case-001',
    rail: 'stripe',
    account_ref: 'fixture-account-001',
    payee_ref: 'fixture-payee-001',
    subject_ref: 'fixture-subject-001',
    amount_minor: 500,
    currency: 'USD',
    reference: 'pi_fixture_transaction_001',
    ...overrides,
  };
}

function fixture(intent = makeIntent()) {
  const trust = {};
  const keys = {};
  for (const kind of KINDS) {
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    const issuer = `fixture-${kind}-issuer`;
    keys[issuer] = privateKey;
    trust[issuer] = {
      kind,
      rail: intent.rail,
      account_ref: intent.account_ref,
      public_key: publicKey.export({ type: 'spki', format: 'pem' }),
      valid_from: '2025-12-01T00:00:00.000Z',
      valid_until: '2026-12-01T00:00:00.000Z',
    };
  }

  function proof(kind, overrides = {}, boundIntent = intent) {
    const unsigned = {
      kind,
      issuer: `fixture-${kind}-issuer`,
      intent_digest: intentDigest(boundIntent),
      observed_at: OBSERVED,
      valid_until: EXPIRES,
      decision: 'confirmed',
      ...overrides,
    };
    return {
      ...unsigned,
      signature: sign(null, evidencePayload(unsigned), keys[unsigned.issuer]).toString('base64'),
    };
  }

  function confirmed(boundIntent = intent) {
    return KINDS.map((kind) => proof(kind, {}, boundIntent));
  }

  return { intent, trust, proof, confirmed, keys };
}

function cases(intents, evidence, trust, now = NOW) {
  const receipt = auditPayments({ intents, evidence, trust, now });
  assert.ok(Array.isArray(receipt.evidence.cases));
  return receipt.evidence.cases;
}

function held(row) {
  assert.equal(row.status, 'HOLD');
  assert.ok(Array.isArray(row.reasons));
  assert.ok(row.reasons.length > 0);
}

test('complete independently signed, account-scoped evidence verifies the matching intent', () => {
  const f = fixture();
  const [row] = cases([f.intent], f.confirmed(), f.trust);
  assert.equal(row.case_id, f.intent.case_id);
  assert.equal(row.status, 'VERIFIED');
  for (const kind of KINDS) assert.equal(row[kind], 'VERIFIED', kind);
  assert.deepEqual(row.reasons, []);
});

test('payment reference alone does not verify payment, identity, authority or settlement', () => {
  const f = fixture();
  const [row] = cases([f.intent], [], f.trust);
  held(row);
  for (const kind of KINDS) assert.equal(row[kind], 'MISSING', kind);
});

test('a signed payment without identity, authorization or settlement remains on HOLD', () => {
  const f = fixture();
  const [row] = cases([f.intent], [f.proof('payment')], f.trust);
  held(row);
  assert.equal(row.payment, 'VERIFIED');
  assert.equal(row.identity, 'MISSING');
  assert.equal(row.authorization, 'MISSING');
  assert.equal(row.settlement, 'MISSING');
});

test('properly signed pending settlement is not a verified payment outcome', () => {
  const f = fixture();
  const [row] = cases([f.intent], [
    f.proof('payment'), f.proof('identity'), f.proof('authorization'),
    f.proof('settlement', { decision: 'pending' }),
  ], f.trust);
  held(row);
  assert.equal(row.payment, 'VERIFIED');
  assert.equal(row.identity, 'VERIFIED');
  assert.equal(row.authorization, 'VERIFIED');
  assert.equal(row.settlement, 'PENDING');
});

test('a signed denial of authorization prevents a verified conclusion', () => {
  const f = fixture();
  const [row] = cases([f.intent], [
    f.proof('payment'), f.proof('identity'),
    f.proof('authorization', { decision: 'denied' }), f.proof('settlement'),
  ], f.trust);
  held(row);
  assert.equal(row.authorization, 'DENIED');
});

test('changing a signed decision after signing invalidates the evidence', () => {
  const f = fixture();
  const evidence = [
    f.proof('payment'), f.proof('identity'),
    { ...f.proof('authorization', { decision: 'denied' }), decision: 'confirmed' },
    f.proof('settlement'),
  ];
  const [row] = cases([f.intent], evidence, f.trust);
  held(row);
  assert.equal(row.authorization, 'INVALID');
});

test('changed transaction reference and amount cannot replay otherwise valid evidence', () => {
  const f = fixture();
  const evidence = f.confirmed();
  for (const mutation of [
    { reference: 'pi_fixture_transaction_other' },
    { amount_minor: 501 },
    { payee_ref: 'fixture-payee-other' },
    { subject_ref: 'fixture-subject-other' },
    { currency: 'EUR' },
  ]) {
    const changed = { ...f.intent, ...mutation };
    assert.notEqual(intentDigest(changed), intentDigest(f.intent));
    const [row] = cases([changed], evidence, f.trust);
    held(row);
    assert.notEqual(row.payment, 'VERIFIED', JSON.stringify(mutation));
  }
});

test('missing transaction reference cannot be upgraded even with matching signed attestations', () => {
  const f = fixture(makeIntent({ reference: null }));
  const [row] = cases([f.intent], f.confirmed(), f.trust);
  held(row);
});

test('duplicate rail, account and transaction reference holds both cases', () => {
  const f = fixture();
  const second = { ...f.intent, case_id: 'case-002' };
  const rows = cases([f.intent, second], [...f.confirmed(), ...f.confirmed(second)], f.trust);
  assert.equal(rows.length, 2);
  for (const row of rows) held(row);
});

test('duplicate case identifiers hold both cases even with distinct references', () => {
  const f = fixture();
  const second = { ...f.intent, reference: 'pi_fixture_transaction_002' };
  const rows = cases([f.intent, second], [...f.confirmed(), ...f.confirmed(second)], f.trust);
  assert.equal(rows.length, 2);
  for (const row of rows) held(row);
});

test('a correctly signed attestation from an untrusted issuer cannot verify a case', () => {
  const f = fixture();
  const trust = { ...f.trust };
  delete trust['fixture-identity-issuer'];
  const [row] = cases([f.intent], f.confirmed(), trust);
  held(row);
  assert.notEqual(row.identity, 'VERIFIED');
});

test('revoked trust prevents even cryptographically valid evidence from verifying a case', () => {
  const f = fixture();
  const issuer = 'fixture-authorization-issuer';
  const trust = { ...f.trust, [issuer]: { ...f.trust[issuer], revoked: true } };
  const [row] = cases([f.intent], f.confirmed(), trust);
  held(row);
  assert.equal(row.authorization, 'INVALID');
});

test('a signed non-string decision cannot coerce to the confirmed status', () => {
  const f = fixture();
  const [row] = cases([f.intent], [
    f.proof('payment'), f.proof('identity'),
    f.proof('authorization', { decision: ['confirmed'] }), f.proof('settlement'),
  ], f.trust);
  held(row);
  assert.equal(row.authorization, 'INVALID');
});

test('a duplicate reference on an invalid intent also holds its otherwise valid counterpart', () => {
  const f = fixture();
  const invalid = { ...f.intent, case_id: 'invalid-amount', amount_minor: 0 };
  const rows = cases([f.intent, invalid], f.confirmed(), f.trust);
  assert.equal(rows.length, 2);
  for (const row of rows) held(row);
});

test('a trusted payment issuer cannot attest identity', () => {
  const f = fixture();
  const [row] = cases([f.intent], [
    f.proof('payment'),
    f.proof('identity', { issuer: 'fixture-payment-issuer' }),
    f.proof('authorization'), f.proof('settlement'),
  ], f.trust);
  held(row);
  assert.notEqual(row.identity, 'VERIFIED');
});

test('wrong issuer account scope or rail scope invalidates an attestation', () => {
  const f = fixture();
  const evidence = f.confirmed();
  const issuer = 'fixture-authorization-issuer';
  for (const overrides of [{ account_ref: 'other-account' }, { rail: 'eip155:8453' }]) {
    const trust = { ...f.trust, [issuer]: { ...f.trust[issuer], ...overrides } };
    const [row] = cases([f.intent], evidence, trust);
    held(row);
    assert.notEqual(row.authorization, 'VERIFIED');
  }
});

test('expired, future-observed or not-yet-trusted attestations cannot verify', () => {
  const f = fixture();
  for (const overrides of [
    { valid_until: '2026-01-15T11:59:30.000Z' },
    { observed_at: '2026-01-15T12:01:00.000Z' },
  ]) {
    const evidence = [f.proof('payment'), f.proof('identity', overrides),
      f.proof('authorization'), f.proof('settlement')];
    const [row] = cases([f.intent], evidence, f.trust);
    held(row);
    assert.notEqual(row.identity, 'VERIFIED');
  }
  const issuer = 'fixture-identity-issuer';
  for (const overrides of [
    { valid_until: '2026-01-15T11:59:30.000Z' },
    { valid_from: '2026-01-15T12:01:00.000Z' },
  ]) {
    const trust = { ...f.trust, [issuer]: { ...f.trust[issuer], ...overrides } };
    const [row] = cases([f.intent], f.confirmed(), trust);
    held(row);
    assert.notEqual(row.identity, 'VERIFIED');
  }
});

test('a pending or denied receipt cannot be masked by a second confirmed receipt', () => {
  const f = fixture();
  for (const [decision, expected] of [['pending', 'PENDING'], ['denied', 'DENIED']]) {
    const [row] = cases([f.intent], [
      ...f.confirmed(), f.proof('settlement', { decision }),
    ], f.trust);
    held(row);
    assert.equal(row.settlement, expected);
  }
});

test('an EVM hash is scoped to the exact chain and cannot by itself establish authority', () => {
  const f = fixture(makeIntent({
    rail: 'eip155:8453',
    currency: 'native',
    reference: `0x${'ab'.repeat(32)}`,
  }));
  const [verified] = cases([f.intent], f.confirmed(), f.trust);
  assert.equal(verified.status, 'VERIFIED');

  const [hashOnly] = cases([f.intent], [], f.trust);
  held(hashOnly);
  assert.equal(hashOnly.identity, 'MISSING');
  assert.equal(hashOnly.authorization, 'MISSING');

  const [wrongChain] = cases([{ ...f.intent, rail: 'eip155:1' }], f.confirmed(), f.trust);
  held(wrongChain);
  assert.equal(wrongChain.payment, 'MISSING');
});

test('PNPK receipt redacts raw evidence and retains the read-only policy even for a verified case', () => {
  const f = fixture();
  const evidence = f.confirmed();
  const receipt = auditPayments({ intents: [f.intent], evidence, trust: f.trust, now: NOW });
  assert.equal(receipt.format, 'aura.pnpk');
  assert.equal(receipt.version, '0.1.0');
  assert.equal(receipt.openai_required, false);
  assert.equal(receipt.raw_shell_execution, false);
  assert.equal(receipt.wallet_mode, 'read-only');
  for (const action of ['raw_shell', 'push', 'deploy', 'wallet_sign', 'wallet_send', 'secret_print']) {
    assert.ok(receipt.blocked_actions.includes(action), action);
  }
  const serialized = JSON.stringify(receipt);
  for (const raw of [f.intent.reference, f.intent.account_ref, f.intent.payee_ref,
    f.intent.subject_ref, ...evidence.map((e) => e.signature)]) {
    assert.ok(!serialized.includes(raw), 'raw evidence leaked');
  }
  assert.ok(!serialized.includes('PRIVATE KEY'));
  for (const key of Object.values(f.keys)) {
    const pem = key.export({ type: 'pkcs8', format: 'pem' });
    const material = pem.split('\n')[1];
    assert.ok(!serialized.includes(material), 'private key material leaked');
  }
  assert.equal(receipt.evidence.cases[0].status, 'VERIFIED');
  assert.equal(receipt.evidence.live_enforcement_verified, false);
  assert.equal(receipt.evidence.settlement_gate, 'HOLD');
});

// Synthetic read-only processor responses for the explicitly supplied mock
// reader. No Stripe SDK, secret, network, or live requests are used.
const stripeAccount = 'acct_SYNTHETIC';
const stripeRef = 'pi_SYNTHETIC';
const stripeSession = 'cs_live_SYNTHETIC';
const stripeClaim = {
  case_id: 'case-001', amount_cents: 500, currency: 'usd', session_id: stripeSession,
};
const stripeObjects = {
  '/v1/account': { id: stripeAccount },
  [`/v1/checkout/sessions/${stripeSession}`]: {
    id: stripeSession, object: 'checkout.session', livemode: true, mode: 'payment',
    currency: 'usd', amount_total: 500, status: 'complete', payment_status: 'paid',
    payment_intent: stripeRef,
  },
  [`/v1/payment_intents/${stripeRef}`]: {
    id: stripeRef, object: 'payment_intent', livemode: true, status: 'succeeded',
    amount_received: 500, currency: 'usd', latest_charge: 'ch_SYNTHETIC',
  },
  '/v1/charges/ch_SYNTHETIC': {
    id: 'ch_SYNTHETIC', object: 'charge', livemode: true, payment_intent: stripeRef,
    status: 'succeeded', paid: true, captured: true, amount_captured: 500,
    currency: 'usd', refunded: false, amount_refunded: 0, disputed: false,
    balance_transaction: 'txn_SYNTHETIC',
  },
  '/v1/balance_transactions/txn_SYNTHETIC': {
    id: 'txn_SYNTHETIC', object: 'balance_transaction', source: 'ch_SYNTHETIC',
    currency: 'usd', amount: 500, status: 'available',
  },
};

function stripeFixture(overrides = {}) {
  return fixture(makeIntent({ account_ref: stripeAccount, reference: stripeRef,
    currency: 'USD', ...overrides }));
}

async function stripeAudit(f, { claims = [stripeClaim], patch = {},
  evidence = f.confirmed(), expectedAccount = stripeAccount } = {}) {
  const receipt = await auditStripePaymentTraces({
    intents: [f.intent], evidence, trust: f.trust, now: NOW, claims, expectedAccount,
    read: async (path) => {
      const v = { ...stripeObjects, ...patch }[path];
      if (v === undefined) throw new Error('synthetic provider path absent');
      return v;
    },
  });
  assert.ok(Array.isArray(receipt.evidence.cases));
  return receipt.evidence.cases[0];
}

test('Stripe integration verifies a signed case with an exact matching processor object chain', async () => {
  const row = await stripeAudit(stripeFixture());
  assert.equal(row.status, 'VERIFIED');
  for (const kind of KINDS) assert.equal(row[kind], 'VERIFIED');
});

test('Stripe processor match cannot replace signed identity, authorization or settlement', async () => {
  const f = stripeFixture();
  const row = await stripeAudit(f, { evidence: [f.proof('payment')] });
  held(row);
  assert.equal(row.identity, 'MISSING');
  assert.equal(row.authorization, 'MISSING');
  assert.equal(row.settlement, 'MISSING');
});

test('Stripe integration blocks a signed case when the canonical payment reference differs', async () => {
  const row = await stripeAudit(stripeFixture({ reference: 'pi_OTHER' }));
  held(row);
});

test('Stripe integration blocks processor match when signed payment amount or currency differs', async () => {
  for (const overrides of [{ amount_minor: 501 }, { currency: 'EUR' }]) {
    const row = await stripeAudit(stripeFixture(overrides));
    held(row);
  }
});

test('Stripe integration blocks account mismatch, missing claims, reversals and reader failure', async () => {
  const f = stripeFixture();
  for (const options of [
    { expectedAccount: 'acct_OTHER' },
    { claims: [] },
    { patch: { '/v1/charges/ch_SYNTHETIC': { ...stripeObjects['/v1/charges/ch_SYNTHETIC'], refunded: true } } },
    { patch: { '/v1/account': undefined } },
    { claims: [{ ...stripeClaim, case_id: 'unrelated-case' }] },
  ]) {
    const row = await stripeAudit(f, options);
    held(row);
  }
});

test('atomic amounts beyond JS safe integer range use canonical decimal strings', () => {
  const f = fixture(makeIntent({ rail: 'eip155:8453', currency: 'native',
    reference: '0x' + 'bb'.repeat(32), amount_minor: '1000000000000000000' }));
  const [row] = cases([f.intent], f.confirmed(), f.trust);
  assert.equal(row.status, 'VERIFIED');
  assert.throws(() => intentDigest({ ...f.intent, amount_minor: 1.1 }), /INVALID_INTENT/);
  assert.throws(() => intentDigest({ ...f.intent, currency: 'ETH' }), /INVALID_INTENT/);
  assert.equal(intentDigest(makeIntent({amount_minor: '500'})), intentDigest(makeIntent()));
});
