# Silly Goose Detective Service — PNPK payment tracing

An isolated, read-only SKYGRID Protocol reconciliation component. It does **not**
register an AgentKit wallet/action provider, add an execution path, or deploy.
It produces evidence-review receipts, not a command to collect or transfer funds.

## What gets verified

| Evidence axis | Required source |
| --- | --- |
| Payment | Authenticated processor records or chain-scoped transaction records matched against the exact expected payer/payee/amount/asset and reference |
| Identity | An approved identity authority's assertion binding the opaque subject to the payment actor |
| Authorization | An approved authority's independent assertion of consent/mandate for that exact intent |
| Settlement | An approved settlement authority's assertion of reconciliation to the bank deposit/payout or finalized matching on-chain transfer |

A transaction hash, card reference, wallet address, account login, checkout creation,
or processor balance entry does not by itself prove the other three axes. 
An Ethereum signature proves key control, not necessarily a person's identity or
intent. A Stripe balance that is available does not establish a bank deposit.

All four axes must have valid source-signed assertions, scoped to the same intent,
before a case can be `VERIFIED`. This means the supplied trusted evidence matches,
not that the underlying claims are independently true or that money was recovered.
Otherwise the case remains `HOLD` with separate reason codes. 
`settlement_gate` is always `HOLD`: no payment, refund, payout, transfer or trade.

## Offline tests

Node.js 20+; no package installation or credentials required:

```sh
node --test silly-goose/*.test.mjs
```

Synthetic processor records and ephemeral Ed25519 signing keys are used in tests.
No secrets, actual bank records or wallet recovery material are included.

## Integrator API

- `auditStripeClaims(claims, { read, expectedAccount })` in
  `stripe-payment-guard.mjs` correlates live-mode checkout, payment intent,
  charge and balance records through an injected authenticated GET-only reader.
  Its outcome is at most `PROCESSOR_MATCH`, never bank settlement.
- `auditPayments({ intents, evidence, trust, now })` in `payment-trace.mjs`
  verifies separately source-signed assertions and emits an `aura.pnpk` v0.1.0
  receipt. **This is an offline verifier, not a Stripe or blockchain reader.**
- `auditStripePaymentTraces({ intents, evidence, trust, now, claims, expectedAccount, read })`
  adds the Stripe processor chain check to the signed-evidence review. A
  mismatch or unavailable reader holds the case even if its signatures verify.
  Use this wrapper for Stripe investigations; it is not a payment API.

An intent is a strict record with the following fields. Values below are **synthetic only**:

```json
{
  "case_id": "case_fixture_001",
  "rail": "stripe",
  "account_ref": "acct_fixture",
  "payee_ref": "payee_fixture",
  "subject_ref": "subject_fixture",
  "amount_minor": 500,
  "currency": "USD",
  "reference": "pi_fixture_001"
}
```

Use a random opaque case identifier and tokenized subject/payee references, not names,
emails or full payment details. Canonical Stripe reference is the payment-intent ID
(not a checkout session). A missing reference is `null`. EVM uses the exact
`eip155:<chainId>` and lower-case 32-byte transaction hash, asset-specific atomic
units (positive integer, or canonical decimal string for large amounts; no floats)
and a canonical asset identifier (e.g. native or contract address namespace, not
an ambiguous ticker). This version supports one case per chain transaction;
multi-transfer/event-index reconciliation requires a later schema.

Operators must provision and protect a separate registry keyed by issuer with
`kind`, `rail`, `account_ref`, Ed25519 PEM `public_key`, UTC `valid_from`, UTC
`valid_until`, and optional `revoked: true`. Do not populate this registry from
untrusted evidence. Keys should be separately controlled for each evidence role;
the same organization may operate more than one role, so independence must be
established by operational policy.

Each source evidence record contains exactly `kind`, `issuer`, `intent_digest`,
`observed_at`, `valid_until`, `decision` and base64 Ed25519 `signature`.
Kinds: payment, identity, authorization, settlement. Decisions: confirmed,
pending, denied. `intentDigest` and `evidencePayload` export the domain-separated
canonical bytes/digest contract for a separate authorized attestation service.
Use a trusted UTC clock; revoked, expired, future, mismatched, unknown and
tampered evidence fails closed. Pending or conflicting evidence holds a case.

Receipts expose case aliases, intent digests, status/reason codes, and signed
evidence digests with issuer/observation metadata. Retain underlying signed
evidence privately to reverify. A receipt is not itself a signature or
authorization, and is **not** suitable for unconditional public publication.
No PAN, CVV, private key, recovery phrase or raw identity records belong in inputs,
receipts, logs or the repository. Digests are not anonymization.

## Production blockers

1. Connect only authorized read-only provider/bank/chain data sources. No live
   connector or source attestation issuer is supplied. Confirm each identity
   and authorization issuer's scope, consent, revocation and key provenance.
2. Persist cross-batch deduplication, retention and reconciliation in an
   operator-approved private store. Current duplicate checks are batch-local.
3. Match bank deposits and payout evidence separately; for EVM independently
   verify chain, asset contract, transfer event/value, confirmations/finality
   and reorg handling before accepting a source attestation.
4. Review compliance and privacy requirements before real use. Receipt review is
   not an identity lookup service, a chargeback decision or proof of theft.

Sources: [Ethereum transaction evidence](https://ethereum.org/developers/docs/data-and-analytics/block-explorers/),
[Stripe payout reconciliation](https://support.stripe.com/questions/find-what-transactions-were-included-in-or-impacted-a-payout-amount).
