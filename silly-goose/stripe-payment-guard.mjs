// Proposed SKYGRID Protocol reconciliation guard. GET-only; no wallet, payout,
// payment creation or accounting mutation. Currency scope: USD integer cents.
// An authenticated Stripe reader must be supplied by the integrating service.
const id = (value, prefix) => typeof value === 'string' && new RegExp('^'+prefix+'[A-Za-z0-9_]+$').test(value);
const hold = (row, reason) => ({case_id:row?.case_id ?? null,status:'HOLD',reason,confirmed_processor_gross_cents:0,bank_settlement:'UNVERIFIED'});
export async function auditStripeClaims(claims, {read, expectedAccount}) {
  if (!Array.isArray(claims) || typeof read !== 'function' || !id(expectedAccount,'acct_')) throw new TypeError('Valid claims, authorized reader and expected account required');
  let account;
  try { account = await read('/v1/account'); } catch { return claims.map(r=>hold(r,'ACCOUNT_READ_FAILED')); }
  if (account?.id !== expectedAccount) return claims.map(r=>hold(r,'ACCOUNT_MISMATCH'));
  const results = [];
  for (const row of claims) {
    if (!row || typeof row.case_id !== 'string' || !row.case_id.trim() || !Number.isSafeInteger(row.amount_cents) || row.amount_cents <= 0 || row.currency !== 'usd') {results.push(hold(row,'INVALID_CLAIM'));continue;}
    if (!id(row.session_id,'cs_live_')) {results.push(hold(row,'MISSING_OR_NONLIVE_SESSION_ID'));continue;}
    try {
      const s = await read('/v1/checkout/sessions/'+row.session_id);
      if (s?.id !== row.session_id || s.object !== 'checkout.session' || s.livemode !== true || s.mode !== 'payment' || s.currency !== row.currency || s.amount_total !== row.amount_cents) {results.push(hold(row,'SESSION_MISMATCH'));continue;}
      if (s.status !== 'complete' || s.payment_status !== 'paid' || !id(s.payment_intent,'pi_')) {results.push(hold(row,'PAYMENT_NOT_CONFIRMED'));continue;}
      const p = await read('/v1/payment_intents/'+s.payment_intent);
      if (p?.id !== s.payment_intent || p.object !== 'payment_intent' || p.livemode !== true || p.status !== 'succeeded' || p.amount_received !== row.amount_cents || p.currency !== row.currency || !id(p.latest_charge,'ch_')) {results.push(hold(row,'INTENT_MISMATCH_OR_UNCONFIRMED'));continue;}
      const c = await read('/v1/charges/'+p.latest_charge);
      if (c?.id !== p.latest_charge || c.object !== 'charge' || c.livemode !== true || c.payment_intent !== p.id || c.status !== 'succeeded' || c.paid !== true || c.captured !== true || c.amount_captured !== row.amount_cents || c.currency !== row.currency || c.refunded !== false || c.amount_refunded !== 0 || c.disputed !== false || !id(c.balance_transaction,'txn_')) {results.push(hold(row,'CHARGE_MISMATCH_OR_REVERSED'));continue;}
      const b = await read('/v1/balance_transactions/'+c.balance_transaction);
      if (b?.id !== c.balance_transaction || b.object !== 'balance_transaction' || b.source !== c.id || b.currency !== row.currency || b.amount !== row.amount_cents || !['available','pending'].includes(b.status)) {results.push(hold(row,'BALANCE_TRANSACTION_MISMATCH'));continue;}
      results.push({case_id:row.case_id,status:'PROCESSOR_MATCH',reason:'MATCHED_PROCESSOR_OBJECTS',canonical_ref:expectedAccount+':'+p.id,confirmed_processor_gross_cents:row.amount_cents,balance_status:b.status,bank_settlement:'UNVERIFIED'});
    } catch {results.push(hold(row,'PROVIDER_READ_FAILED'));}
  }
  // Duplicate case IDs, session IDs and canonical processor payments are
  // ambiguous. Block every affected row, not merely the later occurrence.
  // Missing or malformed identifiers are not duplicate evidence. Count only
  // nonblank case IDs, valid live-session IDs and populated canonical references.
  const present = k => typeof k === 'string' && k.trim().length > 0;
  const counts = (xs, valid=present) => xs.reduce((m,k)=>{if(valid(k))m.set(k,(m.get(k)||0)+1);return m;},new Map());
  const cases=counts(claims.map(r=>r?.case_id)),
        sessions=counts(claims.map(r=>r?.session_id),k=>id(k,'cs_live_')),
        refs=counts(results.map(r=>r.canonical_ref));
  return results.map((r,i)=>cases.get(claims[i]?.case_id)>1 || sessions.get(claims[i]?.session_id)>1 || refs.get(r.canonical_ref)>1 ? hold(claims[i],'DUPLICATE_REVIEW') : r);
}
