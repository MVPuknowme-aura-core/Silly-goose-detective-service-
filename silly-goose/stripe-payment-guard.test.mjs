import test from 'node:test';
import assert from 'node:assert/strict';
import {auditStripeClaims} from './stripe-payment-guard.mjs';
const row={case_id:'synthetic-case-1',amount_cents:2500,currency:'usd',session_id:'cs_live_SYNTHETIC'};
const acct='acct_SYNTHETIC';
const base={
 '/v1/account':{id:acct},
 '/v1/checkout/sessions/cs_live_SYNTHETIC':{id:row.session_id,object:'checkout.session',livemode:true,mode:'payment',currency:'usd',amount_total:2500,status:'complete',payment_status:'paid',payment_intent:'pi_SYNTHETIC'},
 '/v1/payment_intents/pi_SYNTHETIC':{id:'pi_SYNTHETIC',object:'payment_intent',livemode:true,status:'succeeded',amount_received:2500,currency:'usd',latest_charge:'ch_SYNTHETIC'},
 '/v1/charges/ch_SYNTHETIC':{id:'ch_SYNTHETIC',object:'charge',livemode:true,payment_intent:'pi_SYNTHETIC',status:'succeeded',paid:true,captured:true,amount_captured:2500,currency:'usd',refunded:false,amount_refunded:0,disputed:false,balance_transaction:'txn_SYNTHETIC'},
 '/v1/balance_transactions/txn_SYNTHETIC':{id:'txn_SYNTHETIC',object:'balance_transaction',source:'ch_SYNTHETIC',currency:'usd',amount:2500,status:'available'}
};
const audit=(rows,patch={})=>auditStripeClaims(rows,{expectedAccount:acct,read:async path=>{const v={...base,...patch}[path];if(!v)throw Error('Mock not found');return v;}});
test('valid simulated provider chain: processor match only; no bank settlement',async()=>{const [r]=await audit([row]);assert.equal(r.status,'PROCESSOR_MATCH');assert.equal(r.confirmed_processor_gross_cents,2500);assert.equal(r.bank_settlement,'UNVERIFIED');});
test('missing session: unmatched test-flight remains held',async()=>{const [r]=await audit([{...row,session_id:null}]);assert.equal(r.status,'HOLD');assert.equal(r.confirmed_processor_gross_cents,0);});
test('testnet/test mode excluded',async()=>{const [r]=await audit([{...row,session_id:'cs_test_SYNTHETIC'}]);assert.equal(r.status,'HOLD');});
test('wrong account blocks',async()=>{const [r]=await audit([row],{'/v1/account':{id:'acct_OTHER'}});assert.equal(r.reason,'ACCOUNT_MISMATCH');});
test('unpaid checkout blocked',async()=>{const p='/v1/checkout/sessions/cs_live_SYNTHETIC';const [r]=await audit([row],{[p]:{...base[p],payment_status:'unpaid'}});assert.equal(r.reason,'PAYMENT_NOT_CONFIRMED');});
test('wrong amount blocks',async()=>{const [r]=await audit([{...row,amount_cents:2600}]);assert.equal(r.reason,'SESSION_MISMATCH');});
test('invalid provider reference blocks',async()=>{const p='/v1/checkout/sessions/cs_live_SYNTHETIC';const [r]=await audit([row],{[p]:{...base[p],payment_intent:'not-a-real-payment'}});assert.equal(r.status,'HOLD');});
test('refund blocks promotion',async()=>{const p='/v1/charges/ch_SYNTHETIC';const [r]=await audit([row],{[p]:{...base[p],amount_refunded:100}});assert.equal(r.reason,'CHARGE_MISMATCH_OR_REVERSED');});
test('duplicate session holds every claim',async()=>{const r=await audit([row,{...row,case_id:'second'}]);assert.ok(r.every(x=>x.reason==='DUPLICATE_REVIEW'&&x.confirmed_processor_gross_cents===0));});
test('different session, same canonical payment blocked',async()=>{const p='/v1/checkout/sessions/cs_live_DUP';const r=await audit([row,{...row,case_id:'second',session_id:'cs_live_DUP'}],{[p]:{...base['/v1/checkout/sessions/cs_live_SYNTHETIC'],id:'cs_live_DUP'}});assert.ok(r.every(x=>x.reason==='DUPLICATE_REVIEW'));});
test('reader failure leaves claim held',async()=>{const [r]=await audit([{...row,session_id:'cs_live_UNKNOWN'}]);assert.equal(r.reason,'PROVIDER_READ_FAILED');});
test('balance transaction source mismatch blocked',async()=>{const p='/v1/balance_transactions/txn_SYNTHETIC';const [r]=await audit([row],{[p]:{...base[p],source:'ch_OTHER'}});assert.equal(r.reason,'BALANCE_TRANSACTION_MISMATCH');});

test('unrelated held claims preserve diagnostic reasons when canonical IDs are absent', async()=>{
  const r=await audit([
    {...row, case_id:'missing-session', session_id:null},
    {...row, case_id:'not-live', session_id:'cs_test_UNPAID'},
    {...row, case_id:'unknown', session_id:'cs_live_UNKNOWN'},
    {...row, case_id:'wrong-amount', amount_cents:2600}
  ]);
  assert.deepEqual(r.map(x=>x.reason),[
    'MISSING_OR_NONLIVE_SESSION_ID',
    'MISSING_OR_NONLIVE_SESSION_ID',
    'PROVIDER_READ_FAILED',
    'SESSION_MISMATCH'
  ]);
  assert.ok(r.every(x=>x.status==='HOLD' && x.confirmed_processor_gross_cents===0));
});
test('missing or malformed session identifiers are not duplicate evidence', async()=>{
  const r=await audit([
    {...row, case_id:'null-one', session_id:null},
    {...row, case_id:'null-two', session_id:null},
    {...row, case_id:'undefined-one', session_id:undefined},
    {...row, case_id:'undefined-two', session_id:undefined},
    {...row, case_id:'blank-one', session_id:''},
    {...row, case_id:'blank-two', session_id:''},
    {...row, case_id:'malformed-one', session_id:'cs_live_'},
    {...row, case_id:'malformed-two', session_id:'cs_live_'}
  ]);
  assert.ok(r.every(x=>x.reason==='MISSING_OR_NONLIVE_SESSION_ID'));
});
test('missing or blank case IDs are invalid, not duplicate case IDs', async()=>{
  const r=await audit([
    {...row, case_id:undefined, session_id:'cs_live_UNKNOWN1'},
    {...row, case_id:undefined, session_id:'cs_live_UNKNOWN2'},
    {...row, case_id:'   ', session_id:'cs_live_UNKNOWN3'},
    {...row, case_id:'   ', session_id:'cs_live_UNKNOWN4'}
  ]);
  assert.ok(r.every(x=>x.reason==='INVALID_CLAIM'));
});
test('actual duplicate case IDs hold all affected claims, even if one session is absent', async()=>{
  const r=await audit([row,{...row,session_id:null}]);
  assert.ok(r.every(x=>x.reason==='DUPLICATE_REVIEW' && x.confirmed_processor_gross_cents===0));
});
