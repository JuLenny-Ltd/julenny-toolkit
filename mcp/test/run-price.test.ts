// estimate_execution returns only the allowlisted price fields. Run with: npm test (in mcp/).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { priceCheckForAgent } from '../src/tools/lib/run-price.js';

const answer = {
  options: [
    {
      engine: 'openfhe-cpu', priceCredits: 18, freeSelfTest: false, quoteToken: 'q1',
      costP50Credits: 18, costP90Credits: 18, timeP50Sec: 40, creditsPerMin: 3, somethingNew: 'x',
    },
    { engine: 'fideslib-ckks-gpu', priceCredits: 0, freeSelfTest: true, quoteToken: 'q2' },
  ],
  balance: { credits: 100, available: 80, heldCredits: 20 },
  companyName: 'Acme',
};

test('only the price fields come through', () => {
  const p = priceCheckForAgent(answer);
  assert.deepEqual(p, {
    options: [
      { engine: 'openfhe-cpu', priceCredits: 18, freeSelfTest: false, quoteToken: 'q1' },
      { engine: 'fideslib-ckks-gpu', priceCredits: 0, freeSelfTest: true, quoteToken: 'q2' },
    ],
    availableCredits: 80,
  });
});

test('no old cost, run-time or per-minute field, and nothing unknown', () => {
  const text = JSON.stringify(priceCheckForAgent(answer));
  for (const f of ['costP50', 'costP90', 'timeP50', 'creditsPerMin', 'somethingNew', 'heldCredits', 'Acme']) {
    assert.ok(!text.includes(f), f);
  }
});

test('an older platform without the optional fields', () => {
  const p = priceCheckForAgent({ options: [{ engine: 'openfhe-cpu', priceCredits: 5, quoteToken: 'q' }], balance: {} });
  assert.deepEqual(p.options[0], { engine: 'openfhe-cpu', priceCredits: 5, quoteToken: 'q' });
  assert.equal(p.availableCredits, null);
});

test('an empty or odd answer does not throw', () => {
  assert.deepEqual(priceCheckForAgent({}), { options: [], availableCredits: null });
  assert.deepEqual(priceCheckForAgent(null), { options: [], availableCredits: null });
});
