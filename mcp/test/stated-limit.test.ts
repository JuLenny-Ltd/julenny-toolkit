// A stated value limit is read from the input entry and said as one fixed sentence. Run with: npm test (in mcp/).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { statedLimitSentence, statedValueLimit } from '../src/tools/lib/stated-limit.js';

test('an input with a limit gives the limit and the sentence', () => {
  const limit = statedValueLimit({ name: 'dataset_a', role: 'dataOwner', statedValueLimit: 100 });
  assert.equal(limit, 100);
  assert.equal(statedLimitSentence(limit!), 'This function is limited to 100 values per side.');
});

test('an input without the field has no limit', () => {
  assert.equal(statedValueLimit({ name: 'rule_pairs', role: 'queryAnalyst' }), null);
});

test('a value that is not a positive integer is no limit', () => {
  for (const v of [0, -5, 2.5, '100', null, Number.NaN, Number.POSITIVE_INFINITY, 2 ** 60]) {
    assert.equal(statedValueLimit({ statedValueLimit: v }), null, String(v));
  }
  assert.equal(statedValueLimit(null), null);
  assert.equal(statedValueLimit('x'), null);
});
