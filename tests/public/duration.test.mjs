import test from 'node:test';
import assert from 'node:assert/strict';
import { parseDuration } from '../../src/duration/index.js';

test('hours and minutes', () => {
  assert.equal(parseDuration('1h30m'), 5_400_000);
});

test('seconds alone', () => {
  assert.equal(parseDuration('45s'), 45_000);
});

test('hours alone', () => {
  assert.equal(parseDuration('2h'), 7_200_000);
});

test('all three units, in order', () => {
  assert.equal(parseDuration('1h1m1s'), 3_661_000);
});

test('refuses the empty string and unknown units', () => {
  assert.throws(() => parseDuration(''), RangeError);
  assert.throws(() => parseDuration('5d'), RangeError);
});
