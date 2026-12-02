import test from 'node:test';
import assert from 'node:assert/strict';
import { slugify } from '../../src/slugify.js';

test('an empty string, or one with nothing to keep, gives an empty slug', () => {
  assert.equal(slugify(''), '');
  assert.equal(slugify('--- !!! ---'), '');
});

test('letters outside ASCII are separators, even one that lowercases to ASCII', () => {
  assert.equal(slugify('Crème Brûlée'), 'cr-me-br-l-e');
  assert.equal(slugify('Kelvin'), 'elvin'); // the Kelvin sign is not an ASCII letter
});

test('every value that is not a string is refused', () => {
  for (const value of [undefined, null, 0, true, {}, [], Symbol('s'), new String('boxed')]) {
    assert.throws(() => slugify(value), TypeError);
  }
});
