import test from 'node:test';
import assert from 'node:assert/strict';
import { slugify } from '../../src/slugify.js';

test('lowercases and joins words with dashes', () => {
  assert.equal(slugify('Hello World'), 'hello-world');
});

test('drops characters that are not letters or digits', () => {
  assert.equal(slugify('Rock & Roll!'), 'rock-roll');
});

test('collapses runs of separators and trims the ends', () => {
  assert.equal(slugify('  --a   b--  '), 'a-b');
});

test('keeps digits', () => {
  assert.equal(slugify('Top 10 lists'), 'top-10-lists');
});

test('refuses a value that is not a string', () => {
  assert.throws(() => slugify(42), TypeError);
});
