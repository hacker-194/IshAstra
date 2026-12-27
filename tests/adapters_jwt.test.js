import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeJwts } from '../lib/adapters.js';

/** Builds a JWT-shaped string from a header and payload object, with a dummy signature. */
const jwt = (header, payload) => [header, payload]
  .map((part) => Buffer.from(JSON.stringify(part)).toString('base64url'))
  .concat('sig')
  .join('.');

const nowSec = () => Math.floor(Date.now() / 1000);

test('alg:none header yields one high CWE-347 finding', () => {
  const findings = analyzeJwts(jwt({ alg: 'none', typ: 'JWT' }, { sub: 'a', exp: nowSec() + 3600 }));
  assert.equal(findings.length, 1);
  assert.equal(findings[0].severity, 'high');
  assert.equal(findings[0].cwe, 'CWE-347');
  assert.equal(findings[0].category, 'authentication');
});

test('payload without exp yields one medium CWE-613 finding', () => {
  const findings = analyzeJwts(jwt({ alg: 'HS256' }, { sub: 'a' }));
  assert.equal(findings.length, 1);
  assert.equal(findings[0].severity, 'medium');
  assert.equal(findings[0].cwe, 'CWE-613');
});

test('exp more than a year out yields one low CWE-613 finding', () => {
  const twoYears = nowSec() + 2 * 365 * 24 * 60 * 60;
  const findings = analyzeJwts(jwt({ alg: 'HS256' }, { sub: 'a', exp: twoYears }));
  assert.equal(findings.length, 1);
  assert.equal(findings[0].severity, 'low');
  assert.equal(findings[0].cwe, 'CWE-613');
  assert.match(findings[0].evidence, /more than a year/i);
});

test('near-future exp with a real algorithm yields no findings', () => {
  const findings = analyzeJwts(jwt({ alg: 'HS256' }, { sub: 'a', exp: nowSec() + 3600 }));
  assert.deepEqual(findings, []);
});

test('text with no token yields an empty array', () => {
  assert.deepEqual(analyzeJwts('nothing to see here, not a token'), []);
});

test('two alg:none tokens report the issue once, citing both tokens', () => {
  const token = jwt({ alg: 'none' }, { sub: 'a', exp: nowSec() + 3600 });
  const findings = analyzeJwts(`${token}\n${token}`);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].cwe, 'CWE-347');
  assert.match(findings[0].evidence, /2 decoded tokens/);
});

test('a malformed eyJ token that is not valid base64url JSON is skipped without crashing', () => {
  assert.deepEqual(analyzeJwts('eyJ!!!!.eyJ####'), []);
  assert.deepEqual(analyzeJwts('eyJhbGci.eyJzdWIi'), []); // base64url but not JSON objects
});

test('a huge or non-numeric exp is handled without crashing', () => {
  const huge = analyzeJwts(jwt({ alg: 'HS256' }, { sub: 'a', exp: 1e13 }));
  assert.equal(huge.length, 1);
  assert.equal(huge[0].severity, 'low');
  assert.match(huge[0].evidence, /more than a year/i);
  const strExp = analyzeJwts(jwt({ alg: 'HS256' }, { sub: 'a', exp: '9999999999' }));
  assert.equal(strExp.length, 1);
  assert.equal(strExp[0].cwe, 'CWE-613');
  assert.deepEqual(analyzeJwts(jwt({ alg: { nested: 1 } }, { sub: 'a', exp: nowSec() + 3600 })), []);
});
