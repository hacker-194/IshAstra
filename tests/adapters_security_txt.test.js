import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeSecurityTxt } from '../lib/adapters.js';

const noCwe = (findings) => findings.forEach((f) => assert.ok(!('cwe' in f), 'finding must have no cwe key'));

test('null body yields one "absent" finding', () => {
  const findings = analyzeSecurityTxt(null);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].severity, 'low');
  assert.equal(findings[0].category, 'disclosure');
  assert.match(findings[0].title, /No security\.txt/);
  noCwe(findings);
});

test('empty body yields one "absent" finding', () => {
  const findings = analyzeSecurityTxt('');
  assert.equal(findings.length, 1);
  assert.match(findings[0].title, /No security\.txt/);
  noCwe(findings);
});

test('valid Contact with future expiry yields no findings', () => {
  const findings = analyzeSecurityTxt('Contact: mailto:security@example.test\nExpires: 2999-01-01T00:00:00Z\n');
  assert.deepEqual(findings, []);
});

test('past Expires yields one "expired" finding citing the date', () => {
  const findings = analyzeSecurityTxt('Expires: 2000-01-01T00:00:00Z\nContact: mailto:security@example.test\n');
  assert.equal(findings.length, 1);
  assert.match(findings[0].title, /Expired/);
  assert.match(findings[0].evidence, /2000/);
  noCwe(findings);
});

test('a line but no contact/expires is treated as absent', () => {
  const findings = analyzeSecurityTxt('Policy: https://example.test/policy\n');
  assert.equal(findings.length, 1);
  assert.match(findings[0].title, /No security\.txt/);
  noCwe(findings);
});

test('valid Contact with unparseable Expires yields no findings', () => {
  const findings = analyzeSecurityTxt('Contact: mailto:a@b.test\nExpires: not-a-date\n');
  assert.deepEqual(findings, []);
});

test('a generic HTML blob is treated as absent', () => {
  const findings = analyzeSecurityTxt('<html><body>404</body></html>');
  assert.equal(findings.length, 1);
  assert.match(findings[0].title, /No security\.txt/);
  noCwe(findings);
});

test('Expires does not read across lines, an empty Contact is flagged, and a BOM is tolerated', () => {
  const NL = String.fromCharCode(10);
  const BOM = String.fromCharCode(0xFEFF);
  const acrossLines = analyzeSecurityTxt(['Contact: mailto:a@b.test', 'Expires:', 'Preferred-Languages: en, 2000', ''].join(NL));
  assert.ok(!acrossLines.some((f) => /Expired/.test(f.title)), 'no false expired finding');
  const emptyContact = analyzeSecurityTxt(['Contact:', 'Expires: 2999-01-01T00:00:00Z', ''].join(NL));
  assert.ok(emptyContact.some((f) => /No Contact/.test(f.title)), 'empty Contact flagged');
  assert.deepEqual(analyzeSecurityTxt(BOM + ['Contact: mailto:a@b.test', 'Expires: 2999-01-01T00:00:00Z', ''].join(NL)), []);
});
