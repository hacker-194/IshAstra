import test from 'node:test';
import assert from 'node:assert/strict';
import { cvssV3BaseScore } from '../lib/cvss.js';

test('cvssV3BaseScore matches known CVSS v3.1 base scores', () => {
  assert.deepEqual(cvssV3BaseScore('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'), { score: 9.8, severity: 'Critical' });
  assert.deepEqual(cvssV3BaseScore('CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H'), { score: 7.8, severity: 'High' });
  assert.deepEqual(cvssV3BaseScore('CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N'), { score: 6.1, severity: 'Medium' });
  assert.deepEqual(cvssV3BaseScore('AV:N/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N'), { score: 0, severity: 'None' });
});

test('cvssV3BaseScore returns null for malformed or incomplete vectors', () => {
  assert.equal(cvssV3BaseScore('not a vector'), null);
  assert.equal(cvssV3BaseScore('CVSS:3.1/AV:N/AC:L'), null); // missing metrics
  assert.equal(cvssV3BaseScore(''), null);
  assert.equal(cvssV3BaseScore(null), null);
  assert.equal(cvssV3BaseScore('CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'), null); // bad metric value
});
