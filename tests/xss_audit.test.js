import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';

import { escapeHtml, safeNum } from '../public/js/dom.js';

const PUBLIC_FILES = [
  'public/index.html',
  'public/app.js',
  'public/auth.js',
  'public/js/api.js',
  'public/js/bikram_sambat.js',
  'public/js/charts.js',
  'public/js/dom.js',
  'public/js/i18n.js',
  'public/verify.html',
  'public/verify.js',
  'public/partials/head.html',
  'public/partials/brand-paths.html',
];

test('escapeHtml neutralizes HTML and attribute XSS payloads', () => {
  assert.equal(escapeHtml('<script>alert("x")</script>'), '&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;');
  assert.equal(escapeHtml("' onerror='alert(1)"), '&#39; onerror=&#39;alert(1)');
  assert.equal(escapeHtml('a & b'), 'a &amp; b');
  assert.equal(escapeHtml(null), '');
  assert.equal(escapeHtml(undefined), '');
});

test('safeNum coerces untrusted inputs to finite numbers', () => {
  assert.equal(safeNum('42'), 42);
  assert.equal(safeNum('42<img src=x>'), 0);
  assert.equal(safeNum(NaN, 7), 7);
  assert.equal(safeNum(Infinity, 0), 0);
});

test('frontend files contain no inline event handlers, javascript: URLs, or dynamic code sinks', () => {
  const forbidden = [
    { re: /\bon(?:click|error|load|mouseover|focus|input|change)\s*=/i, name: 'inline event handler' },
    { re: /javascript\s*:/i, name: 'javascript: URL' },
    { re: /\beval\s*\(/, name: 'eval()' },
    { re: /\bnew\s+Function\s*\(/, name: 'new Function()' },
    { re: /\bdocument\.write\s*\(/, name: 'document.write()' },
    { re: /\bouterHTML\s*=/, name: 'outerHTML assignment' },
    { re: /\binsertAdjacentHTML\s*\(/, name: 'insertAdjacentHTML()' },
  ];

  for (const rel of PUBLIC_FILES) {
    const content = fs.readFileSync(path.resolve(rel), 'utf8');
    for (const { re, name } of forbidden) {
      assert.ok(!re.test(content), `${rel} must not contain ${name}`);
    }
  }
});

test('public/js/dom.js builds toasts safely with textContent instead of innerHTML', () => {
  const domSrc = fs.readFileSync(path.resolve('public/js/dom.js'), 'utf8');
  assert.ok(!domSrc.includes('.innerHTML'), 'dom.js must not use innerHTML');
  assert.ok(domSrc.includes('ALLOWED_TOAST_TYPES'), 'dom.js must allowlist toast types');
});

test('public/index.html avoids inline style attributes and keeps script module entry point', () => {
  const html = fs.readFileSync(path.resolve('public/index.html'), 'utf8');
  assert.ok(!/\sstyle="/.test(html), 'public/index.html should not contain inline style attributes');
  assert.ok(html.includes('<script type="module" src="/static/app.js"></script>'));
});

test('source files contain no legacy brand terms or disallowed browser dialogs', () => {
  const files = [
    'server.js',
    ...fs.readdirSync('lib').map((f) => `lib/${f}`),
    ...fs.readdirSync('routes').map((f) => `routes/${f}`),
    'ee/routes.js',
    ...PUBLIC_FILES,
  ];
  const forbidden = /strix|स्ट्रिक्स|byelaw,? 2078|2078 sec 4|window\.(?:alert|confirm|prompt|open)|Ishastra/;
  for (const rel of files) {
    assert.ok(!forbidden.test(fs.readFileSync(path.resolve(rel), 'utf8')), `${rel} has a legacy brand term or disallowed dialog`);
  }
});
