// CVSS v3.x base-score calculator (FIRST.org specification). Pure: given a base
// vector string it returns { score, severity }, or null when the string is not a
// valid base vector. Temporal and environmental metrics are not computed.
const METRIC = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  UI: { N: 0.85, R: 0.62 },
  C: { H: 0.56, L: 0.22, N: 0 },
  I: { H: 0.56, L: 0.22, N: 0 },
  A: { H: 0.56, L: 0.22, N: 0 },
};
// Privileges Required weights depend on Scope (U = unchanged, C = changed).
const PR = { U: { N: 0.85, L: 0.62, H: 0.27 }, C: { N: 0.85, L: 0.68, H: 0.5 } };

// Official v3.1 Roundup: smallest one-decimal number >= input, integer-safe.
function roundup(x) {
  const i = Math.round(x * 100000);
  return i % 10000 === 0 ? i / 100000 : (Math.floor(i / 10000) + 1) / 10;
}

function ratingOf(score) {
  if (score === 0) return 'None';
  if (score < 4) return 'Low';
  if (score < 7) return 'Medium';
  if (score < 9) return 'High';
  return 'Critical';
}

export function cvssV3BaseScore(vector) {
  if (typeof vector !== 'string') return null;
  const m = Object.fromEntries(
    vector.split('/').map((p) => p.split(':')).filter((kv) => kv.length === 2),
  );
  if (!['AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A'].every((k) => m[k] != null)) return null;
  const scope = m.S;
  if (!PR[scope]) return null;
  const av = METRIC.AV[m.AV];
  const ac = METRIC.AC[m.AC];
  const ui = METRIC.UI[m.UI];
  const pr = PR[scope][m.PR];
  const c = METRIC.C[m.C];
  const iImp = METRIC.I[m.I];
  const a = METRIC.A[m.A];
  if ([av, ac, ui, pr, c, iImp, a].some((v) => v === undefined)) return null;

  const iss = 1 - (1 - c) * (1 - iImp) * (1 - a);
  const impact = scope === 'U'
    ? 6.42 * iss
    : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
  const exploitability = 8.22 * av * ac * pr * ui;
  const score = impact <= 0
    ? 0
    : roundup(Math.min(scope === 'U' ? impact + exploitability : 1.08 * (impact + exploitability), 10));
  return { score, severity: ratingOf(score) };
}
