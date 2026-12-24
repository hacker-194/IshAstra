import { escapeHtml, safeNum } from '/static/js/dom.js';

/** Draws how many findings were last seen on each day. */
export function renderTrendsSvg(container, buckets, lang) {
  const total = buckets.reduce((sum, b) => sum + safeNum(b.observations, 0), 0);
  if (total === 0) {
    const isNe = lang === 'ne';
    container.innerHTML = `
      <div class="chart-empty">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <path d="M3 17l5-5 4 3 5-7 4 4"/>
          <path d="M3 21h18"/>
        </svg>
        <div class="chart-empty-title">${isNe ? 'यस अवधिमा कुनै जोखिम छैन' : 'No findings in this period'}</div>
        <div class="chart-empty-desc">${isNe ? 'प्रवृत्ति हेर्न पहिलो मूल्याङ्कन सञ्चालन गर्नुहोस्।' : 'Run an assessment to start tracking finding trends.'}</div>
      </div>
    `;
    return;
  }
  const max = Math.max(1, ...buckets.map((b) => safeNum(b.observations, 0)));
  const width = Math.max(container.clientWidth || 640, 320);
  const height = 210;
  const pad = { top: 18, right: 16, bottom: 30, left: 36 };
  const cw = width - pad.left - pad.right;
  const ch = height - pad.top - pad.bottom;
  const x = (i) => pad.left + (buckets.length === 1 ? cw / 2 : (i / (buckets.length - 1)) * cw);
  const y = (v) => pad.top + ch - (v / max) * ch;
  const pts = buckets.map((b, i) => `${x(i).toFixed(1)},${y(safeNum(b.observations, 0)).toFixed(1)}`).join(' ');
  const areaPts = `${x(0).toFixed(1)},${(pad.top + ch).toFixed(1)} ${pts} ${x(buckets.length - 1).toFixed(1)},${(pad.top + ch).toFixed(1)}`;
  const ticks = max <= 2 ? [max, 0] : [max, Math.round(max / 2), 0];
  container.innerHTML = `
    <svg width="100%" height="${height}" viewBox="0 0 ${width} ${height}" role="img" aria-label="${total} finding(s) last seen from ${escapeHtml(buckets[0].bucket)} to ${escapeHtml(buckets.at(-1).bucket)}, at most ${max} on one day">
      <defs>
        <linearGradient id="trend-area-grad" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="var(--brand-gold)" stop-opacity="0.2"/>
          <stop offset="100%" stop-color="var(--brand-gold)" stop-opacity="0"/>
        </linearGradient>
      </defs>
      ${ticks.map((v) => `<line x1="${pad.left}" y1="${y(v).toFixed(1)}" x2="${width - pad.right}" y2="${y(v).toFixed(1)}" ${v ? 'stroke="var(--border-subtle)" stroke-dasharray="3 5"' : 'stroke="var(--border-medium)"'} />`).join('')}
      <polygon points="${areaPts}" fill="url(#trend-area-grad)" />
      <polyline points="${pts}" fill="none" stroke="var(--brand-gold)" stroke-width="2.25" stroke-linejoin="round" stroke-linecap="round" />
      ${buckets.length <= 32 ? buckets.map((b, i) => `<circle cx="${x(i).toFixed(1)}" cy="${y(safeNum(b.observations, 0)).toFixed(1)}" r="2.2" fill="var(--bg-surface)" stroke="var(--brand-gold)" stroke-width="1.5" />`).join('') : ''}
      ${ticks.map((v) => `<text x="${pad.left - 8}" y="${(y(v) + 4).toFixed(1)}" text-anchor="end" font-size="11" font-family="var(--font-mono)" fill="var(--text-tertiary)">${v}</text>`).join('')}
      <text x="${pad.left}" y="${height - 8}" font-size="11" font-family="var(--font-mono)" fill="var(--text-tertiary)">${escapeHtml(buckets[0].bucket)}</text>
      <text x="${width - pad.right}" y="${height - 8}" text-anchor="end" font-size="11" font-family="var(--font-mono)" fill="var(--text-tertiary)">${escapeHtml(buckets[buckets.length - 1].bucket)}</text>
    </svg>
  `;
}
