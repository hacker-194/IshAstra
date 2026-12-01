const { chromium } = require('playwright');
const fs = require('fs');
const path = require('path');

const URL = 'http://localhost:8000';
const RESULTS_DIR = './qa-results';

async function runQA() {
  if (!fs.existsSync(RESULTS_DIR)) {
    fs.mkdirSync(RESULTS_DIR, { recursive: true });
  }

  const browser = await chromium.launch({ headless: true });
  const context = await browser.newContext();
  const page = await context.newPage();

  const consoleErrors = [];
  const consoleWarnings = [];

  page.on('console', msg => {
    if (msg.type() === 'error') {
      consoleErrors.push(msg.text());
    } else if (msg.type() === 'warning') {
      consoleWarnings.push(msg.text());
    }
  });

  page.on('pageerror', error => {
    consoleErrors.push(error.message);
  });

  const networkErrors = [];
  page.on('response', response => {
    if (response.status() >= 400) {
      networkErrors.push(`${response.status()} ${response.url()}`);
    }
  });

  console.log('🔍 Navigating to page...');
  await page.goto(URL, { waitUntil: 'networkidle', timeout: 30000 });
  await page.waitForTimeout(2000);

  // 1. Console Error Smoke Check
  console.log('\n📋 CONSOLE ERROR SMOKE CHECK:');
  if (consoleErrors.length === 0) {
    console.log('  ✅ PASS: No console errors detected');
  } else {
    console.log('  ❌ FAIL: Console errors found:');
    consoleErrors.forEach(err => console.log(`    - ${err}`));
  }
  if (consoleWarnings.length > 0) {
    console.log('  ⚠️  Warnings:');
    consoleWarnings.forEach(w => console.log(`    - ${w}`));
  }
  if (networkErrors.length > 0) {
    console.log('  ❌ Network errors:');
    networkErrors.forEach(e => console.log(`    - ${e}`));
  }

  // 2. Core Web Vitals
  console.log('\n📊 CORE WEB VITALS:');
  const metrics = await page.evaluate(() => {
    return new Promise(resolve => {
      const vitals = {};
      new PerformanceObserver(list => {
        const entries = list.getEntries();
        const lastEntry = entries[entries.length - 1];
        vitals.lcp = lastEntry.startTime;
      }).observe({ type: 'largest-contentful-paint', buffered: true });
      new PerformanceObserver(list => {
        const entries = list.getEntries();
        if (entries.length > 0) {
          vitals.fid = entries[0].processingStart - entries[0].startTime;
        }
      }).observe({ type: 'first-input', buffered: true });
      let clsValue = 0;
      new PerformanceObserver(list => {
        for (const entry of list.getEntries()) {
          if (!entry.hadRecentInput) {
            clsValue += entry.value;
          }
        }
        vitals.cls = clsValue;
      }).observe({ type: 'layout-shift', buffered: true });
      new PerformanceObserver(list => {
        const entries = list.getEntries();
        vitals.fcp = entries[0].startTime;
      }).observe({ type: 'paint', buffered: true });
      const navEntry = performance.getEntriesByType('navigation')[0];
      if (navEntry) {
        vitals.ttfb = navEntry.responseStart - navEntry.requestStart;
      }
      setTimeout(() => resolve(vitals), 1000);
    });
  });

  console.log(`  LCP: ${metrics.lcp ? metrics.lcp.toFixed(2) : 'N/A'} ms (good < 2500)`);
  console.log(`  FID: ${metrics.fid ? metrics.fid.toFixed(2) : 'N/A'} ms (good < 100)`);
  console.log(`  CLS: ${metrics.cls ? metrics.cls.toFixed(4) : 'N/A'} (good < 0.1)`);
  console.log(`  FCP: ${metrics.fcp ? metrics.fcp.toFixed(2) : 'N/A'} ms (good < 1800)`);
  console.log(`  TTFB: ${metrics.ttfb ? metrics.ttfb.toFixed(2) : 'N/A'} ms (good < 800)`);

  const cwvPass =
    (!metrics.lcp || metrics.lcp < 2500) &&
    (!metrics.fid || metrics.fid < 100) &&
    (!metrics.cls || metrics.cls < 0.1) &&
    (!metrics.fcp || metrics.fcp < 1800) &&
    (!metrics.ttfb || metrics.ttfb < 800);

  console.log(cwvPass ? '  ✅ PASS: Core Web Vitals within thresholds' : '  ❌ FAIL: Some Core Web Vitals exceed thresholds');

  // 3. Form/Auth Flow Interaction Tests
  console.log('\n🔐 FORM/AUTH FLOW INTERACTION TESTS:');
  const forms = await page.$$('form');
  console.log(`  Forms found: ${forms.length}`);
  const buttons = await page.$$('button, a.btn, [role="button"]');
  console.log(`  Buttons/Links found: ${buttons.length}`);
  await page.keyboard.press('Tab');
  const focusedElement = await page.evaluate(() => document.activeElement?.tagName);
  console.log(`  First tab focus: ${focusedElement}`);
  const skipLink = await page.$('.skip');
  if (skipLink) {
    await page.keyboard.press('Tab');
    const skipFocused = await page.evaluate(() => document.activeElement?.classList.contains('skip'));
    console.log(`  Skip link accessible: ${skipFocused ? '✅' : '❌'}`);
  }
  await page.evaluate(() => window.scrollTo(0, 500));
  await page.waitForTimeout(300);
  const headerScrolled = await page.evaluate(() => document.querySelector('.site-head')?.classList.contains('is-scrolled'));
  console.log(`  Header scroll class: ${headerScrolled ? '✅ added' : '❌ not added'}`);
  const layersVisible = await page.evaluate(() => {
    const layers = document.querySelector('.layers');
    return layers?.classList.contains('is-drawn');
  });
  console.log(`  Scroll animations triggered: ${layersVisible ? '✅' : '❌'}`);

  // 4. Visual Regression
  console.log('\n📸 VISUAL REGRESSION SCREENSHOTS:');
  const breakpoints = [
    { name: 'mobile', width: 375, height: 667 },
    { name: 'tablet', width: 768, height: 1024 },
    { name: 'desktop', width: 1280, height: 800 }
  ];
  for (const bp of breakpoints) {
    await page.setViewportSize({ width: bp.width, height: bp.height });
    await page.waitForTimeout(500);
    const screenshotPath = path.join(RESULTS_DIR, `screenshot-${bp.name}.png`);
    await page.screenshot({ path: screenshotPath, fullPage: true });
    console.log(`  ✅ ${bp.name} (${bp.width}x${bp.height}): ${screenshotPath}`);
  }

  // 5. Accessibility Audit
  console.log('\n♿ ACCESSIBILITY AUDIT (axe-core):');
  await page.addScriptTag({ url: 'https://cdnjs.cloudflare.com/ajax/libs/axe-core/4.8.4/axe.min.js' });

  const axeResults = await page.evaluate(() => {
    return new Promise(resolve => {
      window.axe.run(document, {
        runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'best-practice'] }
      }, (err, results) => {
        if (err) resolve({ error: err.message });
        else resolve(results);
      });
    });
  });

  let violations = [];
  let passes = 0;
  let incomplete = [];

  if (axeResults.error) {
    console.log(`  ❌ Error running axe: ${axeResults.error}`);
  } else {
    violations = axeResults.violations || [];
    passes = axeResults.passes?.length || 0;
    incomplete = axeResults.incomplete || [];

    console.log(`  Passes: ${passes}`);
    console.log(`  Violations: ${violations.length}`);
    console.log(`  Incomplete (needs manual review): ${incomplete.length}`);

    if (violations.length > 0) {
      console.log('\n  ❌ VIOLATIONS:');
      violations.forEach(v => {
        console.log(`    [${v.impact}] ${v.id}: ${v.description}`);
        v.nodes.forEach(node => {
          console.log(`      - ${node.target.join(' ')}`);
        });
      });
    } else {
      console.log('  ✅ PASS: No accessibility violations found');
    }

    if (incomplete.length > 0) {
      console.log('\n  ⚠️  INCOMPLETE (manual review needed):');
      incomplete.forEach(v => {
        console.log(`    [${v.impact}] ${v.id}: ${v.description}`);
      });
    }
  }

  // 6. Additional checks
  console.log('\n🔍 ADDITIONAL CHECKS:');
  const metaDescription = await page.$eval('meta[name="description"]', el => el.content).catch(() => null);
  console.log(`  Meta description: ${metaDescription ? '✅' : '❌'}`);
  const viewport = await page.$eval('meta[name="viewport"]', el => el.content).catch(() => null);
  console.log(`  Viewport meta: ${viewport ? '✅' : '❌'}`);
  const headings = await page.$$eval('h1, h2, h3, h4, h5, h6', els => els.map(e => ({ tag: e.tagName, text: e.textContent.trim().slice(0, 50) })));
  console.log('  Heading structure:');
  headings.forEach(h => console.log(`    ${h.tag}: ${h.text}`));
  const images = await page.$$eval('img', els => els.map(e => ({ src: e.src, alt: e.alt })));
  const imagesWithoutAlt = images.filter(i => !i.alt);
  console.log(`  Images: ${images.length} total, ${imagesWithoutAlt.length} missing alt`);
  const hasColorScheme = await page.$eval('meta[name="color-scheme"]', el => el.content).catch(() => null);
  console.log(`  Color scheme meta: ${hasColorScheme ? '✅' : '❌'}`);

  await browser.close();

  // Summary
  console.log('\n' + '='.repeat(60));
  console.log('📋 FINAL VERDICT');
  console.log('='.repeat(60));

  const results = {
    consoleErrors: consoleErrors.length === 0,
    coreWebVitals: cwvPass,
    accessibility: violations.length === 0,
    hasForms: forms.length > 0,
    skipLink: !!skipLink,
    headerScroll: headerScrolled,
    animations: layersVisible
  };

  const passCount = Object.values(results).filter(Boolean).length;
  const totalCount = Object.keys(results).length;

  console.log(`\nChecks passed: ${passCount}/${totalCount}`);
  console.log('\nDetails:');
  Object.entries(results).forEach(([key, value]) => {
    console.log(`  ${value ? '✅' : '❌'} ${key}`);
  });

  const ship = consoleErrors.length === 0 && cwvPass && violations.length === 0;
  console.log(`\n${ship ? '🚀 SHIP' : '🛑 DO-NOT-SHIP'}`);

  return { ship, results, metrics, violations };
}

runQA().catch(console.error);