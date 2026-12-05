const { chromium } = require('playwright');
const assert = require('node:assert/strict');
(async () => {
  const browser = await chromium.launch({ headless: true });
  const page = await browser.newPage({ viewport: { width: 390, height: 844 } });
  const failures = [];
  const errors = [];
  page.on('pageerror', error => errors.push(error.message));
  async function test(name, fn) {
    try { await fn(); console.log('PASS', name); } catch (error) { failures.push(name + ': ' + error.message); console.error('FAIL', name, error.message); }
  }
  try {
    await page.goto('http://127.0.0.1:8769/', { waitUntil: 'load' });
    await page.locator('#part16-153').waitFor({ timeout: 20000 });
    await test('Chapter 16 sections and navigation', async () => {
      assert.equal(await page.locator('section[id^="part16-"]').count(), 153);
      await page.locator('#menu-open').click();
      await page.locator('#guide-section-search').fill('16.148');
      await page.locator('#guide-menu a[href="#part16-148"]').click();
      assert.equal(await page.locator('#guide-menu').evaluate(el => el.open), false);
      assert.equal(new URL(page.url()).hash, '#part16-148');
    });
    await test('No empty lesson lab placeholders', async () => {
      const empty = await page.locator('[data-lab],[data-lab14],[data-lab15]').evaluateAll(els => els.filter(el => !el.children.length).map(el => el.closest('section[id]')?.id || el.outerHTML));
      assert.deepEqual(empty, []);
    });
    await test('Subnet defense calculator', async () => {
      const lab = page.locator('#part16-18 .defense-lab');
      await lab.locator('input').fill('30');
      assert.match(await lab.locator('output').innerText(), /Usable: 2/);
    });
    await test('Multi-pass deduplication and reset', async () => {
      const lab = page.locator('#part16-25 .defense-lab');
      for (let i=0;i<3;i++) await lab.locator('[data-action="next"]').click();
      assert.match(await lab.locator('output').innerText(), /Unique identities: 3/);
      await lab.locator('[data-action="reset"]').click();
      assert.match(await lab.locator('output').innerText(), /Unique identities: 0/);
    });
    await test('Precision and recall', async () => {
      const lab = page.locator('#part16-121 .defense-lab');
      assert.match(await lab.locator('output').innerText(), /Precision = 80\.0%/);
      assert.match(await lab.locator('output').innerText(), /Recall = 80\.0%/);
      await lab.locator('input').nth(0).fill('0');
      assert.match(await lab.locator('output').innerText(), /Precision = 0\.0%/);
    });
    await test('Oral defense answer and navigation', async () => {
      const lab = page.locator('#part16-148 .defense-lab');
      const q = await lab.locator('[data-question]').innerText();
      await lab.locator('[data-action="show"]').click();
      assert.notEqual(await lab.locator('output').innerText(), 'أجب بصوت مرتفع ثم اعرض الإجابة.');
      await lab.locator('[data-action="next"]').click();
      assert.notEqual(await lab.locator('[data-question]').innerText(), q);
    });
    await test('Final assessment controls', async () => {
      const lab = page.locator('#part16-149 .defense-lab');
      assert.equal(await lab.locator('[data-action="finish"]').isDisabled(), true);
      await lab.locator('input[type=radio]').first().check();
      assert.match(await lab.locator('[data-progress]').innerText(), /1 \/ 36/);
      await lab.locator('[data-action="reset"]').click();
      assert.match(await lab.locator('[data-progress]').innerText(), /0 \/ 36/);
    });
    await test('Readiness checklist', async () => {
      for (const id of ['#part15-4','#part15-139','#part16-152']) {
        const box=page.locator(id+' input[type=checkbox]').first();
        await box.check();
        assert.equal(await box.isChecked(), true);
      }
    });
    await test('MAC normalization', async () => {
      const lab=page.locator('#part16-135 .defense-lab');
      await lab.locator('input').fill('02-AA-BB-CC-DD-05');
      assert.match(await lab.locator('output').innerText(), /02:aa:bb:cc:dd:05/);
      await lab.locator('input').fill('not-a-mac');
      assert.match(await lab.locator('output').innerText(), /غير صالحة/);
    });
    await test('Mobile document width', async () => {
      const widths=await page.evaluate(()=>({actual:document.documentElement.scrollWidth,viewport:innerWidth}));
      assert.ok(widths.actual <= widths.viewport + 2, JSON.stringify(widths));
    });
    await test('Runtime JavaScript errors', async () => assert.deepEqual(errors, []));
  } finally { await browser.close(); }
  if (failures.length) throw new Error(failures.join('\n'));
})().catch(err => { console.error(err); process.exitCode=1; });
