
const { test, expect } = require('@playwright/test');
const fs = require('fs');
const path = require('path');

const BASE_URL = 'http://localhost:3000';

test('Thu thập sự kiện vi phạm CSP ban đầu', async ({ page }) => {
    const cspEvents = [];

    // Đăng ký trước khi tải trang để không bỏ lỡ sự kiện ban đầu.
    await page.addInitScript(() => {
        window.__cspViolations = [];

        document.addEventListener('securitypolicyviolation', (event) => {
            window.__cspViolations.push({
                documentURI: event.documentURI,
                violatedDirective: event.violatedDirective,
                effectiveDirective: event.effectiveDirective,
                blockedURI: event.blockedURI,
                disposition: event.disposition,
                sourceFile: event.sourceFile,
                lineNumber: event.lineNumber,
                columnNumber: event.columnNumber,
                timestamp: Date.now(),
            });
        });
    });

    // Vẫn ghi nhận thông báo console liên quan CSP.
    page.on('console', (message) => {
        const text = message.text();

        if (/content security policy|violates the following/i.test(text)) {
            cspEvents.push({
                type: 'console',
                message: text,
                collectedAt: new Date().toISOString(),
            });
        }
    });

    const response = await page.goto(BASE_URL);

    expect(response).not.toBeNull();
    expect(response.status()).toBeLessThan(500);

    await page.waitForLoadState('networkidle').catch(() => { });

    const browserViolations = await page.evaluate(() => {
        return window.__cspViolations || [];
    });

    const result = {
        collectedAt: new Date().toISOString(),
        url: page.url(),
        browserViolationCount: browserViolations.length,
        browserViolations,
        consoleEventCount: cspEvents.length,
        consoleEvents: cspEvents,
        note:
            'Kết quả chỉ phản ánh các sự kiện quan sát được trong lần tải trang này; không phải kết luận tổng thể về bảo mật XSS/CSP.',
    };

    const outputDir = path.join(__dirname, '..', 'results');
    fs.mkdirSync(outputDir, { recursive: true });

    fs.writeFileSync(
        path.join(outputDir, 'baseline-csp-events.json'),
        JSON.stringify(result, null, 2),
        'utf8'
    );

    console.log('BASELINE_CSP_EVENTS:', JSON.stringify(result, null, 2));
    console.log('Đã lưu kết quả tại: results/baseline-csp-events.json');

    expect(Array.isArray(browserViolations)).toBe(true);
});
