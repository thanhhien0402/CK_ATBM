
const { test, expect } = require('@playwright/test');

test('Bộ thu thập phát hiện vi phạm CSP thử nghiệm', async ({ page }) => {
    const nonce = 'csp-test-nonce';

    // Tạo trang thử nghiệm có CSP và hai script với quyền khác nhau.
    await page.route('http://csp-test.local/**', async (route) => {
        await route.fulfill({
            status: 200,
            contentType: 'text/html; charset=utf-8',
            headers: {
                'Content-Security-Policy':
                    `default-src 'self'; script-src 'nonce-${nonce}'`,
            },
            body: `
                <!DOCTYPE html>
                <html>
                <head>
                    <meta charset="utf-8">
                    <title>CSP Listener Test</title>

                    <script nonce="${nonce}">
                        window.__cspViolations = [];

                        document.addEventListener(
                            'securitypolicyviolation',
                            (event) => {
                                window.__cspViolations.push({
                                    violatedDirective: event.violatedDirective,
                                    effectiveDirective: event.effectiveDirective,
                                    blockedURI: event.blockedURI
                                });
                            }
                        );
                    </script>
                </head>
                <body>
                    <script>
                        window.__cspTestRan = true;
                    </script>
                </body>
                </html>
            `,
        });
    });

    await page.goto('http://csp-test.local/');

    // Chờ trình duyệt xử lý sự kiện vi phạm CSP.
    await expect.poll(async () => {
        return page.evaluate(
            () => window.__cspViolations?.length ?? 0
        );
    }).toBeGreaterThan(0);

    const result = await page.evaluate(() => ({
        testScriptRan: window.__cspTestRan === true,
        violations: window.__cspViolations ?? [],
    }));

    console.log(
        'CSP_LISTENER_TEST:',
        JSON.stringify(result, null, 2)
    );

    // Script không có nonce phải bị CSP chặn.
    expect(result.testScriptRan).toBe(false);

    // Bộ thu thập phải ghi nhận vi phạm script-src.
    expect(
        result.violations.some(
            (event) => event.effectiveDirective === 'script-src'
        )
    ).toBe(true);
});
