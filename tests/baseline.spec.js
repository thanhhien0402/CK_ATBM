
const { test, expect } = require('@playwright/test');
const fs = require('fs');
const path = require('path');

const BASE_URL = 'http://localhost:3000';

test('Juice Shop có thể truy cập', async ({ page }) => {
    const response = await page.goto(BASE_URL);

    console.log('URL thực tế:', page.url());

    expect(response).not.toBeNull();
    expect(response.status()).toBeLessThan(500);

    // Đảm bảo trình duyệt đã mở được nội dung trang.
    await expect(page.locator('body')).not.toBeEmpty();

    // Kiểm tra URL để tránh vô tình khảo sát nhầm website.
    expect(new URL(page.url()).origin).toBe(
        new URL(BASE_URL).origin
    );
});

test('Khảo sát và lưu header bảo mật ban đầu', async ({ page }) => {
    const response = await page.goto(BASE_URL);

    console.log('URL thực tế:', page.url());

    expect(response).not.toBeNull();
    expect(response.status()).toBeLessThan(500);

    // Chỉ thu thập kết quả khi đang truy cập đúng địa chỉ Juice Shop.
    expect(new URL(page.url()).origin).toBe(
        new URL(BASE_URL).origin
    );

    const headers = await response.allHeaders();

    const result = {
        collectedAt: new Date().toISOString(),
        url: page.url(),
        status: response.status(),
        securityHeaders: {
            'content-security-policy':
                headers['content-security-policy'] ?? null,

            'content-security-policy-report-only':
                headers['content-security-policy-report-only'] ?? null,

            'x-content-type-options':
                headers['x-content-type-options'] ?? null,

            'x-frame-options':
                headers['x-frame-options'] ?? null,
        },
    };

    const outputDir = path.join(__dirname, '..', 'results');

    fs.mkdirSync(outputDir, { recursive: true });

    const outputFile = path.join(
        outputDir,
        'baseline-headers.json'
    );

    fs.writeFileSync(
        outputFile,
        JSON.stringify(result, null, 2),
        'utf8'
    );

    console.log(
        'BASELINE_SECURITY_HEADERS:',
        JSON.stringify(result, null, 2)
    );

    console.log('Đã lưu kết quả tại:', outputFile);
});

test('Kiểm tra CSP được khai báo trong HTML', async ({ page }) => {
    await page.goto(BASE_URL);

    const cspMetaTags = await page
        .locator('meta[http-equiv]')
        .evaluateAll((elements) =>
            elements
                .filter((element) =>
                    element
                        .getAttribute('http-equiv')
                        ?.toLowerCase()
                        .includes('content-security-policy')
                )
                .map((element) => ({
                    httpEquiv: element.getAttribute('http-equiv'),
                    content: element.getAttribute('content'),
                }))
        );

    console.log(
        'CSP_META_TAGS:',
        JSON.stringify(cspMetaTags, null, 2)
    );
});
