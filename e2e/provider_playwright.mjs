import { chromium } from "playwright";

const target = process.argv[2];
const timeout = Number(process.argv[3] || "10000");
if (!target) {
  process.stderr.write("target URL required\n");
  process.exit(2);
}

let browser;
try {
  browser = await chromium.launch({ headless: true });
  const page = await browser.newPage();
  let requestCount = 0;
  page.on("request", () => { requestCount += 1; });
  const response = await page.goto(target, {
    waitUntil: "domcontentloaded",
    timeout: Math.max(1000, timeout),
  });
  const payload = {
    url: page.url(),
    title: (await page.title()).slice(0, 200),
    status: response ? response.status() : null,
    requests: requestCount,
  };
  process.stdout.write(JSON.stringify(payload));
} catch (error) {
  process.stderr.write(String(error));
  process.exitCode = 1;
} finally {
  if (browser) await browser.close();
}
