// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

const fs = require('node:fs');
const path = require('node:path');

class FlakeReporter {
  constructor() {
    this.flakyTests = [];
  }

  onTestEnd(test, result) {
    if (test.outcome() === 'flaky' && result.status === 'passed') {
      const title = test.titlePath().filter(Boolean).join(' > ');
      this.flakyTests.push({
        title,
        file: test.location.file,
        line: test.location.line,
        retries: result.retry,
      });
      console.warn(
        `::warning title=Flaky test::${title} passed only on retry #${result.retry}`,
      );
    }
  }

  onEnd() {
    const outDir = path.join(process.cwd(), 'playwright-report');
    fs.mkdirSync(outDir, { recursive: true });
    fs.writeFileSync(
      path.join(outDir, 'flaky-tests.json'),
      JSON.stringify(
        { flakyCount: this.flakyTests.length, tests: this.flakyTests },
        null,
        2,
      ),
    );
  }
}

module.exports = FlakeReporter;
