/**
 * Demo: build a small synthetic, properly redacted PDF in memory and verify
 * that the secret term is truly gone. Runs clean and exits 0 on PASS.
 *
 *   node examples/demo.mjs
 */
import { deflateSync } from 'node:zlib';
import { verifyPdf } from '../src/index.js';

const SECRET = 'Project Falcon-7';

// A minimal synthetic PDF: the visible text and the (compressed) content
// stream contain only the redaction marker, metadata is generic, and there
// are no annotations or attachments.
const content = deflateSync(Buffer.from('BT (Quarterly report - [REDACTED]) Tj ET'));
const pdf = Buffer.concat([
  Buffer.from('%PDF-1.7\n1 0 obj\n'),
  Buffer.from(`<< /Length ${content.length} /Filter /FlateDecode >>\nstream\n`),
  content,
  Buffer.from(
    '\nendstream\nendobj\n' +
    '2 0 obj\n<< /Title (Quarterly report) /Author (Finance team) >>\nendobj\n' +
    'trailer\n<< /Size 3 /Info 2 0 R >>\n%%EOF\n',
  ),
]);

const report = verifyPdf(pdf, [SECRET]);

console.log(report.summary);
console.log(`Score: ${report.score}/100 — leaks: ${report.leakCount}`);
console.log(`Checked: ${report.checkedLocations.join(', ')}`);

if (!report.pass) {
  for (const leak of report.leaks) {
    console.log(`  LEAK "${leak.term}" [${leak.location}/${leak.encoding}] ${leak.detail}`);
  }
  process.exit(1);
}
console.log('Demo OK: the redacted term is genuinely absent, not just covered.');
