import { test } from 'node:test';
import assert from 'node:assert/strict';
import { deflateSync } from 'node:zlib';
import { verifyPdf, verifyText, verifyRedaction, encodeUtf16Be } from '../src/index.js';

/**
 * Build a small synthetic PDF in-test. No fixture files, no real data.
 * `objects` is an array of object bodies (strings or Buffers); a minimal
 * catalog/pages/info structure is added around them. Cross-reference offsets
 * are intentionally approximate — the verifier parses content, not xref.
 */
function makePdf(objects, { info = '' } = {}) {
  const parts = [Buffer.from('%PDF-1.7\n', 'latin1')];
  objects.forEach((body, i) => {
    parts.push(Buffer.from(`${i + 1} 0 obj\n`, 'latin1'));
    parts.push(Buffer.isBuffer(body) ? body : Buffer.from(body, 'latin1'));
    parts.push(Buffer.from('\nendobj\n', 'latin1'));
  });
  const infoObj = objects.length + 1;
  parts.push(Buffer.from(`${infoObj} 0 obj\n<< ${info} >>\nendobj\n`, 'latin1'));
  parts.push(Buffer.from(
    `trailer\n<< /Size ${infoObj + 1} /Info ${infoObj} 0 R >>\n%%EOF\n`, 'latin1'));
  return Buffer.concat(parts);
}

function streamObject(dict, data) {
  return Buffer.concat([
    Buffer.from(`<< ${dict} /Length ${data.length} >>\nstream\n`, 'latin1'),
    data,
    Buffer.from('\nendstream', 'latin1'),
  ]);
}

const SECRET = 'Project Falcon-7';

test('clean redacted PDF passes with zero leaks', () => {
  const pdf = makePdf(
    [streamObject('', Buffer.from('BT (Quarterly report - [REDACTED]) Tj ET', 'latin1'))],
    { info: '/Title (Quarterly report) /Author (Finance team)' },
  );
  const report = verifyPdf(pdf, [SECRET]);
  assert.equal(report.status, 'PASS');
  assert.equal(report.pass, true);
  assert.equal(report.score, 100);
  assert.equal(report.leakCount, 0);
  assert.deepEqual(report.leakedTerms, []);
  assert.ok(report.limits.length > 0, 'report carries an honest-limits section');
});

test('term hidden in a FlateDecode stream fails (stream location)', () => {
  const content = Buffer.from(`BT (${SECRET} launch date) Tj ET`, 'latin1');
  const compressed = deflateSync(content);
  assert.ok(!compressed.includes(Buffer.from(SECRET)), 'fixture: term not in raw bytes');
  const pdf = makePdf([streamObject('/Filter /FlateDecode', compressed)]);
  const report = verifyPdf(pdf, [SECRET]);
  assert.equal(report.status, 'FAIL');
  assert.equal(report.pass, false);
  assert.ok(
    report.leaks.some((l) => l.location === 'stream' && l.term === SECRET),
    `expected a stream leak, got ${JSON.stringify(report.leaks)}`,
  );
});

test('term in metadata fails (metadata location)', () => {
  const pdf = makePdf(
    [streamObject('', Buffer.from('BT (Public summary) Tj ET', 'latin1'))],
    { info: `/Title (${SECRET} briefing) /Author (Someone) /Keywords (internal)` },
  );
  const report = verifyPdf(pdf, [SECRET]);
  assert.equal(report.status, 'FAIL');
  assert.ok(
    report.leaks.some((l) => l.location === 'metadata' && /\/Title/.test(l.detail)),
    `expected a metadata /Title leak, got ${JSON.stringify(report.leaks)}`,
  );
});

test('UTF-16BE encoded term fails (utf-16be encoding)', () => {
  // Term stored only as a UTF-16BE hex string, as many PDF producers write it.
  const hex = encodeUtf16Be(SECRET, { bom: true }).toString('hex').toUpperCase();
  const pdf = makePdf([`<< /Note <${hex}> >>`]);
  assert.ok(!pdf.includes(Buffer.from(SECRET)), 'fixture: plain term absent');
  const report = verifyPdf(pdf, [SECRET]);
  assert.equal(report.status, 'FAIL');
  assert.ok(
    report.leaks.some((l) => l.encoding === 'utf-16be' || l.encoding === 'utf-16be-hex'),
    `expected a utf-16be leak, got ${JSON.stringify(report.leaks)}`,
  );
});

test('term in an annotation/comment fails (annotation location)', () => {
  const pdf = makePdf([
    '<< /Type /Annot /Subtype /Text /Rect [0 0 20 20] ' +
      `/Contents (Check ${SECRET} figures before release) /T (Reviewer) >>`,
    streamObject('', Buffer.from('BT (Public summary) Tj ET', 'latin1')),
  ]);
  const report = verifyPdf(pdf, [SECRET]);
  assert.equal(report.status, 'FAIL');
  assert.ok(
    report.leaks.some((l) => l.location === 'annotation' && l.term === SECRET),
    `expected an annotation leak, got ${JSON.stringify(report.leaks)}`,
  );
});

test('hex-encoded term fails (hex encoding)', () => {
  const hex = Buffer.from(SECRET, 'utf8').toString('hex').toUpperCase();
  const pdf = makePdf([`<< /Note <${hex}> >>`]);
  const report = verifyPdf(pdf, [SECRET]);
  assert.equal(report.status, 'FAIL');
  assert.ok(report.leaks.some((l) => l.encoding === 'hex'));
});

test('term in an embedded filename fails (embedded-file location)', () => {
  const pdf = makePdf([
    `<< /Type /Filespec /F (${SECRET}-notes.txt) /UF (${SECRET}-notes.txt) ` +
      '/EF << /F 2 0 R >> >>',
    streamObject('/Type /EmbeddedFile', Buffer.from('attachment body', 'latin1')),
  ]);
  const report = verifyPdf(pdf, [SECRET]);
  assert.equal(report.status, 'FAIL');
  assert.ok(
    report.leaks.some((l) => l.location === 'embedded-file'),
    `expected an embedded-file leak, got ${JSON.stringify(report.leaks)}`,
  );
});

test('plain-text mode: clean text passes, leaking text fails', () => {
  const clean = verifyText('Quarterly report — [REDACTED] section removed.', [SECRET]);
  assert.equal(clean.status, 'PASS');
  assert.equal(clean.mode, 'text');

  const dirty = verifyText(`Notes about ${SECRET.toLowerCase()} go here.`, [SECRET]);
  assert.equal(dirty.status, 'FAIL');
  assert.equal(dirty.leaks[0].location, 'text');
});

test('verifyRedaction auto-detects PDF buffers vs text, score reflects leaks', () => {
  const pdf = makePdf([], { info: `/Subject (${SECRET})` });
  const report = verifyRedaction(pdf, [SECRET, 'Unrelated Term']);
  assert.equal(report.mode, 'pdf');
  assert.equal(report.status, 'FAIL');
  assert.equal(report.score, 50);
  assert.deepEqual(report.leakedTerms, [SECRET]);

  const textReport = verifyRedaction('nothing sensitive here', [SECRET]);
  assert.equal(textReport.mode, 'text');
  assert.equal(textReport.status, 'PASS');
});
