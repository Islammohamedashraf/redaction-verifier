# redaction-verifier

**Verify that a redacted PDF or text file truly removed the sensitive terms — not merely covered them with a black rectangle.**

Drawing a black box over text in a PDF often leaves the original characters in the file: in the content stream, in document metadata, in a reviewer's comment, or in an attachment's filename. Anyone can copy-paste or extract them. `redaction-verifier` takes the list of terms that were supposed to be removed and searches the file for them in every place they commonly survive. It reports **PASS only if zero leaks are found**.

Zero dependencies. Node.js ≥ 18. MIT licensed.

> This tool answers a narrow question — *"are these specific terms gone?"* — as opposed to a general privacy audit of a PDF (producer strings, timestamps, fonts, etc.). Use it as the final check after redacting, before publishing.

## What is checked

For every secret term you supply, the verifier searches:

| Location | What it means |
|---|---|
| `raw` | The raw bytes of the file, in plain (UTF-8/Latin-1), **hex-encoded** (`<536563726574>`), and **UTF-16BE** encoded forms (with or without the `FEFF` BOM, raw or hex) |
| `stream` | **FlateDecode streams after inflation** (`node:zlib`) — where page content usually hides, invisible to a plain byte search |
| `metadata` | Document info fields **Title / Author / Subject / Keywords** (plus Creator / Producer), literal and hex string values, and **XMP** metadata |
| `annotation` | Annotation / comment text (`/Contents`, `/T`, `/Subj`, `/RC` on annotation objects) |
| `embedded-file` | Embedded attachment filenames and descriptions (`/F`, `/UF`, `/Desc` on file-specification objects) |
| `text` | Plain-text mode, for `.txt` files or extracted text |

Matching is case-insensitive by default (`caseSensitive: true` to change that). The report gives a score (percentage of terms with no leaks), the list of leaked terms, and every leak with its term, location, encoding, and a human-readable detail.

## Install

```sh
npm install redaction-verifier
```

Or clone the repository and run it directly — there is nothing to build and no dependencies to install.

## Library usage

```js
import { readFileSync } from 'node:fs';
import { verifyPdf, verifyText, verifyRedaction } from 'redaction-verifier';

const pdf = readFileSync('report-redacted.pdf');
const report = verifyPdf(pdf, ['Project Falcon-7', 'Jane Doe', '555-0134']);

console.log(report.status); // 'PASS' only if zero leaks
console.log(report.score);  // 0–100, share of terms with no leaks
for (const leak of report.leaks) {
  console.log(leak.term, leak.location, leak.encoding, leak.detail);
  // e.g. "Project Falcon-7" "stream" "plain" "Term found inside inflated FlateDecode stream #1 (plain form)."
}

// Plain text:
const textReport = verifyText(readFileSync('notes.txt', 'utf8'), ['Project Falcon-7']);

// Auto-detect: Buffers starting with %PDF are treated as PDFs, strings as text.
const auto = verifyRedaction(pdf, ['Project Falcon-7'], { caseSensitive: false });
```

### Report shape

```js
{
  status: 'PASS' | 'FAIL',   // PASS only when leakCount === 0
  pass: boolean,
  score: number,             // 0–100
  mode: 'pdf' | 'text',
  totalTerms: number,
  leakedTerms: string[],
  leakCount: number,
  leaks: [{ term, location, encoding, detail }],
  checkedLocations: string[],
  limits: string[],          // honest limits, see below
  summary: string,
}
```

## CLI usage

```sh
# terms.txt: one secret term per line ('#' starts a comment),
# or a JSON array of strings.
redaction-verifier report-redacted.pdf terms.txt
redaction-verifier report-redacted.pdf --terms terms.txt --json
redaction-verifier notes.txt terms.txt --text --case-sensitive
```

Exit codes: `0` = PASS (no leaks), `1` = FAIL (leaks found — do not publish), `2` = usage/IO error. That makes it easy to gate a publishing pipeline:

```sh
redaction-verifier release.pdf secrets.txt || echo "Redaction incomplete — aborting release"
```

## Example

```sh
node examples/demo.mjs
```

Builds a small synthetic, properly redacted PDF in memory and verifies it:

```
PASS — none of the 1 term(s) were found in raw, stream, metadata, annotation, embedded-file.
Score: 100/100 — leaks: 0
```

## Tests

```sh
npm test   # node --test
```

Tests build synthetic PDF fixtures in-test (no fixture files, no real data) and cover: a clean redacted PDF passing, a term hidden in a compressed FlateDecode stream, a term in metadata, a UTF-16BE-encoded term, a term in an annotation, a hex-encoded term, a term in an embedded filename, and plain-text mode.

## Honest limits

A PASS means *"none of the listed terms were found in the places searched"* — strong evidence of removal, not a mathematical guarantee. In particular:

- Only the exact terms you list are searched (case-insensitively by default). Paraphrases, translations, and reformatted variants (e.g. a phone number with different spacing) are not detected — list every form that must be gone.
- Only FlateDecode streams are decompressed. Other filters (LZWDecode, DCTDecode/JPEG, JBIG2Decode, JPXDecode, CCITTFaxDecode, Crypt) and encrypted PDFs are not decoded.
- Text rendered as vector outlines, raster images, or scanned pages has no searchable characters; detecting a term visible in an image requires OCR, which is out of scope.
- Object streams are searched after inflation, but objects inside them are not separately classified as metadata/annotations.
- Metadata/annotation extraction targets common fields; it is not a full PDF parser. Exotic encodings (PDFDocEncoding beyond Latin-1, custom font encodings / ToUnicode CMaps) may evade detection.

The same limits are included in every report (`report.limits`) and printed by the CLI, so a PASS is never presented without its caveats.

## ملخص بالعربية

أداة `redaction-verifier` تتحقق من أن المصطلحات الحساسة حُذفت فعلًا من ملف PDF أو ملف نصي بعد التعتيم (Redaction)، وليس مجرد تغطيتها بمستطيل أسود يخفيها عن العين بينما تبقى قابلة للنسخ والاستخراج.

تُعطي الأداة قائمة بالمصطلحات السرية التي كان يجب حذفها، فتبحث عنها في: بايتات الملف الخام، والتدفقات المضغوطة بصيغة FlateDecode بعد فك ضغطها، والصيغ المشفرة سداسيًا (Hex) وبترميز UTF-16BE، وبيانات المستند الوصفية (العنوان والمؤلف والموضوع والكلمات المفتاحية وXMP)، ونصوص التعليقات والحواشي، وأسماء الملفات المرفقة داخل المستند. لا تُعلن الأداة النجاح (PASS) إلا إذا لم تجد أي تسريب إطلاقًا، وتُظهر كل تسريب مع مكانه وترميزه، إضافة إلى قسم صريح بحدود الأداة: فهي تبحث عن المصطلحات المحددة حرفيًا فقط، ولا تفك تشفير الملفات المحمية أو الصور، ولا تقرأ النص المرسوم كصورة (يحتاج OCR).

الأداة بلا أي تبعيات، تعمل على Node.js 18 فأحدث، ومرخصة برخصة MIT. الاستخدام برمجيًا عبر `verifyPdf` و`verifyText`، أو من سطر الأوامر: `redaction-verifier file.pdf terms.txt` مع رموز خروج مناسبة لأتمتة النشر (0 للنجاح، 1 لوجود تسريب).

## License

MIT © Islam Shaaban. See [LICENSE](LICENSE).
