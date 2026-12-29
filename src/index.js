/**
 * redaction-verifier
 *
 * Verify that specific sensitive terms are truly gone from a PDF or plain
 * text — not merely covered by a black rectangle.
 *
 * Zero dependencies. Node.js >= 18 (uses node:zlib for FlateDecode).
 *
 * What is checked for every term:
 *   - raw bytes of the file (UTF-8 / Latin-1 form)
 *   - FlateDecode streams, after inflation with node:zlib
 *   - hex-encoded form (e.g. <536563726574> for "Secret")
 *   - UTF-16BE encoded form (with or without the FEFF BOM), raw and hex
 *   - document metadata fields: Title / Author / Subject / Keywords
 *     (plus Creator / Producer), literal and hex string values, and XMP
 *   - annotation / comment text (/Contents, /T, /Subj on annotation objects)
 *   - embedded filenames (/F, /UF on file-specification objects)
 *   - plain-text mode for .txt / extracted text
 *
 * PASS is reported only when zero leaks are found.
 */

import { inflateSync, inflateRawSync } from 'node:zlib';

export const HONEST_LIMITS = Object.freeze([
  'This tool searches for the exact terms you supply (case-insensitively by default). It cannot find a secret you did not list, nor paraphrases, translations, or reformatted variants (e.g. a phone number with different spacing or separators).',
  'Only FlateDecode streams are decompressed. Other PDF filters (LZWDecode, DCTDecode/JPEG, JBIG2Decode, JPXDecode, CCITTFaxDecode, Crypt) and encrypted PDFs are not decoded, so terms hidden solely inside those streams will not be seen.',
  'Text rendered as vector outlines, raster images, or scanned pages contains no searchable characters; OCR would be required and is out of scope. A term visible in an image will not be detected.',
  'Object streams (/ObjStm) and cross-reference streams are FlateDecode streams, so their inflated bytes are searched; however, individual objects inside them are not separately parsed for metadata/annotation classification.',
  'Metadata and annotation extraction is a targeted parser for common fields, not a full PDF parser. Exotic encodings (e.g. PDFDocEncoding characters outside Latin-1, custom font encodings / ToUnicode CMaps that remap glyph codes) may evade detection.',
  'A PASS means "none of the listed terms were found in the places searched" — it is strong evidence of removal, not a mathematical guarantee that the document is safe to publish.',
]);

const METADATA_FIELDS = ['Title', 'Author', 'Subject', 'Keywords', 'Creator', 'Producer'];
const ANNOTATION_FIELDS = ['Contents', 'T', 'Subj', 'RC'];
const FILENAME_FIELDS = ['F', 'UF', 'Desc'];

/* ---------------------------------------------------------------- helpers */

function normalizeTerms(terms) {
  if (!Array.isArray(terms)) throw new TypeError('terms must be an array of strings');
  const seen = new Set();
  const out = [];
  for (const t of terms) {
    if (typeof t !== 'string') throw new TypeError('every term must be a string');
    const term = t.trim();
    if (!term) continue;
    const key = term.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(term);
  }
  return out;
}

/** Encode a JS string as UTF-16BE bytes (optionally with FEFF BOM). */
export function encodeUtf16Be(str, { bom = false } = {}) {
  const buf = Buffer.alloc(str.length * 2 + (bom ? 2 : 0));
  let offset = 0;
  if (bom) {
    buf[0] = 0xfe;
    buf[1] = 0xff;
    offset = 2;
  }
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    buf[offset + i * 2] = (code >> 8) & 0xff;
    buf[offset + i * 2 + 1] = code & 0xff;
  }
  return buf;
}

function decodeUtf16Be(buf) {
  let start = 0;
  if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) start = 2;
  let out = '';
  for (let i = start; i + 1 < buf.length; i += 2) {
    out += String.fromCharCode((buf[i] << 8) | buf[i + 1]);
  }
  return out;
}

/** Lower-cased Latin-1 view of a buffer: byte-preserving, safe for ASCII search. */
function latin1Lower(buf) {
  return buf.toString('latin1').toLowerCase();
}

function needle(term, caseSensitive) {
  return caseSensitive ? term : term.toLowerCase();
}

function haystackText(text, caseSensitive) {
  return caseSensitive ? text : text.toLowerCase();
}

/**
 * Search a buffer for a term in plain, hex-encoded and UTF-16BE forms.
 * Returns an array of encodings found: 'plain' | 'hex' | 'utf-16be' | 'utf-16be-hex'.
 */
function searchBuffer(buf, term, caseSensitive) {
  const found = [];
  const lower = latin1Lower(buf);
  const raw = buf.toString('latin1');

  // Plain (UTF-8 bytes interpreted via Latin-1 view works for ASCII and for
  // byte-exact UTF-8 sequences, because both sides go through the same view).
  const plainNeedle = Buffer.from(term, 'utf8').toString('latin1');
  const plainHit = caseSensitive
    ? raw.includes(plainNeedle)
    : lower.includes(plainNeedle.toLowerCase());
  if (plainHit) found.push('plain');

  // Hex-encoded: <536563726574>, also tolerate whitespace between byte pairs.
  const hex = Buffer.from(term, 'utf8').toString('hex');
  const hexSpaced = hex.replace(/(..)/g, '$1 ').trim();
  if (lower.includes(hex) || lower.includes(hexSpaced)) found.push('hex');

  // UTF-16BE raw bytes (with or without BOM — searching without BOM matches both).
  // Case-insensitive: also try the lower/upper-cased term encodings.
  const variants = caseSensitive
    ? [term]
    : [...new Set([term, term.toLowerCase(), term.toUpperCase()])];
  let utf16Hit = false;
  let utf16HexHit = false;
  for (const variant of variants) {
    const encoded = encodeUtf16Be(variant);
    if (buf.includes(encoded)) utf16Hit = true;
    const encodedHex = encoded.toString('hex');
    const encodedHexSpaced = encodedHex.replace(/(..)/g, '$1 ').trim();
    if (lower.includes(encodedHex) || lower.includes(encodedHexSpaced)) utf16HexHit = true;
  }
  if (utf16Hit) found.push('utf-16be');
  if (utf16HexHit) found.push('utf-16be-hex');

  return found;
}

/* ------------------------------------------------------- PDF string parsing */

/** Parse a PDF literal string starting at text[start] === '('. Returns {bytes, end} or null. */
function parseLiteralString(text, start) {
  if (text[start] !== '(') return null;
  const bytes = [];
  let depth = 1;
  let i = start + 1;
  while (i < text.length && depth > 0) {
    const ch = text[i];
    if (ch === '\\') {
      const next = text[i + 1];
      if (next === undefined) break;
      if (next === 'n') { bytes.push(0x0a); i += 2; }
      else if (next === 'r') { bytes.push(0x0d); i += 2; }
      else if (next === 't') { bytes.push(0x09); i += 2; }
      else if (next === 'b') { bytes.push(0x08); i += 2; }
      else if (next === 'f') { bytes.push(0x0c); i += 2; }
      else if (next === '(' || next === ')' || next === '\\') {
        bytes.push(next.charCodeAt(0)); i += 2;
      } else if (next >= '0' && next <= '7') {
        let octal = next;
        let j = i + 2;
        while (j < text.length && octal.length < 3 && text[j] >= '0' && text[j] <= '7') {
          octal += text[j]; j++;
        }
        bytes.push(parseInt(octal, 8) & 0xff);
        i = j;
      } else if (next === '\r' || next === '\n') {
        // Line continuation: skip the newline (and a following \n after \r).
        i += 2;
        if (next === '\r' && text[i] === '\n') i++;
      } else {
        bytes.push(next.charCodeAt(0) & 0xff);
        i += 2;
      }
    } else if (ch === '(') {
      depth++;
      bytes.push(0x28);
      i++;
    } else if (ch === ')') {
      depth--;
      if (depth > 0) bytes.push(0x29);
      i++;
    } else {
      bytes.push(ch.charCodeAt(0) & 0xff);
      i++;
    }
  }
  if (depth !== 0) return null;
  return { bytes: Buffer.from(bytes), end: i };
}

/** Parse a PDF hex string starting at text[start] === '<' (single). Returns {bytes, end} or null. */
function parseHexString(text, start) {
  if (text[start] !== '<' || text[start + 1] === '<') return null;
  const close = text.indexOf('>', start + 1);
  if (close === -1) return null;
  let hex = text.slice(start + 1, close).replace(/[^0-9a-fA-F]/g, '');
  if (hex.length % 2 === 1) hex += '0';
  return { bytes: Buffer.from(hex, 'hex'), end: close + 1 };
}

/** Decode PDF string bytes: UTF-16BE if BOM present, else Latin-1 (≈ PDFDocEncoding for ASCII). */
function decodePdfStringBytes(bytes) {
  if (bytes.length >= 2 && bytes[0] === 0xfe && bytes[1] === 0xff) {
    return decodeUtf16Be(bytes);
  }
  // Some producers write UTF-16BE without a BOM; detect the NUL pattern.
  if (bytes.length >= 4 && bytes.length % 2 === 0) {
    let nulHigh = 0;
    for (let i = 0; i < bytes.length; i += 2) if (bytes[i] === 0) nulHigh++;
    if (nulHigh === bytes.length / 2) return decodeUtf16Be(bytes);
  }
  return bytes.toString('latin1');
}

/**
 * Extract values of the named dictionary fields from PDF text (Latin-1 view).
 * Returns [{field, value, encoding}] where value is the decoded string and
 * encoding is 'literal' | 'hex' | 'utf-16be' (hex/literal carrying UTF-16BE).
 */
function extractFields(text, fields) {
  const results = [];
  for (const field of fields) {
    const re = new RegExp(`/${field}(?![A-Za-z0-9])\\s*`, 'g');
    let match;
    while ((match = re.exec(text)) !== null) {
      const pos = match.index + match[0].length;
      const ch = text[pos];
      let parsed = null;
      let kind = null;
      if (ch === '(') { parsed = parseLiteralString(text, pos); kind = 'literal'; }
      else if (ch === '<' && text[pos + 1] !== '<') { parsed = parseHexString(text, pos); kind = 'hex'; }
      if (!parsed) continue;
      const isUtf16 = parsed.bytes.length >= 2 && parsed.bytes[0] === 0xfe && parsed.bytes[1] === 0xff;
      results.push({
        field,
        value: decodePdfStringBytes(parsed.bytes),
        encoding: isUtf16 ? 'utf-16be' : kind,
      });
      re.lastIndex = Math.max(re.lastIndex, parsed.end);
    }
  }
  return results;
}

/** Split PDF text into indirect-object chunks ("n g obj ... endobj"). */
function objectChunks(text) {
  const chunks = [];
  const re = /\b\d+\s+\d+\s+obj\b([\s\S]*?)\bendobj\b/g;
  let match;
  while ((match = re.exec(text)) !== null) chunks.push(match[1]);
  return chunks;
}

/** Extract and inflate every stream...endstream block that inflates cleanly. */
function inflatedStreams(buf) {
  const streams = [];
  const text = buf.toString('latin1');
  let searchFrom = 0;
  for (;;) {
    const kw = text.indexOf('stream', searchFrom);
    if (kw === -1) break;
    // Avoid matching the "stream" inside "endstream".
    if (kw >= 3 && text.slice(kw - 3, kw) === 'end') { searchFrom = kw + 6; continue; }
    let dataStart = kw + 'stream'.length;
    if (text[dataStart] === '\r' && text[dataStart + 1] === '\n') dataStart += 2;
    else if (text[dataStart] === '\n' || text[dataStart] === '\r') dataStart += 1;
    else { searchFrom = kw + 6; continue; }

    const endKw = text.indexOf('endstream', dataStart);
    if (endKw === -1) break;
    let dataEnd = endKw;
    // The EOL immediately before endstream is not part of the stream data.
    if (dataEnd >= 2 && text[dataEnd - 2] === '\r' && text[dataEnd - 1] === '\n') dataEnd -= 2;
    else if (text[dataEnd - 1] === '\n' || text[dataEnd - 1] === '\r') dataEnd -= 1;

    const data = buf.subarray(dataStart, dataEnd);
    let inflated = null;
    try { inflated = inflateSync(data); } catch { /* try raw deflate below */ }
    if (!inflated) {
      try { inflated = inflateRawSync(data); } catch { /* not a FlateDecode stream */ }
    }
    if (inflated) streams.push(inflated);
    searchFrom = endKw + 'endstream'.length;
  }
  return streams;
}

/* ------------------------------------------------------------------ report */

function buildReport({ mode, terms, leaks, checkedLocations }) {
  const leakedTerms = [...new Set(leaks.map((l) => l.term))];
  const pass = leaks.length === 0;
  const score = terms.length === 0
    ? 100
    : Math.max(0, Math.round(((terms.length - leakedTerms.length) / terms.length) * 100));
  return {
    status: pass ? 'PASS' : 'FAIL',
    pass,
    score,
    mode,
    totalTerms: terms.length,
    leakedTerms,
    leakCount: leaks.length,
    leaks,
    checkedLocations,
    limits: [...HONEST_LIMITS],
    summary: pass
      ? `PASS — none of the ${terms.length} term(s) were found in ${checkedLocations.join(', ')}.`
      : `FAIL — ${leakedTerms.length} of ${terms.length} term(s) still present (${leaks.length} leak(s) found). Do not publish this file as redacted.`,
  };
}

/* -------------------------------------------------------------- public API */

/**
 * Verify a PDF (Buffer / Uint8Array) against a list of secret terms.
 * @param {Buffer|Uint8Array} input
 * @param {string[]} terms
 * @param {{caseSensitive?: boolean}} [options]
 */
export function verifyPdf(input, terms, options = {}) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(input);
  const cleanTerms = normalizeTerms(terms);
  const caseSensitive = options.caseSensitive === true;
  const leaks = [];
  const add = (term, location, encoding, detail) =>
    leaks.push({ term, location, encoding, detail });

  const text = buf.toString('latin1');
  const streams = inflatedStreams(buf);

  // Structured locations, extracted once.
  const metadata = extractFields(text, METADATA_FIELDS);
  // XMP metadata (raw or inside an inflated stream).
  const xmpSources = [text, ...streams.map((s) => s.toString('latin1'))];
  const chunks = objectChunks(text);
  const annotationValues = [];
  const filenameValues = [];
  for (const chunk of chunks) {
    if (/\/Type\s*\/Annot\b/.test(chunk) ||
        /\/Subtype\s*\/(Text|FreeText|Highlight|Underline|Squiggly|StrikeOut|Caret|Stamp|Ink|Popup)\b/.test(chunk)) {
      annotationValues.push(...extractFields(chunk, ANNOTATION_FIELDS));
    }
    if (/\/Type\s*\/Filespec\b/.test(chunk) || /\/EmbeddedFile\b/.test(chunk) || /\/EF\b/.test(chunk)) {
      filenameValues.push(...extractFields(chunk, FILENAME_FIELDS));
    }
  }
  // Fallback: a /Contents value in a document that mentions annotations but
  // whose objects we could not chunk (e.g. all inside an object stream).
  if (annotationValues.length === 0 && /\/Annot/.test(text)) {
    annotationValues.push(...extractFields(text, ['Contents']));
  }

  for (const term of cleanTerms) {
    // 1. Raw bytes (plain / hex / UTF-16BE forms).
    for (const encoding of searchBuffer(buf, term, caseSensitive)) {
      add(term, 'raw', encoding, `Term found in the raw file bytes (${encoding} form).`);
    }

    // 2. Inflated FlateDecode streams.
    streams.forEach((stream, index) => {
      for (const encoding of searchBuffer(stream, term, caseSensitive)) {
        add(term, 'stream', encoding,
          `Term found inside inflated FlateDecode stream #${index + 1} (${encoding} form).`);
      }
    });

    // 3. Metadata fields.
    for (const entry of metadata) {
      if (haystackText(entry.value, caseSensitive).includes(needle(term, caseSensitive))) {
        add(term, 'metadata', entry.encoding,
          `Term found in document metadata field /${entry.field}.`);
      }
    }
    for (const source of xmpSources) {
      const xmpMatch = source.match(/<x:xmpmeta[\s\S]*?<\/x:xmpmeta>/i) ||
        source.match(/<rdf:RDF[\s\S]*?<\/rdf:RDF>/i);
      if (xmpMatch && haystackText(xmpMatch[0], caseSensitive).includes(needle(term, caseSensitive))) {
        add(term, 'metadata', 'xmp', 'Term found in XMP metadata.');
        break;
      }
    }

    // 4. Annotations / comments.
    for (const entry of annotationValues) {
      if (haystackText(entry.value, caseSensitive).includes(needle(term, caseSensitive))) {
        add(term, 'annotation', entry.encoding,
          `Term found in annotation/comment field /${entry.field}.`);
      }
    }

    // 5. Embedded filenames.
    for (const entry of filenameValues) {
      if (haystackText(entry.value, caseSensitive).includes(needle(term, caseSensitive))) {
        add(term, 'embedded-file', entry.encoding,
          `Term found in embedded-file field /${entry.field} (filename/description).`);
      }
    }
  }

  return buildReport({
    mode: 'pdf',
    terms: cleanTerms,
    leaks,
    checkedLocations: ['raw', 'stream', 'metadata', 'annotation', 'embedded-file'],
  });
}

/**
 * Verify plain text against a list of secret terms.
 * @param {string} text
 * @param {string[]} terms
 * @param {{caseSensitive?: boolean}} [options]
 */
export function verifyText(text, terms, options = {}) {
  if (typeof text !== 'string') throw new TypeError('text must be a string');
  const cleanTerms = normalizeTerms(terms);
  const caseSensitive = options.caseSensitive === true;
  const leaks = [];
  const haystack = haystackText(text, caseSensitive);
  for (const term of cleanTerms) {
    if (haystack.includes(needle(term, caseSensitive))) {
      leaks.push({
        term,
        location: 'text',
        encoding: 'plain',
        detail: 'Term found in the plain text.',
      });
    }
  }
  return buildReport({
    mode: 'text',
    terms: cleanTerms,
    leaks,
    checkedLocations: ['text'],
  });
}

/**
 * Convenience entry point. Buffers/Uint8Arrays are treated as PDFs when they
 * start with "%PDF" (or when options.mode === 'pdf'); strings are plain text.
 * @param {Buffer|Uint8Array|string} input
 * @param {string[]} terms
 * @param {{caseSensitive?: boolean, mode?: 'pdf'|'text'}} [options]
 */
export function verifyRedaction(input, terms, options = {}) {
  if (options.mode === 'text') {
    return verifyText(Buffer.isBuffer(input) ? input.toString('utf8') : String(input), terms, options);
  }
  if (typeof input === 'string') return verifyText(input, terms, options);
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(input);
  if (options.mode === 'pdf' || buf.subarray(0, 4).toString('latin1') === '%PDF') {
    return verifyPdf(buf, terms, options);
  }
  return verifyText(buf.toString('utf8'), terms, options);
}

export default verifyRedaction;
