#!/usr/bin/env node
/**
 * redaction-verifier CLI
 *
 * Usage:
 *   redaction-verifier <file> <terms-file> [--json] [--text] [--case-sensitive]
 *   redaction-verifier <file> --terms <terms-file> [options]
 *
 * The terms file lists one secret term per line ('#' starts a comment),
 * or contains a JSON array of strings.
 *
 * Exit codes: 0 = PASS (no leaks), 1 = FAIL (leaks found), 2 = usage/IO error.
 */
import { readFileSync } from 'node:fs';
import { verifyRedaction } from '../src/index.js';

const USAGE = `Usage:
  redaction-verifier <file> <terms-file> [--json] [--text] [--case-sensitive]
  redaction-verifier <file> --terms <terms-file> [--json] [--text] [--case-sensitive]

Options:
  --terms <file>     File with one secret term per line ('#' = comment),
                     or a JSON array of strings.
  --json             Print the full report as JSON.
  --text             Force plain-text mode (default: auto-detect PDF by %PDF header).
  --case-sensitive   Match terms case-sensitively (default: case-insensitive).
  -h, --help         Show this help.

Exit codes: 0 = PASS (no leaks), 1 = FAIL (leaks found), 2 = usage/IO error.`;

function fail(message) {
  console.error(`error: ${message}\n\n${USAGE}`);
  process.exit(2);
}

function parseArgs(argv) {
  const positional = [];
  const opts = { json: false, text: false, caseSensitive: false, termsFile: null };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') {
      console.log(USAGE);
      process.exit(0);
    } else if (arg === '--json') opts.json = true;
    else if (arg === '--text') opts.text = true;
    else if (arg === '--case-sensitive') opts.caseSensitive = true;
    else if (arg === '--terms') {
      if (i + 1 >= argv.length) fail('--terms requires a file path');
      opts.termsFile = argv[++i];
    } else if (arg.startsWith('--terms=')) opts.termsFile = arg.slice('--terms='.length);
    else if (arg.startsWith('-')) fail(`unknown option: ${arg}`);
    else positional.push(arg);
  }
  const file = positional[0];
  if (!opts.termsFile && positional[1]) opts.termsFile = positional[1];
  if (!file) fail('missing <file> argument');
  if (!opts.termsFile) fail('missing <terms-file> argument (or --terms <file>)');
  return { file, ...opts };
}

function readTerms(path) {
  let raw;
  try {
    raw = readFileSync(path, 'utf8');
  } catch (err) {
    fail(`cannot read terms file "${path}": ${err.message}`);
  }
  const trimmed = raw.trim();
  if (trimmed.startsWith('[')) {
    try {
      const parsed = JSON.parse(trimmed);
      if (!Array.isArray(parsed) || parsed.some((t) => typeof t !== 'string')) {
        fail('terms JSON must be an array of strings');
      }
      return parsed;
    } catch (err) {
      fail(`cannot parse terms file as JSON: ${err.message}`);
    }
  }
  return raw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith('#'));
}

function printHuman(report, file) {
  console.log(`redaction-verifier — ${file}`);
  console.log(`Mode: ${report.mode}   Terms checked: ${report.totalTerms}   Score: ${report.score}/100`);
  console.log(report.summary);
  if (report.leaks.length > 0) {
    console.log('\nLeaks:');
    for (const leak of report.leaks) {
      console.log(`  - "${leak.term}"  [${leak.location} / ${leak.encoding}]  ${leak.detail}`);
    }
  }
  console.log('\nHonest limits:');
  for (const limit of report.limits) console.log(`  * ${limit}`);
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  let data;
  try {
    data = readFileSync(args.file);
  } catch (err) {
    fail(`cannot read file "${args.file}": ${err.message}`);
  }
  const terms = readTerms(args.termsFile);
  if (terms.length === 0) fail('terms file contains no terms');

  const report = verifyRedaction(data, terms, {
    caseSensitive: args.caseSensitive,
    ...(args.text ? { mode: 'text' } : {}),
  });

  if (args.json) console.log(JSON.stringify(report, null, 2));
  else printHuman(report, args.file);

  process.exit(report.pass ? 0 : 1);
}

main();
