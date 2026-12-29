# Contributing to redaction-verifier

Thanks for helping make redaction checks more trustworthy.

## Ground rules

- **Zero dependencies.** The library and CLI use only Node.js built-ins
  (`node:zlib`, `node:fs`, …). Please do not add runtime or dev dependencies;
  tests use the built-in `node:test` runner.
- **Synthetic data only.** Never commit real documents, real names, or real
  secrets as fixtures. Build synthetic PDFs in-test, as the existing tests do.
- **Honest limits stay honest.** If you add a check, say what it covers; if a
  check has a blind spot, add it to `HONEST_LIMITS` in `src/index.js` and to
  the README. A PASS must never overclaim.
- **PASS means zero leaks.** Do not add severity levels that let a leak pass.

## Development

```sh
npm test                  # node --test (Node >= 18)
node examples/demo.mjs    # synthetic clean-PDF demo, exits 0 on PASS
```

There is no build step and nothing to install.

## Adding a check

1. Add the search to `src/index.js`, reporting leaks as
   `{ term, location, encoding, detail }`.
2. Add a synthetic-fixture test in `test/` proving both directions where
   practical: the leak is caught, and a clean document still passes.
3. Update the README table of checked locations and the honest-limits list.

## Pull requests

- Keep changes focused; one check or fix per PR.
- Make sure `npm test` passes on Node 18, 20, and 22 (CI runs all three).
- Describe the leak scenario your change catches, with a synthetic example.

By contributing, you agree that your contributions are licensed under the
MIT License (see [LICENSE](LICENSE)).
