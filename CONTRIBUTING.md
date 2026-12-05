# Contributing to p256gate

Bug reports and small fixes are welcome. Please keep the scope tight:

- Do not add dependencies. The CLI is zero-dependency on purpose.
- Do not add network calls to `audit --file`, `audit --ca-bundle`,
  `check`, `diff`, or `explain`. Only a live `audit <host>` opens a
  TLS handshake to the host being audited, and only the live smoke
  tests in `test/live.test.js` touch the network otherwise.
- Do not add a verdict rule without a unit test in the verdict matrix.
- A chain that looks intercepted, or whose anchor cannot be
  confirmed, must yield UNKNOWN, never SAFE. Never infer SAFE from
  an intercepted or incomplete chain.
- A P-256 leaf key never triggers AT-RISK. Only a CA key does.
- Do not record a claim the source does not state. Every Chrome
  fact in `src/explain.ts` carries source + verification date.
  Chrome says it "intends to" stop trusting P-256 CA keys: do not
  write that as an absolute promise, and do not claim P-256 is
  broken - no one has publicly said so.
- Run `npm test`, `npm run lint`, and `node scripts/preflight.js`
  before opening a pull request.
