# p256gate

**Does this TLS chain hit Chrome's P-256 deadline?** One command answers from the real chain: Chrome intends to stop trusting CA keys using ECDSA P-256 on March 15, 2027. Zero dependencies, 100% local, read-only.

![p256gate demo](demo/p256gate-demo.gif)

## The problem

As of March 15, 2027, Chrome intends to stop trusting Certification Authority (CA) keys using ECDSA P-256 (secp256r1). Websites whose certificates chain to a P-256 CA will need a new certificate to stay trusted by default in Chrome, and after that date Chrome will display a full-page interstitial instead of the site.

The blind spot is the CA key in the chain, not the key of the site itself. A site can have a perfectly modern leaf key and still break on March 15, 2027 because an intermediate or root CA in its chain uses P-256. p256gate audits the chain you actually serve and gives one verdict, with a countdown and a reissue queue.

As of today, **100 days** remain to the deadline (counted 2026-12-05).

No one has publicly said P-256 is broken, and Chrome's announcement claims no such attack exists. p256gate measures the deadline, not the cryptography.

## Install (from source)

```bash
git clone https://github.com/techdevfun/p256gate.git
cd p256gate
npm install && npm run build
```

Node 20 or later, no other dependencies. The npm package is not published yet; install from source until it is.

## Usage

```bash
# Audit a live host with a real TLS handshake
p256gate audit example.com

# Audit a saved PEM chain offline (CI on a stored certificate)
p256gate audit --file examples/chain-at-risk-intermediate/chain.pem

# Audit the local trust store: every P-256 CA root in the bundle
p256gate audit --ca-bundle

# Scaffold a gate config, then run the CI gate
p256gate init demo-gate
cd demo-gate
p256gate check

# Regression check against a saved baseline
p256gate check --save baseline.json
p256gate diff --baseline baseline.json

# Background: the deadline, CNSA 1.0, hybrid ML-KEM, the reissue queue
p256gate explain chrome
```

Every command accepts `--json`. Verdicts and exit codes:

| Verdict | Meaning | Exit |
|---|---|---|
| AT-RISK | a CA key in the chain uses ECDSA P-256 | 1 |
| SAFE | no CA key in the chain uses ECDSA P-256 | 0 |
| UNKNOWN | chain intercepted, incomplete, or unreachable | 2 |

A P-256 leaf key is advisory only: it never triggers AT-RISK, because Chrome's trigger is the CA key. The tool still prints the advisory, since Google recommends moving server keys off P-256 too.

## How the verdict works

1. **Chain, not config.** p256gate reads the certificates a host actually serves (live handshake), a saved PEM chain, or the local trust store. No version strings, no config fixtures.
2. **Time-bound verdict.** Every verdict carries the countdown to 2027-03-15, and `check` turns the chain into a CI gate so a future P-256 CA fails the build instead of reaching production.
3. **Interception detection.** If the observed chain's trust anchor is not a recognized public CA root, the chain is the intercepting proxy's chain, not the public chain. p256gate reports UNKNOWN with a warning and refuses to conclude AT-RISK or SAFE from it. An incomplete chain (anchor unconfirmed) is UNKNOWN too, never SAFE.

## Where rivals beat us

- `testssl.sh` and Qualys SSL Labs cover the whole TLS posture (protocols, ciphers, vulnerabilities). p256gate covers exactly one deadline.
- `openssl s_client`, `step certificate inspect`, and `certigo` inspect a chain thoroughly but give no verdict, no countdown, and no CI gate.
- `crt.sh` and `ctlogs.dev` see P-256 usage across the whole web. p256gate sees only your own chain.
- Venafi, DigiCert, and Sectigo dashboards manage certificates centrally. p256gate is a local CLI for one operator, not a platform.

What p256gate adds is the one-line answer to one question: does this chain hit the March 15, 2027 deadline, and how many days are left to fix it?

## Honest limits

- Chrome says it "intends to" stop trusting P-256 CA keys. The announcement names no browser version, platform, or enterprise exception, so p256gate does not predict them either.
- A live audit sees the chain the network presents. Behind a TLS-intercepting proxy the tool reports UNKNOWN; it cannot see through the proxy.
- A saved PEM chain is only as complete as the file: if the root was omitted and its issuer is not in the local trust store, the verdict is UNKNOWN.
- The known-public-CA list used by interception detection is a heuristic. A small public CA missing from it yields a conservative UNKNOWN, never a false SAFE.
- DER input is not accepted in v0.1.0; convert to PEM first.
- The 27.5% figure sometimes quoted for P-256-signed certificates (ctlogs.dev, via ZeroSpam) is indirect CT-log data, not a measurement p256gate makes; it is not used as a headline here.

## Sources

- Chrome announcement: "Keeping HTTPS Connections Safe in Chrome", blog.google, published 2026-12-03, updated 2026-12-04. Verified live 2026-12-05.
- Recorded fixtures: Amazon Root CA 3 and GlobalSign ECC Root CA - R4, recorded 2026-12-05 from the build host system bundle; synthetic fixtures generated with openssl the same day. See `examples/README.md` for provenance.
