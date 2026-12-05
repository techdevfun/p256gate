# Examples

Each directory is one certificate chain (or bundle) with a `meta.json`
stating its label (SYNTHETIC or RECORDED), its provenance, and the
verdict p256gate must report. The e2e tests assert every verdict
against its meta file.

- `chain-at-risk-intermediate/` - SYNTHETIC. Leaf RSA, intermediate
  EC P-256, root RSA. Verdict AT-RISK: the intermediate CA key is
  P-256, and that is the Chrome trigger.
- `chain-safe-leaf-p256/` - SYNTHETIC. Leaf EC P-256, intermediate
  EC P-384, root RSA. Verdict SAFE plus a leaf advisory: a P-256 leaf
  key is not the trigger (only CA keys are).
- `chain-recorded-p256-root/` - RECORDED 2026-12-05 from the build
  host system bundle. Amazon Root CA 3 + GlobalSign ECC Root CA - R4,
  both real P-256 CA roots. Verdict AT-RISK.
- `chain-intercepted/` - SYNTHETIC. Leaf issued by an unrecognized
  proxy root (EC P-256). Used to unit-test interception detection on
  live chains: the verdict must be UNKNOWN, never AT-RISK or SAFE.
  Note: `audit --file` on this file reports the P-256 CA presence,
  because a file is operator-supplied and has no interception question;
  interception detection applies to live handshakes only.
- `ca-bundle-recorded/` - RECORDED 2026-12-05 from the build host
  system bundle. Four real roots: three P-256 (Amazon Root CA 3,
  GlobalSign ECC Root CA - R4, e-Szigno Root CA 2017) and one RSA
  control (ACCVRAIZ1). Expected count: 3 P-256 CA roots.
