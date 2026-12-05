#!/usr/bin/env bash
# Capture the demo transcript from the REAL CLI (no hand-edited output).
# Runs from inside a scratch dir with relative paths, so the transcript
# never contains the builder's absolute paths. The audited chains are
# the bundled fixtures (synthetic/reconstructed/recorded) plus the
# live build host's own trust store (recorded bundle) and one live
# handshake to example.com, which this environment intercepts: the
# CLI reports UNKNOWN with an interception warning, never a verdict
# from the intercepted chain.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SCRATCH=/tmp/p256gate-demo
BIN="$SCRATCH/bin"
rm -rf "$SCRATCH"
mkdir -p "$BIN" "$ROOT/demo"
ln -sf "$ROOT/dist/cli.js" "$BIN/p256gate"
chmod +x "$ROOT/dist/cli.js"
cp -r "$ROOT/examples" "$SCRATCH/examples"

export PATH="$BIN:$PATH"

OUT="$ROOT/demo/transcript.txt"
cd "$SCRATCH"
{
  echo "# p256gate demo - real CLI output"
  echo "# (init -> audit AT-RISK chain -> audit SAFE chain -> audit recorded CA bundle -> check gate -> explain chrome)"
  echo ""
  echo "$ p256gate init demo-gate"
  p256gate init demo-gate
  echo ""
  echo "$ cd demo-gate"
  cd demo-gate
  echo ""
  echo "$ p256gate audit --file ../examples/chain-at-risk-intermediate/chain.pem"
  p256gate audit --file ../examples/chain-at-risk-intermediate/chain.pem || echo "exit: $?"
  echo ""
  echo "$ p256gate audit --file ../examples/chain-safe-leaf-p256/chain.pem"
  p256gate audit --file ../examples/chain-safe-leaf-p256/chain.pem || echo "exit: $?"
  echo ""
  echo "$ p256gate audit --ca-bundle ../examples/ca-bundle-recorded/bundle.pem"
  p256gate audit --ca-bundle ../examples/ca-bundle-recorded/bundle.pem || echo "exit: $?"
  echo ""
  echo "$ cd .."
  cd ..
  echo ""
  echo "$ p256gate check --config demo-gate/p256gate.json"
  p256gate check --config demo-gate/p256gate.json || echo "exit: $?"
  echo ""
  echo "$ p256gate explain chrome"
  p256gate explain chrome
} > "$OUT" 2>&1

echo "transcript written: $OUT ($(wc -l < "$OUT") lines)"
