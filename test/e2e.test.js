/**
 * End-to-end tests: run the real CLI against the bundled fixtures.
 * Every verdict asserted here matches the fixture meta.json
 * (chain-intercepted: AT-RISK as a file, UNKNOWN only live).
 */
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const CLI = join(ROOT, "dist", "cli.js");
const EXAMPLES = join(ROOT, "examples");

function run(args, cwd = ROOT) {
  return spawnSync(process.execPath, [CLI, ...args], {
    encoding: "utf8",
    cwd,
  });
}

function runJson(args, cwd = ROOT) {
  const r = run([...args, "--json"], cwd);
  return { res: r, json: JSON.parse(r.stdout) };
}

test("e2e: at-risk fixture audits AT-RISK, exit 1", () => {
  const r = run([
    "audit",
    "--file",
    join(EXAMPLES, "chain-at-risk-intermediate", "chain.pem"),
  ]);
  assert.equal(r.status, 1);
  assert.match(r.stdout, /Verdict: AT-RISK/);
  assert.match(r.stdout, /Intermediate CA - P-256/);
  assert.match(r.stdout, /days to 2027-03-15/);
});

test("e2e: safe fixture audits SAFE with leaf advisory, exit 0", () => {
  const r = run([
    "audit",
    "--file",
    join(EXAMPLES, "chain-safe-leaf-p256", "chain.pem"),
  ]);
  assert.equal(r.status, 0);
  assert.match(r.stdout, /Verdict: SAFE/);
  assert.match(r.stdout, /not the Chrome trigger/);
});

test("e2e: recorded P-256 roots audit AT-RISK, exit 1", () => {
  const r = run([
    "audit",
    "--file",
    join(EXAMPLES, "chain-recorded-p256-root", "chain.pem"),
  ]);
  assert.equal(r.status, 1);
  assert.match(r.stdout, /Verdict: AT-RISK/);
  assert.match(r.stdout, /Amazon Root CA 3/);
  assert.match(r.stdout, /GlobalSign/);
});

test("e2e: intercepted fixture as a file reports AT-RISK (file verdict)", () => {
  const r = run([
    "audit",
    "--file",
    join(EXAMPLES, "chain-intercepted", "chain.pem"),
  ]);
  assert.equal(r.status, 1);
  assert.match(r.stdout, /Verdict: AT-RISK/);
  assert.doesNotMatch(r.stdout, /warning: chain appears intercepted/);
});

test("e2e: recorded bundle lists 3 P-256 CA roots, exit 1", () => {
  const r = run([
    "audit",
    "--ca-bundle",
    join(EXAMPLES, "ca-bundle-recorded", "bundle.pem"),
  ]);
  assert.equal(r.status, 1);
  assert.match(r.stdout, /3 P-256 CA roots/);
  assert.match(r.stdout, /Amazon Root CA 3/);
  assert.match(r.stdout, /e-Szigno Root CA 2017/);
  assert.match(r.stdout, /Verdict: AT-RISK/);
});

test("e2e: audit --json returns the full result object", () => {
  const { res, json } = runJson([
    "audit",
    "--file",
    join(EXAMPLES, "chain-at-risk-intermediate", "chain.pem"),
  ]);
  assert.equal(res.status, 1);
  assert.equal(json.tool, "p256gate");
  assert.equal(json.verdict, "AT-RISK");
  assert.equal(json.deadline, "2027-03-15");
  assert.ok(Number.isInteger(json.daysToDeadline));
  assert.equal(json.certs.length, 3);
  assert.equal(json.intercepted, false);
  assert.ok(Array.isArray(json.reasons) && json.reasons.length > 0);
});

test("e2e: audit errors exit 2 (missing file, garbage file, no target)", () => {
  assert.equal(run(["audit", "--file", join(EXAMPLES, "nope.pem")]).status, 2);
  const dir = mkdtempSync(join(tmpdir(), "p256gate-e2e-"));
  const bad = join(dir, "bad.pem");
  writeFileSync(bad, "hello\n");
  assert.equal(run(["audit", "--file", bad]).status, 2);
  assert.equal(run(["audit"]).status, 2);
});

test("e2e: init scaffolds both files", () => {
  const dir = mkdtempSync(join(tmpdir(), "p256gate-e2e-"));
  const r = run(["init", dir]);
  assert.equal(r.status, 0);
  assert.ok(existsSync(join(dir, "p256gate.json")));
  assert.ok(existsSync(join(dir, "p256gate.config.json")));
  const cfg = JSON.parse(readFileSync(join(dir, "p256gate.json"), "utf8"));
  assert.equal(cfg.deadline, "2027-03-15");
  assert.equal(run(["init", dir]).status, 2);
});

test("e2e: check on a file-only config fails the gate, exit 1", () => {
  const dir = mkdtempSync(join(tmpdir(), "p256gate-e2e-"));
  const cfg = join(dir, "p256gate.json");
  writeFileSync(
    cfg,
    JSON.stringify({
      deadline: "2027-03-15",
      hosts: [
        { file: join(EXAMPLES, "chain-at-risk-intermediate", "chain.pem") },
        { file: join(EXAMPLES, "chain-safe-leaf-p256", "chain.pem") },
      ],
      policy: { failOn: ["AT-RISK"], leafP256: "advisory" },
    }),
  );
  const r = run(["check", "--config", cfg], dir);
  assert.equal(r.status, 1);
  assert.match(r.stdout, /AT-RISK/);
  assert.match(r.stdout, /SAFE/);
  assert.match(r.stdout, /GATE FAIL/);
});

test("e2e: check --json parses and check --save round-trips to diff", () => {
  const dir = mkdtempSync(join(tmpdir(), "p256gate-e2e-"));
  const cfg = join(dir, "p256gate.json");
  writeFileSync(
    cfg,
    JSON.stringify({
      deadline: "2027-03-15",
      hosts: [{ file: join(EXAMPLES, "chain-safe-leaf-p256", "chain.pem") }],
      policy: { failOn: ["AT-RISK"], leafP256: "advisory" },
    }),
  );
  const { res, json } = runJson(["check", "--config", cfg], dir);
  assert.equal(res.status, 0);
  assert.equal(json.gate, "PASS");
  assert.equal(json.entries[0].verdict, "SAFE");
  const baseline = join(dir, "baseline.json");
  assert.equal(
    run(["check", "--config", cfg, "--save", baseline], dir).status,
    0,
  );
  const d = run(["diff", "--baseline", baseline, "--config", cfg], dir);
  assert.equal(d.status, 0);
  assert.match(d.stdout, /DIFF PASS/);
});

test("e2e: diff --baseline flags a worse file verdict", () => {
  const dir = mkdtempSync(join(tmpdir(), "p256gate-e2e-"));
  const safe = join(EXAMPLES, "chain-safe-leaf-p256", "chain.pem");
  const risk = join(EXAMPLES, "chain-at-risk-intermediate", "chain.pem");
  const baseline = join(dir, "baseline.json");
  assert.equal(run(["audit", "--file", safe, "--save", baseline]).status, 0);
  const same = run(["diff", "--baseline", baseline, "--file", safe]);
  assert.equal(same.status, 0);
  assert.match(same.stdout, /DIFF PASS/);
  const worse = run(["diff", "--baseline", baseline, "--file", risk]);
  assert.equal(worse.status, 1);
  assert.match(worse.stdout, /REGRESSION/);
  assert.match(worse.stdout, /SAFE -> AT-RISK/);
  assert.match(worse.stdout, /new P-256 CA/);
});

test("e2e: explain prints the deadline wording and rejects bad topics", () => {
  const r = run(["explain", "chrome"]);
  assert.equal(r.status, 0);
  assert.match(r.stdout, /intends to stop trusting/);
  assert.match(r.stdout, /March 15, 2027/);
  assert.match(r.stdout, /blog\.google/);
  assert.equal(run(["explain", "reissue"]).status, 0);
  assert.match(run(["explain", "reissue"]).stdout, /X25519MLKEM768/);
  assert.equal(run(["explain", "nsa-theory"]).status, 2);
});

test("e2e: --version and no-args usage", () => {
  assert.match(run(["--version"]).stdout, /p256gate 0\.1\.0/);
  assert.match(run([]).stdout, /Usage:/);
  assert.equal(run(["bogus-command"]).status, 2);
});
