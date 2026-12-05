/**
 * Unit tests for p256gate: countdown, PEM parsing, key
 * classification, the verdict matrix, interception detection,
 * bundle audit, config, and baseline comparison.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { daysToDeadline } from "../dist/types.js";
import { parseChain, splitPem, isP256, isP256Ca } from "../dist/certs.js";
import {
  assessChain,
  detectInterception,
  resolveAnchor,
} from "../dist/verdict.js";
import { auditBundle } from "../dist/audit.js";
import { isKnownPublicRoot, looksLikeInterceptor } from "../dist/known.js";
import {
  defaultConfig,
  loadConfig,
  scaffoldInit,
  compareAuditBaseline,
  compareCheckBaseline,
} from "../dist/config.js";
import { TOPIC_BODIES, EXPLAIN_TOPICS } from "../dist/explain.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const EXAMPLES = join(ROOT, "examples");

function fixture(name) {
  return parseChain(readFileSync(join(EXAMPLES, name, "chain.pem"), "utf8"));
}

const EMPTY_BUNDLE = new Set();

// --- countdown ---

test("daysToDeadline counts 100 days from 2026-12-05", () => {
  assert.equal(daysToDeadline(new Date("2026-12-05T12:00:00Z")), 100);
  assert.equal(daysToDeadline(new Date("2026-12-04T12:00:00Z")), 101);
  assert.equal(daysToDeadline(new Date("2027-03-15T00:00:00Z")), 0);
  assert.equal(daysToDeadline(new Date("2027-03-16T00:00:00Z")), -1);
});

// --- PEM parsing and key classification ---

test("splitPem finds every block and parseChain rejects garbage", () => {
  const text = readFileSync(
    join(EXAMPLES, "chain-at-risk-intermediate", "chain.pem"),
    "utf8",
  );
  assert.equal(splitPem(text).length, 3);
  assert.throws(() => parseChain("not a pem file"), /no PEM/);
  assert.throws(() => parseChain(""), /no PEM/);
});

test("at-risk chain classifies keys and roles", () => {
  const certs = fixture("chain-at-risk-intermediate");
  assert.equal(certs.length, 3);
  assert.equal(certs[0].role, "leaf");
  assert.equal(certs[0].key, "RSA 2048");
  assert.equal(certs[1].role, "intermediate");
  assert.equal(certs[1].key, "EC P-256");
  assert.equal(certs[1].ca, true);
  assert.equal(certs[2].role, "root");
  assert.equal(certs[2].key, "RSA 2048");
  assert.equal(isP256(certs[1]), true);
  assert.equal(isP256Ca(certs[1]), true);
  assert.equal(isP256Ca(certs[0]), false);
});

test("safe chain: leaf P-256, intermediate P-384, root RSA", () => {
  const certs = fixture("chain-safe-leaf-p256");
  assert.equal(certs[0].key, "EC P-256");
  assert.equal(certs[0].ca, false);
  assert.equal(certs[1].key, "EC P-384");
  assert.equal(certs[2].key, "RSA 2048");
  assert.equal(isP256(certs[0]), true);
  assert.equal(isP256Ca(certs[0]), false);
});

test("recorded roots are both P-256 CAs", () => {
  const certs = fixture("chain-recorded-p256-root");
  assert.equal(certs.length, 2);
  assert.ok(certs.every((c) => isP256Ca(c)));
  assert.ok(certs.some((c) => c.subject === "Amazon Root CA 3"));
  assert.ok(certs.some((c) => c.subject === "GlobalSign"));
});

// --- verdict matrix ---

test("verdict: intermediate P-256 CA is AT-RISK", () => {
  const a = assessChain(fixture("chain-at-risk-intermediate"), {
    live: false,
    bundleSubjects: EMPTY_BUNDLE,
  });
  assert.equal(a.verdict, "AT-RISK");
  assert.equal(a.intercepted, false);
  assert.equal(a.p256Ca.length, 1);
  assert.match(a.reasons.join(" "), /Intermediate CA - P-256/);
});

test("verdict: P-256 leaf alone is SAFE with an advisory", () => {
  const a = assessChain(fixture("chain-safe-leaf-p256"), {
    live: false,
    bundleSubjects: EMPTY_BUNDLE,
  });
  assert.equal(a.verdict, "SAFE");
  assert.equal(a.leafP256Advisory, true);
  assert.equal(a.p256Ca.length, 0);
  assert.match(a.reasons.join(" "), /not the Chrome trigger/);
});

test("verdict: recorded P-256 roots are AT-RISK", () => {
  const a = assessChain(fixture("chain-recorded-p256-root"), {
    live: false,
    bundleSubjects: EMPTY_BUNDLE,
  });
  assert.equal(a.verdict, "AT-RISK");
  assert.equal(a.p256Ca.length, 2);
});

test("verdict: a lone leaf is UNKNOWN (anchor unconfirmed)", () => {
  const certs = fixture("chain-safe-leaf-p256").slice(0, 1);
  const a = assessChain(certs, { live: false, bundleSubjects: EMPTY_BUNDLE });
  assert.equal(a.verdict, "UNKNOWN");
  assert.equal(a.incomplete, true);
});

test("verdict: omitted root resolves from the trust store", () => {
  const certs = fixture("chain-at-risk-intermediate").slice(0, 2);
  const bundle = new Set(["Example Root CA - RSA"]);
  const a = assessChain(certs, { live: false, bundleSubjects: bundle });
  assert.equal(a.verdict, "AT-RISK");
  assert.equal(a.incomplete, false);
});

test("verdict: omitted root NOT in the trust store is UNKNOWN", () => {
  const certs = fixture("chain-at-risk-intermediate").slice(0, 2);
  const a = assessChain(certs, { live: false, bundleSubjects: EMPTY_BUNDLE });
  assert.equal(a.verdict, "UNKNOWN");
  assert.equal(a.incomplete, true);
  assert.match(a.reasons.join(" "), /anchor not confirmed/);
});

// --- interception detection ---

test("known public roots are recognized", () => {
  assert.equal(isKnownPublicRoot("Amazon Root CA 3"), true);
  assert.equal(isKnownPublicRoot("GlobalSign"), true);
  assert.equal(isKnownPublicRoot("DigiCert Global Root CA"), true);
  assert.equal(isKnownPublicRoot("Example Egress Proxy CA"), false);
  assert.equal(isKnownPublicRoot("Example Root CA - RSA"), false);
});

test("interceptor keywords are detected", () => {
  assert.equal(looksLikeInterceptor("Example Egress Proxy CA"), true);
  assert.equal(looksLikeInterceptor("Acme TLS Intercept CA"), true);
  assert.equal(looksLikeInterceptor("Amazon Root CA 3"), false);
});

test("detectInterception: known anchor is not intercepted", () => {
  const d = detectInterception(
    "Amazon Root CA 3",
    fixture("chain-recorded-p256-root"),
  );
  assert.equal(d.intercepted, false);
});

test("detectInterception: unrecognized anchor is intercepted", () => {
  const d = detectInterception(
    "Example Egress Proxy CA",
    fixture("chain-intercepted"),
  );
  assert.equal(d.intercepted, true);
});

test("detectInterception: null anchor is not an interception call", () => {
  const d = detectInterception(null, fixture("chain-at-risk-intermediate"));
  assert.equal(d.intercepted, false);
});

test("live assessment of the intercepted fixture is UNKNOWN", () => {
  const a = assessChain(fixture("chain-intercepted"), {
    live: true,
    bundleSubjects: EMPTY_BUNDLE,
  });
  assert.equal(a.verdict, "UNKNOWN");
  assert.equal(a.intercepted, true);
  assert.ok(a.warning);
  assert.match(a.warning, /intercepted/);
});

test("file assessment of the same fixture is AT-RISK (no interception question)", () => {
  const a = assessChain(fixture("chain-intercepted"), {
    live: false,
    bundleSubjects: EMPTY_BUNDLE,
  });
  assert.equal(a.verdict, "AT-RISK");
  assert.equal(a.intercepted, false);
});

// --- anchor resolution ---

test("resolveAnchor: self-signed last cert is the anchor", () => {
  const r = resolveAnchor(fixture("chain-at-risk-intermediate"), EMPTY_BUNDLE);
  assert.equal(r.anchor, "Example Root CA - RSA");
  assert.equal(r.incomplete, false);
});

test("resolveAnchor: empty chain is incomplete", () => {
  const r = resolveAnchor([], EMPTY_BUNDLE);
  assert.equal(r.anchor, null);
  assert.equal(r.incomplete, true);
});

// --- CA bundle audit ---

test("auditBundle on the recorded bundle finds 3 P-256 roots", () => {
  const r = auditBundle(join(EXAMPLES, "ca-bundle-recorded", "bundle.pem"));
  assert.equal(r.verdict, "AT-RISK");
  assert.equal(r.totalCerts, 4);
  assert.equal(r.p256CaCount, 3);
  assert.ok(r.p256Ca.some((c) => c.subject === "Amazon Root CA 3"));
  assert.ok(r.p256Ca.some((c) => c.subject === "GlobalSign"));
  assert.ok(r.p256Ca.some((c) => c.subject === "e-Szigno Root CA 2017"));
  assert.equal(r.daysToDeadline, daysToDeadline());
});

test("auditBundle rejects a file with no PEM blocks", () => {
  const dir = mkdtempSync(join(tmpdir(), "p256gate-"));
  const f = join(dir, "empty.pem");
  writeFileSync(f, "nothing here\n");
  assert.throws(() => auditBundle(f), /no PEM/);
});

// --- explain ---

test("explain topics all exist and chrome keeps the exact wording", () => {
  assert.deepEqual([...EXPLAIN_TOPICS], ["chrome", "cnsa", "mlkem", "reissue"]);
  const chrome = TOPIC_BODIES.chrome;
  assert.match(chrome.lines.join(" "), /intends to stop trusting/);
  assert.match(chrome.lines.join(" "), /March 15, 2027/);
  assert.match(chrome.lines.join(" "), /full-page interstitial/);
  assert.match(
    chrome.lines.join(" "),
    /no one has publicly said P-256 is broken/i,
  );
  assert.equal(chrome.verified, "2026-12-05");
  assert.ok(chrome.source.includes("blog.google"));
  assert.match(TOPIC_BODIES.reissue.lines.join(" "), /X25519MLKEM768/);
  assert.match(TOPIC_BODIES.mlkem.lines.join(" "), /X25519MLKEM768/);
});

// --- config ---

test("defaultConfig scaffolds a gate that fails on AT-RISK", () => {
  const c = defaultConfig();
  assert.equal(c.deadline, "2027-03-15");
  assert.deepEqual(c.policy.failOn, ["AT-RISK"]);
  assert.equal(c.hosts.length, 2);
});

test("scaffoldInit writes both files and refuses to overwrite", () => {
  const dir = mkdtempSync(join(tmpdir(), "p256gate-init-"));
  const files = scaffoldInit(dir);
  assert.equal(files.length, 2);
  const loaded = loadConfig(files[0]);
  assert.equal(loaded.hosts.length, 2);
  assert.throws(() => scaffoldInit(dir), /refusing to overwrite/);
});

test("loadConfig rejects an empty hosts list", () => {
  const dir = mkdtempSync(join(tmpdir(), "p256gate-cfg-"));
  const f = join(dir, "bad.json");
  writeFileSync(f, JSON.stringify({ hosts: [] }));
  assert.throws(() => loadConfig(f), /non-empty array/);
});

// --- baseline comparison ---

test("compareAuditBaseline flags a worse verdict and a new P-256 CA", () => {
  const safe = {
    tool: "p256gate",
    version: "0.1.0",
    target: "x",
    verdict: "SAFE",
    p256Ca: [],
  };
  const risk = {
    ...safe,
    verdict: "AT-RISK",
    p256Ca: ["Example Intermediate CA - P-256"],
  };
  const d = compareAuditBaseline(safe, risk);
  assert.equal(d.regressions.length, 2);
  const same = compareAuditBaseline(safe, safe);
  assert.equal(same.regressions.length, 0);
});

test("compareCheckBaseline flags SAFE to AT-RISK and ignores improvements", () => {
  const base = {
    tool: "p256gate",
    version: "0.1.0",
    config: "p256gate.json",
    entries: [
      {
        target: "a",
        verdict: "SAFE",
        p256Ca: [],
        intercepted: false,
        reasons: [],
      },
      {
        target: "b",
        verdict: "AT-RISK",
        p256Ca: ["CA X"],
        intercepted: false,
        reasons: [],
      },
    ],
  };
  const fresh = {
    ...base,
    entries: [
      {
        target: "a",
        verdict: "AT-RISK",
        p256Ca: ["CA Y"],
        intercepted: false,
        reasons: [],
      },
      {
        target: "b",
        verdict: "SAFE",
        p256Ca: [],
        intercepted: false,
        reasons: [],
      },
    ],
  };
  const d = compareCheckBaseline(base, fresh);
  assert.ok(
    d.regressions.some((r) => r.includes("a: verdict moved SAFE -> AT-RISK")),
  );
  assert.ok(d.regressions.some((r) => r.includes("new P-256 CA")));
  assert.ok(!d.regressions.some((r) => r.startsWith("b:")));
});
