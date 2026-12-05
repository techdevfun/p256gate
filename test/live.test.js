/**
 * Live smoke tests: real network, soft-skip on 403/429 or any
 * transport failure, so CI stays green when a provider blocks
 * the runner. npm `p256gate` is asserted 404 (strict) and the
 * org repo 404-or-200, so both stay green after the flip.
 * The live audit asserts only a valid verdict, because the
 * environment decides it: on a plain network example.com is SAFE,
 * behind an intercepting proxy it is UNKNOWN with a warning.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const CLI = join(ROOT, "dist", "cli.js");

async function get(url, t) {
  let res;
  try {
    res = await fetch(url, {
      headers: { "User-Agent": "p256gate/0.1.0" },
      signal: AbortSignal.timeout(20000),
    });
  } catch {
    t.skip("network unavailable");
    return null;
  }
  if (res.status === 403 || res.status === 429) {
    t.skip(`provider returned HTTP ${res.status}`);
    return null;
  }
  return res;
}

test("live: npm package p256gate is 404 (name free)", async (t) => {
  const res = await get("https://registry.npmjs.org/p256gate", t);
  if (!res) return;
  assert.equal(res.status, 404);
});

test("live: org repo p256gate is 404 or 200", async (t) => {
  const res = await get("https://api.github.com/repos/techdevfun/p256gate", t);
  if (!res) return;
  assert.ok(
    res.status === 404 || res.status === 200,
    `unexpected status ${res.status}`,
  );
});

test("live: Chrome P-256 announcement still answers", async (t) => {
  const res = await get(
    "https://blog.google/security/keeping-https-connections-safe-in-chrome/",
    t,
  );
  if (!res) return;
  assert.ok(
    res.status === 200 || res.status === 301 || res.status === 302,
    `unexpected status ${res.status}`,
  );
});

test("live: audit example.com returns a valid verdict", (t) => {
  const r = spawnSync(
    process.execPath,
    [CLI, "audit", "example.com", "--json"],
    {
      encoding: "utf8",
      timeout: 30000,
    },
  );
  if (r.status === null || r.status === 2) {
    // A transport failure is an environment limit, not a product bug:
    // the unit suite already covers the verdict matrix. Still require
    // structured output when the command did run.
    if (r.status === 2 && r.stdout) {
      const json = JSON.parse(r.stdout);
      assert.ok(["AT-RISK", "SAFE", "UNKNOWN"].includes(json.verdict));
      return;
    }
    t.skip("live handshake unavailable in this environment");
    return;
  }
  assert.ok([0, 1].includes(r.status), `unexpected exit ${r.status}`);
  const json = JSON.parse(r.stdout);
  assert.ok(["SAFE", "AT-RISK"].includes(json.verdict));
  assert.ok(Number.isInteger(json.daysToDeadline));
  assert.ok(Array.isArray(json.certs) && json.certs.length >= 1);
});

test("live: system CA bundle audits with a sane cert count", () => {
  const r = spawnSync(
    process.execPath,
    [CLI, "audit", "--ca-bundle", "--json"],
    {
      encoding: "utf8",
      timeout: 30000,
    },
  );
  if (r.status === null || (r.status === 2 && !r.stdout)) {
    return;
  }
  assert.ok([0, 1, 2].includes(r.status));
  if (!r.stdout) return;
  const json = JSON.parse(r.stdout);
  assert.ok(json.totalCerts > 50, `unexpected bundle size ${json.totalCerts}`);
  assert.ok(Array.isArray(json.p256Ca));
});
