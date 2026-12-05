#!/usr/bin/env node
/**
 * p256gate CLI: answer "does this TLS chain hit Chrome's
 * 15 March 2027 P-256 CA deadline?" in one command.
 * Commands: init / audit / check / diff / explain.
 * Exit codes: 0 SAFE (or gate pass), 1 AT-RISK (or gate fail),
 * 2 input error or UNKNOWN. --json on every command.
 * 100% local, read-only: only the live audit touches the network,
 * and only with a TLS handshake to the host being audited.
 */
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import {
  auditBundle,
  auditFile,
  auditHost,
  renderBundleText,
} from "./audit.js";
import { renderAuditText } from "./verdict.js";
import {
  CONFIG_NAME,
  compareAuditBaseline,
  compareCheckBaseline,
  renderCheckText,
  renderDiffText,
  runCheck,
  scaffoldInit,
} from "./config.js";
import type { AuditResult } from "./types.js";
import type { CheckResult } from "./config.js";
import { DEADLINE, TOOL, VERSION, daysToDeadline } from "./types.js";
import {
  EXPLAIN_TOPICS,
  explainJson,
  explainText,
  listTopics,
} from "./explain.js";
import type { ExplainTopic } from "./explain.js";

const USAGE = `p256gate ${VERSION} - does this TLS chain hit Chrome's P-256 CA deadline (${DEADLINE})?

Usage:
  p256gate init [dir]                              scaffold p256gate.json + p256gate.config.json
  p256gate audit <host> [--json] [--save <file>]
  p256gate audit --file <chain.pem> [--json] [--save <file>]
  p256gate audit --ca-bundle [path] [--json]
  p256gate check [--config <file>] [--json] [--save <file>]
  p256gate diff --baseline <file> [--config <file>] [--file <chain.pem>] [--json]
  p256gate explain [chrome|cnsa|mlkem|reissue] [--json]

Exit codes: 0 SAFE (or gate pass), 1 AT-RISK (or gate fail), 2 input error or UNKNOWN.
The trigger is a CA key in the chain using ECDSA P-256, not the leaf key.
Countdown: ${daysToDeadline()} days to ${DEADLINE}.`;

const COMMAND_HELP: Record<string, string> = {
  init: `p256gate init [dir]

Scaffold p256gate.json (gate policy: fail on AT-RISK) and
p256gate.config.json (documented sample) in [dir] (default: current
directory). Refuses to overwrite existing files.`,
  audit: `p256gate audit <host> | --file <chain.pem> | --ca-bundle [path]

Audit one TLS chain and print every certificate (role, subject, CA?,
key, signature algorithm, validTo), the countdown to ${DEADLINE},
and the verdict. A live host is audited with a real TLS handshake
(through the env proxy when one is set). --file audits a saved PEM
chain offline. --ca-bundle audits a local trust store (default
/etc/ssl/certs/ca-certificates.crt) and lists every P-256 CA root.
A chain that looks intercepted yields UNKNOWN, never AT-RISK/SAFE.`,
  check: `p256gate check [--config <file>] [--json] [--save <file>]

CI gate: audit every host in the config (live hostnames and saved
PEM files) and print one line each. Exit 0 on pass, 1 when any
verdict is in policy.failOn, 2 on UNKNOWN or input error. --save
writes the JSON result for 'p256gate diff --baseline'.`,
  diff: `p256gate diff --baseline <file> [--config <file>] [--file <chain.pem>]

Regression check against a saved baseline: with --config, re-run
check and compare per target; with --file, re-audit that chain and
compare with a saved audit JSON. A worse verdict, or a new P-256 CA,
exits 1. Same or better exits 0.`,
  explain: `p256gate explain [chrome|cnsa|mlkem|reissue]

One topic per call, with source and verification date. No topic
claims P-256 is broken: no one has publicly said so, and Chrome's
announcement claims no such attack exists.`,
};

function fail(message: string): never {
  console.error(`error: ${message}`);
  process.exit(2);
}

function printJson(value: unknown): void {
  console.log(JSON.stringify(value, null, 2));
}

function parseFlags(args: string[]): {
  flags: Map<string, string>;
  positional: string[];
} {
  const flags = new Map<string, string>();
  const positional: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i] as string;
    if (a === "--json") flags.set("json", "true");
    else if (a === "--help" || a === "-h") flags.set("help", "true");
    else if (
      a.startsWith("--") &&
      i + 1 < args.length &&
      !(args[i + 1] as string).startsWith("--")
    ) {
      flags.set(a.slice(2), args[i + 1] as string);
      i++;
    } else if (a.startsWith("--")) {
      flags.set(a.slice(2), "true");
    } else {
      positional.push(a);
    }
  }
  return { flags, positional };
}

function saveJson(path: string, value: unknown): void {
  writeFileSync(path, JSON.stringify(value, null, 2) + "\n");
}

async function main(): Promise<void> {
  const argv = process.argv.slice(2);
  if (argv.length === 0 || argv[0] === "--help" || argv[0] === "-h") {
    console.log(USAGE);
    return;
  }
  if (argv[0] === "--version" || argv[0] === "-V") {
    console.log(`${TOOL} ${VERSION}`);
    return;
  }
  const [command, ...rest] = argv as [string, ...string[]];
  const { flags, positional } = parseFlags(rest);
  const asJson = flags.get("json") === "true";
  if (flags.get("help") === "true") {
    if (COMMAND_HELP[command]) console.log(COMMAND_HELP[command]);
    else console.log(USAGE);
    return;
  }

  if (command === "init") {
    const dir = positional[0] ?? ".";
    let files: string[];
    try {
      files = scaffoldInit(dir);
    } catch (e) {
      fail((e as Error).message);
    }
    if (asJson) {
      printJson({ tool: TOOL, version: VERSION, created: files });
    } else {
      for (const f of files as string[]) console.log(`created ${f}`);
    }
    return;
  }

  if (command === "audit") {
    const save = flags.get("save");
    if (flags.has("ca-bundle")) {
      const path = flags.get("ca-bundle");
      const bundlePath =
        path && path !== "true" ? path : "/etc/ssl/certs/ca-certificates.crt";
      if (!existsSync(bundlePath)) {
        fail(`CA bundle not found: ${bundlePath}`);
      }
      let result;
      try {
        result = auditBundle(bundlePath);
      } catch (e) {
        fail((e as Error).message);
      }
      if (save) saveJson(save, result);
      if (asJson) printJson(result);
      else console.log(renderBundleText(result));
      process.exitCode = result.verdict === "AT-RISK" ? 1 : 0;
      return;
    }
    if (flags.has("file")) {
      const path = flags.get("file") as string;
      if (!path || path === "true" || !existsSync(path)) {
        fail(`PEM chain file not found: ${path}`);
      }
      let result: AuditResult;
      try {
        result = auditFile(path);
      } catch (e) {
        fail((e as Error).message);
      }
      if (save) saveJson(save, result as AuditResult);
      if (asJson) printJson(result as AuditResult);
      else console.log(renderAuditText(result as AuditResult));
      process.exitCode =
        (result as AuditResult).verdict === "AT-RISK"
          ? 1
          : (result as AuditResult).verdict === "SAFE"
            ? 0
            : 2;
      return;
    }
    const host = positional[0];
    if (!host) fail("audit needs a host, --file <chain.pem>, or --ca-bundle");
    let result: AuditResult;
    try {
      result = await auditHost(host);
    } catch (e) {
      fail((e as Error).message);
    }
    if (save) saveJson(save, result as AuditResult);
    if (asJson) printJson(result as AuditResult);
    else console.log(renderAuditText(result as AuditResult));
    process.exitCode =
      (result as AuditResult).verdict === "AT-RISK"
        ? 1
        : (result as AuditResult).verdict === "SAFE"
          ? 0
          : 2;
    return;
  }

  if (command === "check") {
    const configPath = flags.get("config") ?? CONFIG_NAME;
    if (!existsSync(configPath)) {
      fail(`config not found: ${configPath} (run 'p256gate init' first)`);
    }
    const save = flags.get("save");
    let result: CheckResult;
    try {
      result = await runCheck(configPath);
    } catch (e) {
      fail((e as Error).message);
    }
    if (save) saveJson(save, result as CheckResult);
    if (asJson) printJson(result as CheckResult);
    else console.log(renderCheckText(result as CheckResult));
    process.exitCode = (result as CheckResult).exitCode;
    return;
  }

  if (command === "diff") {
    const baselinePath = flags.get("baseline");
    if (!baselinePath || baselinePath === "true") {
      fail("diff needs --baseline <file>");
    }
    if (!existsSync(baselinePath)) {
      fail(`baseline not found: ${baselinePath}`);
    }
    const baseline = JSON.parse(readFileSync(baselinePath, "utf8")) as Record<
      string,
      unknown
    >;
    let diff;
    if (flags.has("file")) {
      const path = flags.get("file") as string;
      if (!existsSync(path)) fail(`PEM chain file not found: ${path}`);
      let fresh: AuditResult;
      try {
        fresh = auditFile(path);
      } catch (e) {
        fail((e as Error).message);
      }
      diff = compareAuditBaseline(
        baseline as unknown as AuditResult,
        fresh as AuditResult,
      );
    } else {
      const configPath = flags.get("config") ?? CONFIG_NAME;
      if (!existsSync(configPath)) {
        fail(`config not found: ${configPath}`);
      }
      let fresh: CheckResult;
      try {
        fresh = await runCheck(configPath);
      } catch (e) {
        fail((e as Error).message);
      }
      diff = compareCheckBaseline(
        baseline as unknown as CheckResult,
        fresh as CheckResult,
      );
    }
    if (asJson) printJson(diff);
    else console.log(renderDiffText(diff));
    process.exitCode = diff.regressions.length > 0 ? 1 : 0;
    return;
  }

  if (command === "explain") {
    const topic = (positional[0] ?? "chrome") as string;
    if (!(EXPLAIN_TOPICS as string[]).includes(topic)) {
      fail(`unknown topic "${topic}". Topics: ${listTopics()}`);
    }
    if (asJson) printJson(explainJson(topic as ExplainTopic));
    else console.log(explainText(topic as ExplainTopic));
    return;
  }

  console.error(`unknown command: ${command}\n\n${USAGE}`);
  process.exit(2);
}

main().catch((e: Error) => {
  console.error(`error: ${e.message}`);
  process.exit(2);
});
