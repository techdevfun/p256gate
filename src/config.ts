/**
 * Config: init scaffolding, the CI gate (check), and the
 * regression check (diff --baseline).
 */
import { existsSync, readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { auditFile, auditHost } from "./audit.js";
import type { AuditResult, GateConfig, Verdict } from "./types.js";
import {
  DEADLINE,
  TOOL,
  VERSION,
  daysToDeadline,
  exitCodeForVerdict,
} from "./types.js";

export const CONFIG_NAME = "p256gate.json";
export const SAMPLE_NAME = "p256gate.config.json";

export function defaultConfig(): GateConfig {
  return {
    deadline: DEADLINE,
    hosts: [
      { host: "example.com" },
      { file: "examples/chain-at-risk-intermediate/chain.pem" },
    ],
    policy: { failOn: ["AT-RISK"], leafP256: "advisory" },
  };
}

export function sampleConfigText(): string {
  return JSON.stringify(
    {
      _notes:
        "p256gate config. hosts entries are {host} for a live TLS handshake or {file} for a saved PEM chain. policy.failOn lists verdicts that fail the gate. leafP256 is advisory only: a P-256 leaf key never triggers the gate.",
      deadline: DEADLINE,
      hosts: [
        { host: "example.com" },
        { file: "examples/chain-at-risk-intermediate/chain.pem" },
      ],
      policy: { failOn: ["AT-RISK"], leafP256: "advisory" },
    },
    null,
    2,
  );
}

export function scaffoldInit(dir: string): string[] {
  mkdirSync(dir, { recursive: true });
  const main = join(dir, CONFIG_NAME);
  const sample = join(dir, SAMPLE_NAME);
  if (existsSync(main) || existsSync(sample)) {
    throw new Error(
      `${CONFIG_NAME} or ${SAMPLE_NAME} already exists in ${dir}: refusing to overwrite`,
    );
  }
  writeFileSync(main, JSON.stringify(defaultConfig(), null, 2) + "\n");
  writeFileSync(sample, sampleConfigText() + "\n");
  return [main, sample];
}

export function loadConfig(path: string): GateConfig {
  const raw = readFileSync(path, "utf8");
  const parsed = JSON.parse(raw) as Partial<GateConfig>;
  if (!Array.isArray(parsed.hosts) || parsed.hosts.length === 0) {
    throw new Error(`${path}: "hosts" must be a non-empty array`);
  }
  return {
    deadline: typeof parsed.deadline === "string" ? parsed.deadline : DEADLINE,
    hosts: parsed.hosts,
    policy: {
      failOn: Array.isArray(parsed.policy?.failOn)
        ? (parsed.policy?.failOn as Verdict[])
        : ["AT-RISK"],
      leafP256:
        typeof parsed.policy?.leafP256 === "string"
          ? parsed.policy.leafP256
          : "advisory",
    },
  };
}

export interface CheckEntry {
  target: string;
  verdict: Verdict;
  p256Ca: string[];
  intercepted: boolean;
  reasons: string[];
}

export interface CheckResult {
  tool: string;
  version: string;
  deadline: string;
  daysToDeadline: number;
  config: string;
  entries: CheckEntry[];
  gate: "PASS" | "FAIL" | "UNKNOWN";
  exitCode: number;
}

export async function runCheck(configPath: string): Promise<CheckResult> {
  const config = loadConfig(configPath);
  const entries: CheckEntry[] = [];
  for (const h of config.hosts) {
    let result: AuditResult;
    let target: string;
    if (typeof h.host === "string") {
      target = h.host;
      try {
        result = await auditHost(h.host);
      } catch (e) {
        entries.push({
          target,
          verdict: "UNKNOWN",
          p256Ca: [],
          intercepted: false,
          reasons: [`live audit failed: ${(e as Error).message}`],
        });
        continue;
      }
    } else if (typeof h.file === "string") {
      target = h.file;
      try {
        result = auditFile(h.file);
      } catch (e) {
        entries.push({
          target,
          verdict: "UNKNOWN",
          p256Ca: [],
          intercepted: false,
          reasons: [`file audit failed: ${(e as Error).message}`],
        });
        continue;
      }
    } else {
      entries.push({
        target: JSON.stringify(h),
        verdict: "UNKNOWN",
        p256Ca: [],
        intercepted: false,
        reasons: ['host entry has neither "host" nor "file"'],
      });
      continue;
    }
    entries.push({
      target,
      verdict: result.verdict,
      // An intercepted chain is not evidence: its CA list is the
      // proxy's, not the host's, so it is never reported.
      p256Ca: result.intercepted ? [] : result.p256Ca,
      intercepted: result.intercepted,
      reasons: result.reasons,
    });
  }
  const failOn = new Set(config.policy.failOn);
  const failed = entries.some((e) => failOn.has(e.verdict));
  const unknown = entries.some((e) => e.verdict === "UNKNOWN");
  const gate: CheckResult["gate"] = failed
    ? "FAIL"
    : unknown
      ? "UNKNOWN"
      : "PASS";
  const exitCode = failed ? 1 : unknown ? 2 : 0;
  return {
    tool: TOOL,
    version: VERSION,
    deadline: config.deadline,
    daysToDeadline: daysToDeadline(),
    config: configPath,
    entries,
    gate,
    exitCode,
  };
}

export function renderCheckText(result: CheckResult): string {
  const lines: string[] = [];
  lines.push(
    `p256gate check - ${result.entries.length} target(s), deadline ${result.deadline} (${result.daysToDeadline} days left)`,
  );
  for (const e of result.entries) {
    const extra =
      e.p256Ca.length > 0 ? ` - P-256 CA: ${e.p256Ca.join(", ")}` : "";
    const flag = e.intercepted ? " (intercepted chain)" : "";
    lines.push(`  ${e.verdict}  ${e.target}${extra}${flag}`);
  }
  lines.push(`GATE ${result.gate}`);
  return lines.join("\n");
}

/** Verdict severity order for regression: SAFE < AT-RISK; UNKNOWN is separate. */
function worseThan(a: Verdict, b: Verdict): boolean {
  const rank: Record<Verdict, number> = { SAFE: 0, "AT-RISK": 1, UNKNOWN: 2 };
  return rank[a] > rank[b];
}

export interface DiffResult {
  tool: string;
  version: string;
  baseline: string;
  regressions: string[];
  notes: string[];
}

/**
 * Compare a fresh check run against a saved baseline check JSON.
 * Regression: a target that was SAFE is now AT-RISK or UNKNOWN,
 * or a new P-256 CA subject appears for a target.
 */
export function compareCheckBaseline(
  baseline: CheckResult,
  fresh: CheckResult,
): DiffResult {
  const regressions: string[] = [];
  const notes: string[] = [];
  const baseByTarget = new Map(baseline.entries.map((e) => [e.target, e]));
  for (const e of fresh.entries) {
    const b = baseByTarget.get(e.target);
    if (!b) {
      notes.push(`new target in this run: ${e.target} (${e.verdict})`);
      if (e.verdict === "AT-RISK") {
        regressions.push(`new target ${e.target} is AT-RISK`);
      }
      continue;
    }
    if (worseThan(e.verdict, b.verdict)) {
      regressions.push(
        `${e.target}: verdict moved ${b.verdict} -> ${e.verdict}`,
      );
    }
    const newCa = e.p256Ca.filter((s) => !b.p256Ca.includes(s));
    for (const s of newCa) {
      regressions.push(`${e.target}: new P-256 CA appeared: ${s}`);
    }
  }
  return {
    tool: fresh.tool,
    version: fresh.version,
    baseline: baseline.config,
    regressions,
    notes,
  };
}

/**
 * Compare a fresh file audit against a saved audit JSON baseline.
 */
export function compareAuditBaseline(
  baseline: AuditResult,
  fresh: AuditResult,
): DiffResult {
  const regressions: string[] = [];
  const notes: string[] = [];
  if (worseThan(fresh.verdict, baseline.verdict)) {
    regressions.push(
      `${fresh.target}: verdict moved ${baseline.verdict} -> ${fresh.verdict}`,
    );
  }
  const newCa = fresh.p256Ca.filter((s) => !baseline.p256Ca.includes(s));
  for (const s of newCa) {
    regressions.push(`${fresh.target}: new P-256 CA appeared: ${s}`);
  }
  if (fresh.verdict === baseline.verdict && regressions.length === 0) {
    notes.push(`${fresh.target}: verdict unchanged (${fresh.verdict})`);
  }
  return {
    tool: fresh.tool,
    version: fresh.version,
    baseline: baseline.target,
    regressions,
    notes,
  };
}

export function renderDiffText(result: DiffResult): string {
  const lines: string[] = [];
  for (const r of result.regressions) lines.push(`REGRESSION: ${r}`);
  for (const n of result.notes) lines.push(`note: ${n}`);
  lines.push(
    result.regressions.length > 0
      ? "DIFF FAIL: regressions found"
      : "DIFF PASS: no regressions",
  );
  return lines.join("\n");
}

export { exitCodeForVerdict };
