/**
 * Audit orchestration: live host, PEM file, CA bundle.
 * Reads the local trust store (default /etc/ssl/certs/ca-certificates.crt
 * when present) so a chain that omits its root can still have its
 * anchor confirmed, and so interception detection has a reference.
 */
import { existsSync, readFileSync } from "node:fs";
import { parseChain, splitPem, inspectCert, isP256Ca } from "./certs.js";
import { fetchChain } from "./live.js";
import { assessChain, buildAuditResult } from "./verdict.js";
import type { AuditResult, BundleResult, CertInfo } from "./types.js";
import { DEADLINE, TOOL, VERSION, daysToDeadline } from "./types.js";

export const DEFAULT_BUNDLE_PATH = "/etc/ssl/certs/ca-certificates.crt";

/** Subjects (short display names) of certs in a trust store file. */
export function readBundleSubjects(path: string): Set<string> {
  const out = new Set<string>();
  try {
    const text = readFileSync(path, "utf8");
    for (const block of splitPem(text)) {
      try {
        out.add(inspectCert(block, 0).subject);
      } catch {
        // Skip one unreadable block; the rest still counts.
      }
    }
  } catch {
    // No readable store: the caller treats the set as empty.
  }
  return out;
}

export function defaultBundleSubjects(): Set<string> {
  if (!existsSync(DEFAULT_BUNDLE_PATH)) return new Set<string>();
  return readBundleSubjects(DEFAULT_BUNDLE_PATH);
}

export async function auditHost(host: string): Promise<AuditResult> {
  const certs = await fetchChain(host);
  const assessment = assessChain(certs, {
    live: true,
    bundleSubjects: defaultBundleSubjects(),
  });
  return buildAuditResult(host, "live", certs, assessment);
}

export function auditFile(path: string): AuditResult {
  const text = readFileSync(path, "utf8");
  const certs = parseChain(text);
  const assessment = assessChain(certs, {
    live: false,
    bundleSubjects: defaultBundleSubjects(),
  });
  return buildAuditResult(path, "file", certs, assessment);
}

export function auditBundle(path: string): BundleResult {
  const text = readFileSync(path, "utf8");
  const blocks = splitPem(text);
  if (blocks.length === 0) {
    throw new Error(`no PEM certificate blocks found in ${path}`);
  }
  const certs: CertInfo[] = [];
  for (let i = 0; i < blocks.length; i++) {
    try {
      certs.push(inspectCert(blocks[i] as string, i));
    } catch {
      // Skip one unreadable block; the rest still counts.
    }
  }
  const p256 = certs.filter(isP256Ca);
  const reasons: string[] =
    p256.length > 0
      ? [
          `${p256.length} CA root(s) in this bundle use ECDSA P-256 and would stop being trusted by Chrome on ${DEADLINE}: ${p256.map((c) => c.subject).join(", ")}`,
        ]
      : ["no CA key in this bundle uses ECDSA P-256"];
  return {
    tool: TOOL,
    version: VERSION,
    deadline: DEADLINE,
    daysToDeadline: daysToDeadline(),
    target: path,
    source: "bundle",
    verdict: p256.length > 0 ? "AT-RISK" : "SAFE",
    totalCerts: blocks.length,
    totalCa: certs.filter((c) => c.ca).length,
    p256CaCount: p256.length,
    p256Ca: p256.map((c) => ({ subject: c.subject, validTo: c.validTo })),
    reasons,
  };
}

export function renderBundleText(result: BundleResult): string {
  const lines: string[] = [];
  lines.push(`p256gate ${VERSION} - Chrome P-256 CA deadline ${DEADLINE}`);
  lines.push(`target: ${result.target} (ca-bundle)`);
  lines.push(`countdown: ${result.daysToDeadline} days to ${DEADLINE}`);
  lines.push("");
  lines.push(
    `bundle: ${result.totalCerts} certs, ${result.totalCa} CA certs, ${result.p256CaCount} P-256 CA roots`,
  );
  for (const c of result.p256Ca) {
    lines.push(`  P-256 CA  ${c.subject}  validTo ${c.validTo}`);
  }
  lines.push("");
  for (const r of result.reasons) lines.push(`- ${r}`);
  lines.push(`Verdict: ${result.verdict}`);
  return lines.join("\n");
}
