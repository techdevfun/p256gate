/**
 * Verdict computation for p256gate.
 *
 * The Chrome rule (blog.google, 2026-12-03, verified 2026-12-05):
 * as of March 15, 2027, Chrome intends to stop trusting CA keys
 * using ECDSA P-256. The trigger is a CA key in the chain, NOT the
 * leaf key. A P-256 leaf key is advisory only.
 *
 * Conservative by design:
 * - an intercepted chain (trust anchor is not a known public CA root)
 *   yields UNKNOWN, never AT-RISK or SAFE;
 * - a chain whose anchor cannot be confirmed (last cert is not
 *   self-signed and its issuer is not in the local trust store)
 *   yields UNKNOWN, never SAFE;
 * - a chain with only a leaf yields UNKNOWN (no anchor at all).
 *
 * Interception detection applies to LIVE chains only. A PEM file is
 * operator-supplied, so there is no interception question there:
 * audit --file judges P-256 CA presence alone. The same pure
 * functions are unit-tested with a synthetic intercepted chain.
 */
import { isP256, isP256Ca } from "./certs.js";
import { isKnownPublicRoot, looksLikeInterceptor } from "./known.js";
import type { AuditResult, CertInfo, Verdict } from "./types.js";
import { DEADLINE, TOOL, VERSION, daysToDeadline } from "./types.js";

export interface ChainAssessment {
  verdict: Verdict;
  intercepted: boolean;
  incomplete: boolean;
  leafP256Advisory: boolean;
  p256Ca: string[];
  reasons: string[];
  warning: string | null;
}

/**
 * Find the trust anchor of a presented chain.
 * Returns the anchor subject when it can be confirmed, else null
 * plus a reason. `bundleSubjects` is the set of subjects in the
 * local trust store, used to resolve an omitted root.
 */
export function resolveAnchor(
  certs: CertInfo[],
  bundleSubjects: Set<string>,
): { anchor: string | null; incomplete: boolean; reason: string | null } {
  if (certs.length === 0) {
    return { anchor: null, incomplete: true, reason: "empty chain" };
  }
  if (certs.length === 1) {
    return {
      anchor: null,
      incomplete: true,
      reason: "chain holds only the leaf: no intermediate or root seen",
    };
  }
  const last = certs[certs.length - 1] as CertInfo;
  if (last.subject === last.issuer) {
    return { anchor: last.subject, incomplete: false, reason: null };
  }
  // Root was omitted by the server: resolve it from the trust store.
  if (bundleSubjects.has(last.issuer)) {
    return { anchor: last.issuer, incomplete: false, reason: null };
  }
  return {
    anchor: null,
    incomplete: true,
    reason: `chain anchor not confirmed: issuer "${last.issuer}" is neither self-signed in the chain nor in the local trust store`,
  };
}

/**
 * Interception verdict for a LIVE chain: the anchor must be a known
 * public CA root. A private or unrecognized anchor means the observed
 * chain is the intercepting proxy's chain, not the public chain.
 */
export function detectInterception(
  anchor: string | null,
  certs: CertInfo[],
): { intercepted: boolean; reason: string | null } {
  if (anchor === null) return { intercepted: false, reason: null };
  if (looksLikeInterceptor(anchor)) {
    return {
      intercepted: true,
      reason: `trust anchor "${anchor}" looks like an intercepting proxy CA`,
    };
  }
  if (!isKnownPublicRoot(anchor)) {
    return {
      intercepted: true,
      reason: `trust anchor "${anchor}" is not a recognized public CA root`,
    };
  }
  // Any self-signed CA inside the chain that is not a known public
  // root is also an interception signal (a proxy root injected
  // mid-chain).
  for (const c of certs) {
    if (
      c.ca &&
      c.subject === c.issuer &&
      c.subject !== anchor &&
      !isKnownPublicRoot(c.subject)
    ) {
      return {
        intercepted: true,
        reason: `chain contains an unrecognized self-signed CA "${c.subject}"`,
      };
    }
  }
  return { intercepted: false, reason: null };
}

/**
 * Pure verdict over a parsed chain. `live` selects whether
 * interception detection runs (live handshakes only).
 * `bundleSubjects` resolves an omitted root from the trust store.
 */
export function assessChain(
  certs: CertInfo[],
  opts: { live: boolean; bundleSubjects: Set<string> },
): ChainAssessment {
  const reasons: string[] = [];
  const p256Ca = certs.filter(isP256Ca).map((c) => c.subject);
  const leaf = certs[0] as CertInfo | undefined;
  const leafP256Advisory = !!leaf && !leaf.ca && isP256(leaf);

  const anchorRes = resolveAnchor(certs, opts.bundleSubjects);
  let intercepted = false;
  let warning: string | null = null;
  if (opts.live && anchorRes.anchor !== null) {
    const det = detectInterception(anchorRes.anchor, certs);
    intercepted = det.intercepted;
    if (intercepted) {
      warning =
        "chain appears intercepted - results reflect the intercepting proxy, not the public chain";
      reasons.push(det.reason as string);
    }
  }

  let verdict: Verdict;
  if (intercepted) {
    verdict = "UNKNOWN";
  } else if (anchorRes.incomplete) {
    verdict = "UNKNOWN";
    reasons.push(anchorRes.reason as string);
  } else if (p256Ca.length > 0) {
    verdict = "AT-RISK";
    reasons.push(
      `${p256Ca.length} CA key(s) in the chain use ECDSA P-256: ${p256Ca.join(", ")}`,
    );
  } else {
    verdict = "SAFE";
    reasons.push("no CA key in the chain uses ECDSA P-256");
  }
  if (leafP256Advisory) {
    reasons.push(
      "leaf key uses ECDSA P-256: not the Chrome trigger (only CA keys are), but Google recommends moving server keys off P-256",
    );
  }
  return {
    verdict,
    intercepted,
    incomplete: anchorRes.incomplete && !intercepted,
    leafP256Advisory,
    p256Ca,
    reasons,
    warning,
  };
}

export function buildAuditResult(
  target: string,
  source: "live" | "file" | "bundle",
  certs: CertInfo[],
  assessment: ChainAssessment,
): AuditResult {
  return {
    tool: TOOL,
    version: VERSION,
    deadline: DEADLINE,
    daysToDeadline: daysToDeadline(),
    target,
    source,
    verdict: assessment.verdict,
    intercepted: assessment.intercepted,
    incomplete: assessment.incomplete,
    leafP256Advisory: assessment.leafP256Advisory,
    certs,
    p256Ca: assessment.p256Ca,
    reasons: assessment.reasons,
    warning: assessment.warning,
  };
}

function pad(s: string, n: number): string {
  return s.length >= n ? s : s + " ".repeat(n - s.length);
}

export function renderAuditText(result: AuditResult): string {
  const lines: string[] = [];
  lines.push(`p256gate ${VERSION} - Chrome P-256 CA deadline ${DEADLINE}`);
  lines.push(`target: ${result.target} (${result.source})`);
  lines.push(`countdown: ${result.daysToDeadline} days to ${DEADLINE}`);
  lines.push("");
  lines.push("chain:");
  const roleW = 13;
  const subjW = 32;
  const keyW = 9;
  for (const c of result.certs) {
    lines.push(
      `  ${pad(c.role, roleW)} ${pad(c.subject.slice(0, subjW), subjW)} ${pad(c.key, keyW)} ${c.sigAlg}  validTo ${c.validTo}`,
    );
  }
  lines.push("");
  if (result.warning) lines.push(`warning: ${result.warning}`);
  for (const r of result.reasons) lines.push(`- ${r}`);
  lines.push(`Verdict: ${result.verdict}`);
  return lines.join("\n");
}
