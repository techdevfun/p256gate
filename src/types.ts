/**
 * Shared types and constants for p256gate.
 *
 * The deadline is Chrome's announced date: as of March 15, 2027,
 * Chrome intends to stop trusting CA keys using ECDSA P-256.
 * Source: "Keeping HTTPS Connections Safe in Chrome",
 * blog.google, published 2026-12-03, updated 2026-12-04,
 * verified live 2026-12-05.
 */
export const VERSION = "0.1.0";
export const TOOL = "p256gate";
export const DEADLINE = "2027-03-15";
export const DEADLINE_SOURCE =
  "https://blog.google/security/keeping-https-connections-safe-in-chrome/";
export const DEADLINE_VERIFIED = "2026-12-05";

export type Verdict = "AT-RISK" | "SAFE" | "UNKNOWN";
export type CertRole = "leaf" | "intermediate" | "root";

export interface CertInfo {
  role: CertRole;
  subject: string;
  issuer: string;
  ca: boolean;
  key: string;
  keyType: string;
  namedCurve: string | null;
  sigAlg: string;
  validTo: string;
  fingerprint256: string;
}

export interface AuditResult {
  tool: string;
  version: string;
  deadline: string;
  daysToDeadline: number;
  target: string;
  source: "live" | "file" | "bundle";
  verdict: Verdict;
  intercepted: boolean;
  incomplete: boolean;
  leafP256Advisory: boolean;
  certs: CertInfo[];
  p256Ca: string[];
  reasons: string[];
  warning: string | null;
}

export interface BundleResult {
  tool: string;
  version: string;
  deadline: string;
  daysToDeadline: number;
  target: string;
  source: "bundle";
  verdict: Verdict;
  totalCerts: number;
  totalCa: number;
  p256CaCount: number;
  p256Ca: { subject: string; validTo: string }[];
  reasons: string[];
}

export interface HostEntry {
  host?: string;
  file?: string;
}

export interface GateConfig {
  deadline: string;
  hosts: HostEntry[];
  policy: {
    failOn: Verdict[];
    leafP256: string;
  };
}

export function exitCodeForVerdict(v: Verdict): number {
  if (v === "SAFE") return 0;
  if (v === "AT-RISK") return 1;
  return 2;
}

/** Whole days from today (UTC) to the deadline. Negative after it. */
export function daysToDeadline(from: Date = new Date()): number {
  const today = Date.UTC(
    from.getUTCFullYear(),
    from.getUTCMonth(),
    from.getUTCDate(),
  );
  const deadline = Date.UTC(2027, 2, 15);
  return Math.round((deadline - today) / 86400000);
}
