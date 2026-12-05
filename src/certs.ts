/**
 * Certificate parsing: PEM splitting plus Node X509Certificate
 * inspection. Zero dependencies: node:crypto only.
 */
import { X509Certificate } from "node:crypto";
import type { CertInfo, CertRole } from "./types.js";

export const PEM_BLOCK_RE =
  /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g;

export function splitPem(text: string): string[] {
  return text.match(PEM_BLOCK_RE) ?? [];
}

function shortName(dn: string): string {
  // X509Certificate.subject is "CN=... \nO=... \nC=...": prefer CN, else O.
  const parts = dn.split("\n").map((p) => p.trim());
  for (const p of parts) {
    if (p.startsWith("CN=")) return p.slice(3);
  }
  for (const p of parts) {
    if (p.startsWith("O=")) return p.slice(2);
  }
  return parts.join(", ");
}

export function describeKey(cert: X509Certificate): {
  key: string;
  keyType: string;
  namedCurve: string | null;
} {
  const keyType = cert.publicKey.asymmetricKeyType ?? "unknown";
  const details = cert.publicKey.asymmetricKeyDetails ?? {};
  const namedCurve =
    typeof details.namedCurve === "string" ? details.namedCurve : null;
  if (keyType === "ec") {
    if (namedCurve === "prime256v1")
      return { key: "EC P-256", keyType, namedCurve };
    if (namedCurve === "secp384r1")
      return { key: "EC P-384", keyType, namedCurve };
    if (namedCurve === "secp521r1")
      return { key: "EC P-521", keyType, namedCurve };
    return { key: `EC ${namedCurve ?? "?"}`, keyType, namedCurve };
  }
  if (keyType === "rsa" || keyType === "rsa-pss") {
    const bits =
      typeof details.modulusLength === "number" ? details.modulusLength : null;
    return {
      key: bits ? `RSA ${bits}` : "RSA",
      keyType,
      namedCurve: null,
    };
  }
  if (keyType === "ed25519")
    return { key: "Ed25519", keyType, namedCurve: null };
  if (keyType === "ed448") return { key: "Ed448", keyType, namedCurve: null };
  return { key: keyType.toUpperCase(), keyType, namedCurve };
}

function roleFor(index: number, cert: X509Certificate): CertRole {
  if (cert.subject === cert.issuer) return "root";
  if (index === 0 && !cert.ca) return "leaf";
  if (cert.ca) return "intermediate";
  return "leaf";
}

export function inspectCert(pem: string, index: number): CertInfo {
  const cert = new X509Certificate(pem);
  const { key, keyType, namedCurve } = describeKey(cert);
  return {
    role: roleFor(index, cert),
    subject: shortName(cert.subject),
    issuer: shortName(cert.issuer),
    ca: cert.ca,
    key,
    keyType,
    namedCurve,
    sigAlg: (cert as unknown as { signatureAlgorithm: string })
      .signatureAlgorithm,
    validTo: cert.validTo,
    fingerprint256: cert.fingerprint256,
  };
}

/** Parse every PEM block in text; throws on an empty or invalid input. */
export function parseChain(text: string): CertInfo[] {
  const blocks = splitPem(text);
  if (blocks.length === 0) {
    throw new Error("no PEM certificate blocks found in input");
  }
  return blocks.map((b, i) => inspectCert(b, i));
}

export function isP256(cert: CertInfo): boolean {
  return cert.keyType === "ec" && cert.namedCurve === "prime256v1";
}

export function isP256Ca(cert: CertInfo): boolean {
  return cert.ca && isP256(cert);
}
