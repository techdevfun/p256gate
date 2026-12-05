/**
 * Explain topics: one topic per call, each with its source and
 * verification date. Wording follows the Chrome announcement
 * exactly: Chrome "intends to" stop trusting P-256 CA keys; the
 * announcement names no browser version, platform, or enterprise
 * exception. No claim is made that P-256 is broken: no one has
 * publicly said so, and Chrome's announcement claims no such
 * attack exists.
 */
import { DEADLINE_SOURCE, DEADLINE_VERIFIED } from "./types.js";

export type ExplainTopic = "chrome" | "cnsa" | "mlkem" | "reissue";

export const EXPLAIN_TOPICS: ExplainTopic[] = [
  "chrome",
  "cnsa",
  "mlkem",
  "reissue",
];

export function listTopics(): string {
  return EXPLAIN_TOPICS.join(", ");
}

interface TopicBody {
  title: string;
  lines: string[];
  source: string;
  verified: string;
}

export const TOPIC_BODIES: Record<ExplainTopic, TopicBody> = {
  chrome: {
    title: "Chrome and the P-256 CA deadline",
    lines: [
      "As of March 15, 2027, Chrome intends to stop trusting Certification Authority (CA) keys using ECDSA P-256 (secp256r1).",
      "Websites whose certificates chain to a P-256 CA will need a new certificate to stay trusted by default in Chrome.",
      "The new certificate must be issued by a CA that does not use an ECDSA P-256 key, ideally one that is CNSA 1.0 compliant.",
      "After that date, Chrome will display a full-page interstitial to users visiting sites using TLS certificates that chain to an ECDSA P-256 CA.",
      "",
      "What triggers it: a CA key in the chain (intermediate or root), not the leaf key of the site itself.",
      "What it is not: no one has publicly said P-256 is broken, and Chrome's announcement claims no such attack exists.",
      'Wording note: Chrome says it "intends to" stop trusting these keys. The announcement names no browser version, platform, or enterprise exception.',
      "Google says it has communicated with all CAs using impacted keys.",
    ],
    source: DEADLINE_SOURCE,
    verified: DEADLINE_VERIFIED,
  },
  cnsa: {
    title: "CNSA 1.0 - the replacement bar Chrome points at",
    lines: [
      "Chrome says the replacement certificate should ideally come from a CA that does not use an ECDSA P-256 key, and ideally one that is CNSA 1.0 compliant.",
      "CNSA 1.0 is the US NSA Commercial National Security Algorithm Suite 1.0: the set of algorithms approved for national security systems.",
      "p256gate does not verify CNSA 1.0 compliance itself: it only checks whether a CA key in the chain uses ECDSA P-256, the condition Chrome names.",
      "Ask your CA whether its replacement chain is CNSA 1.0 compliant before you reissue.",
    ],
    source: DEADLINE_SOURCE,
    verified: DEADLINE_VERIFIED,
  },
  mlkem: {
    title: "Hybrid ML-KEM key agreement (X25519MLKEM768)",
    lines: [
      "Chrome strongly encourages operators to migrate their own server keys away from ECDSA P-256, and to adopt hybrid ML-KEM key agreement (X25519MLKEM768).",
      "X25519MLKEM768 is a hybrid: classical X25519 combined with ML-KEM-768, the NIST post-quantum key encapsulation standard.",
      "This is about key agreement for the TLS session, not about the certificate chain: adopting it does not by itself fix a P-256 CA in the chain.",
      "Both moves are needed before the deadline: a replacement certificate from a non-P-256 CA, plus the key-agreement migration.",
    ],
    source: DEADLINE_SOURCE,
    verified: DEADLINE_VERIFIED,
  },
  reissue: {
    title: "Reissue queue - three steps before 2027-03-15",
    lines: [
      "1. Check the chain, including intermediates: run 'p256gate audit <host>' and look for any CA key using ECDSA P-256. The leaf key alone does not trigger the deadline, but Google recommends moving it off P-256 too.",
      "2. Get a replacement certificate from a CA that does not use an ECDSA P-256 key, ideally one that is CNSA 1.0 compliant. Work with your CA or hosting provider; Google says it has contacted all impacted CAs.",
      "3. Install the replacement before March 15, 2027, migrate server keys off P-256, and adopt hybrid ML-KEM key agreement (X25519MLKEM768). Then re-run 'p256gate check' in CI so a future P-256 CA fails the gate instead of reaching production.",
    ],
    source: DEADLINE_SOURCE,
    verified: DEADLINE_VERIFIED,
  },
};

export function explainText(topic: ExplainTopic): string {
  const body = TOPIC_BODIES[topic];
  return [
    body.title,
    "",
    ...body.lines,
    "",
    `Source: ${body.source}`,
    `Verified: ${body.verified}`,
  ].join("\n");
}

export function explainJson(topic: ExplainTopic): Record<string, unknown> {
  const body = TOPIC_BODIES[topic];
  return {
    tool: "p256gate",
    topic,
    title: body.title,
    lines: body.lines,
    source: body.source,
    verified: body.verified,
  };
}
