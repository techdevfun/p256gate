/**
 * Known public CA organizations, used ONLY by interception detection
 * on live handshakes.
 *
 * A live chain whose trust anchor belongs to none of these
 * organizations is treated as intercepted (or private): p256gate
 * reports UNKNOWN rather than trusting the observed chain. The list
 * is a heuristic, not a trust store: it names the large public CAs
 * whose roots ship in the common browser and OS bundles. A smaller
 * public CA missing from this list yields a conservative UNKNOWN,
 * never a false SAFE.
 *
 * Matching is a case-insensitive substring match against the anchor
 * certificate's subject (CN or O). Keep entries ASCII, lowercase.
 */
export const KNOWN_PUBLIC_CA_TOKENS: string[] = [
  "amazon",
  "digicert",
  "globalsign",
  "google trust",
  "internet security research group",
  "let's encrypt",
  "lets encrypt",
  "sectigo",
  "comodo",
  "entrust",
  "godaddy",
  "starfield",
  "cloudflare",
  "microsoft",
  "apple",
  "ssl.com",
  "buypass",
  "certum",
  "quovadis",
  "swisssign",
  "telia",
  "t-systems",
  "deutsche telekom",
  "microsec",
  "e-szigno",
  "harica",
  "identrust",
  "d-trust",
  "accv",
  "certigna",
  "naver",
  "thawte",
  "geotrust",
  "verisign",
  "symantec",
  "network solutions",
  "ssl corporation",
  "kisa",
  "fnmt",
  "actalis",
  "secom",
  "securetrust",
  "trustasia",
  "vtrus",
  "emsign",
  "disig",
  "izenpe",
  "camerfirma",
];

/** Generic words that mark a certificate as a proxy/interceptor CA. */
export const INTERCEPTOR_KEYWORDS: string[] = [
  "proxy",
  "intercept",
  "mitm",
  "egress",
  "ssl inspection",
  "tls inspection",
  "decrypt",
];

/**
 * True when the anchor subject looks like a public CA root.
 * `subject` is the short display name (CN or O) of the anchor cert.
 */
export function isKnownPublicRoot(subject: string): boolean {
  const lower = subject.toLowerCase();
  return KNOWN_PUBLIC_CA_TOKENS.some((t) => lower.includes(t));
}

export function looksLikeInterceptor(subject: string): boolean {
  const lower = subject.toLowerCase();
  return INTERCEPTOR_KEYWORDS.some((k) => lower.includes(k));
}
