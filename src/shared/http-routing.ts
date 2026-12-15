/**
 * Routing decision for Pingdom http / httpcustom checks.
 *
 * Pingdom's http (and httpcustom) check type covers three different intents:
 *
 *   1. Cert-only check. Bare HTTPS URL with `ssl_down_days_before` set and
 *      no body assertion. The operator cares about the certificate, not the
 *      page content. HTTP status failure is almost incidental.
 *
 *   2. Bare URL reachability. Hit a URL, check it returns a 2xx, done.
 *      No request body, no custom headers, no content assertion.
 *
 *   3. Shallow API check. Same, but with headers, a POST body, basic auth,
 *      or a `shouldcontain` / `shouldnotcontain` body assertion.
 *
 * Checkly has three different primitives for these:
 *
 *   - SslMonitor: cert expiry + chain validation, no HTTP request. Right
 *                 primitive for case (1) — pulls the cert, alerts on expiry
 *                 and chain problems. No status-code check.
 *
 *   - UrlMonitor: pure URL reachability. GET only. Status code + SSL.
 *                 No headers, no body, no content assertions. Cheaper,
 *                 lighter, and the right primitive for case (2).
 *
 *   - ApiCheck:   full request + response handling. Needed whenever the
 *                 source check uses anything UrlMonitor cannot express.
 *
 * This file is the single source of truth for which construct a given
 * normalized http check maps to. Step 04 checks in precedence order:
 * SslMonitor (narrowest) → UrlMonitor → ApiCheck (fallback).
 */

import type { NormalizedHttpCheck } from './types.ts';

/**
 * Cert-only detection. A Pingdom http check is "effectively a cert check" when:
 *   - URL is HTTPS (SSL can't be checked on plain HTTP)
 *   - URL path is `/` or empty (not probing a specific API endpoint)
 *   - GET method
 *   - No custom headers, body, or basic auth
 *   - No shouldcontain / shouldnotcontain assertion (not checking page content)
 *   - `ssl_down_days_before` was set (the operator explicitly asked for cert
 *     expiry monitoring — the strongest intent signal)
 */
export function shouldBeSslMonitor(check: NormalizedHttpCheck): boolean {
  // Need an SSL expiry threshold to have been set in Pingdom.
  if (!check.alerting.sslExpiryDays || check.alerting.sslExpiryDays <= 0) return false;

  // HTTPS only — SslMonitor pulls the cert over a TLS handshake.
  let urlObj: URL;
  try {
    urlObj = new URL(check.request.url);
  } catch {
    return false;
  }
  if (urlObj.protocol !== 'https:') return false;

  // Bare URL only. A deep path (/api/v1/foo) usually means the check is
  // probing that endpoint, not monitoring the cert.
  const path = urlObj.pathname || '/';
  if (path !== '/' && path !== '') return false;

  if (check.request.method !== 'GET') return false;
  if (check.request.headers.length > 0) return false;
  if (check.request.body) return false;
  if (check.request.basicAuth) return false;
  if (check.assertions.shouldContain) return false;
  if (check.assertions.shouldNotContain) return false;

  return true;
}

export function shouldBeUrlMonitor(check: NormalizedHttpCheck): boolean {
  // SslMonitor takes precedence over UrlMonitor for cert-only shapes.
  if (shouldBeSslMonitor(check)) return false;

  // UrlMonitor is GET-only. Anything that ships a body or non-GET verb → ApiCheck.
  if (check.request.method !== 'GET') return false;

  // UrlMonitor has no headers field.
  if (check.request.headers.length > 0) return false;

  // UrlMonitor has no body field. (Defensive — method !== GET already catches this
  // for Pingdom, but a future change to the normalizer should not leak through here.)
  if (check.request.body) return false;

  // UrlMonitor has no basicAuth field.
  if (check.request.basicAuth) return false;

  // UrlMonitor cannot assert on response body content.
  if (check.assertions.shouldContain) return false;
  if (check.assertions.shouldNotContain) return false;

  return true;
}
