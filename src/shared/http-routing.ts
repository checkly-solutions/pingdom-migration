/**
 * Routing decision for Pingdom http / httpcustom checks.
 *
 * Pingdom's http (and httpcustom) check type covers two very different intents:
 *
 *   1. Bare URL reachability. Hit a URL, check it returns a 2xx, done.
 *      No request body, no custom headers, no content assertion.
 *
 *   2. Shallow API check. Same, but with headers, a POST body, basic auth,
 *      or a `shouldcontain` / `shouldnotcontain` body assertion.
 *
 * Checkly has two different primitives for these:
 *
 *   - UrlMonitor: pure URL reachability. GET only. Status code + SSL.
 *                 No headers, no body, no content assertions. Cheaper,
 *                 lighter, and the right primitive for case (1) above.
 *
 *   - ApiCheck:   full request + response handling. Needed whenever the
 *                 source check uses anything UrlMonitor cannot express.
 *
 * This file is the single source of truth for which one a given normalized
 * http check maps to. Any field UrlMonitor cannot carry (method ≠ GET,
 * headers, body, basic auth, content assertion) forces ApiCheck.
 */

import type { NormalizedHttpCheck } from './types.ts';

export function shouldBeUrlMonitor(check: NormalizedHttpCheck): boolean {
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
