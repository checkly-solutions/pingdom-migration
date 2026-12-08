/**
 * Public vs private location classification.
 *
 * Pingdom only runs checks from its own public probes, so it has no private
 * locations. A check that targets an internal host (RFC1918 IP, loopback,
 * single-label hostname, internal-only TLD such as .local / .internal / .corp)
 * can only work in Checkly from a Private Location inside that network, so we
 * route those checks to `__checks__/<type>/private/` and point them at a
 * suggested Private Location slug.
 *
 * Env:
 *   PINGDOM_PRIVATE_LOCATION_SLUG   slug used for flagged checks (default: pingdom-internal)
 *   PINGDOM_PRIVATE_HOST_PATTERNS   extra comma-separated host patterns to force private.
 *                                   `*.corp.acme.com` = suffix match, `10.20.*` = prefix match,
 *                                   anything else = exact host match.
 */

export type LocationType = 'public' | 'private';

export interface LocationClassification {
  locationType: LocationType;
  privateLocations: string[];
  /** Why the check was flagged private (empty for public). */
  privateReason?: string;
}

export const DEFAULT_PRIVATE_LOCATION_SLUG = 'pingdom-internal';

export function privateLocationSlug(): string {
  const raw = process.env.PINGDOM_PRIVATE_LOCATION_SLUG?.trim();
  if (!raw) return DEFAULT_PRIVATE_LOCATION_SLUG;
  return (
    raw
      .toLowerCase()
      .replace(/[^a-z0-9-]/g, '-')
      .replace(/-+/g, '-')
      .replace(/^-|-$/g, '') || DEFAULT_PRIVATE_LOCATION_SLUG
  );
}

const INTERNAL_SUFFIXES = [
  '.local',
  '.localdomain',
  '.internal',
  '.intranet',
  '.corp',
  '.lan',
  '.home',
  '.home.arpa',
  '.private',
  '.localhost',
];

/** Pull the bare hostname out of a URL, host:port, or hostname. */
export function extractHost(target: string | undefined): string {
  if (!target) return '';
  let t = target.trim();
  if (!t) return '';
  try {
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(t)) return new URL(t).hostname.replace(/^\[|\]$/g, '').toLowerCase();
  } catch {
    /* fall through */
  }
  t = t.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '').split(/[/?#]/)[0];
  if (t.startsWith('[')) return t.slice(1, t.indexOf(']')).toLowerCase();
  // host:port (but not a bare IPv6 address)
  if ((t.match(/:/g) ?? []).length === 1) t = t.split(':')[0];
  return t.toLowerCase();
}

function privateIpv4Reason(host: string): string | null {
  const m = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return null;
  const [a, b] = [Number(m[1]), Number(m[2])];
  if (a === 10) return 'RFC1918 address (10.0.0.0/8)';
  if (a === 172 && b >= 16 && b <= 31) return 'RFC1918 address (172.16.0.0/12)';
  if (a === 192 && b === 168) return 'RFC1918 address (192.168.0.0/16)';
  if (a === 127) return 'loopback address';
  if (a === 169 && b === 254) return 'link-local address';
  if (a === 100 && b >= 64 && b <= 127) return 'carrier-grade NAT address (100.64.0.0/10)';
  return null;
}

function privateIpv6Reason(host: string): string | null {
  if (!host.includes(':')) return null;
  if (host === '::1') return 'IPv6 loopback';
  if (/^f[cd][0-9a-f]{2}:/.test(host)) return 'IPv6 unique local address (fc00::/7)';
  if (/^fe[89ab][0-9a-f]:/.test(host)) return 'IPv6 link-local address';
  return null;
}

function customPatternReason(host: string): string | null {
  const raw = process.env.PINGDOM_PRIVATE_HOST_PATTERNS?.trim();
  if (!raw) return null;
  for (const p of raw.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean)) {
    if (p.startsWith('*.') && (host.endsWith(p.slice(1)) || host === p.slice(2))) {
      return `matches PINGDOM_PRIVATE_HOST_PATTERNS "${p}"`;
    }
    if (p.endsWith('*') && host.startsWith(p.slice(0, -1))) {
      return `matches PINGDOM_PRIVATE_HOST_PATTERNS "${p}"`;
    }
    if (host === p) return `matches PINGDOM_PRIVATE_HOST_PATTERNS "${p}"`;
  }
  return null;
}

/** Returns a human-readable reason when `host` looks internal, else null. */
export function internalHostReason(host: string): string | null {
  if (!host) return null;
  const custom = customPatternReason(host);
  if (custom) return custom;
  const v4 = privateIpv4Reason(host);
  if (v4) return v4;
  const v6 = privateIpv6Reason(host);
  if (v6) return v6;
  if (host === 'localhost') return 'localhost';
  const suffix = INTERNAL_SUFFIXES.find((s) => host.endsWith(s));
  if (suffix) return `internal-only domain suffix (${suffix})`;
  if (!host.includes('.') && !host.includes(':')) return 'single-label hostname (not publicly resolvable)';
  return null;
}

/**
 * Classify a check by every host it touches (target URL/host, DNS nameserver,
 * TMS navigation URLs). Any internal host makes the whole check private.
 */
export function classifyTargets(targets: Array<string | undefined>): LocationClassification {
  for (const t of targets) {
    const host = extractHost(t);
    const reason = internalHostReason(host);
    if (reason) {
      return {
        locationType: 'private',
        privateLocations: [privateLocationSlug()],
        privateReason: `${host}: ${reason}`,
      };
    }
  }
  return { locationType: 'public', privateLocations: [] };
}

/* ---------- construct-generation helpers ---------- */

interface Locatable {
  locationType?: LocationType;
  locations: string[];
  privateLocations?: string[];
}

export function locationTypeOf(c: Locatable): LocationType {
  return c.locationType === 'private' ? 'private' : 'public';
}

/** `locations` / `privateLocations` lines for a construct body (2-space indent). */
export function locationLines(c: Locatable): string {
  if (locationTypeOf(c) === 'private') {
    return `  locations: [],\n  privateLocations: ${JSON.stringify(c.privateLocations ?? [])},`;
  }
  return `  locations: ${JSON.stringify(c.locations)},`;
}

/** Group variable name + import line (relative to __checks__/<type>/<public|private>/). */
export function groupRef(c: Locatable): { name: string; importLine: string } {
  const lt = locationTypeOf(c);
  const name = `${lt}_locations_group`;
  return { name, importLine: `import { ${name} } from "../../groups/${lt}/group.check";` };
}
