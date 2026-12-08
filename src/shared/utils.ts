/**
 * Shared utility functions for Pingdom → Checkly migration.
 */

/** Pingdom resolution (minutes) → Checkly frequency string. Checkly has no
 * EVERY_20M, so Pingdom TMS 20-minute interval maps to EVERY_15M. */
export const FREQUENCY_MAP_MINUTES: Record<number, string> = {
  1: 'EVERY_1M',
  2: 'EVERY_2M',
  5: 'EVERY_5M',
  10: 'EVERY_10M',
  15: 'EVERY_15M',
  20: 'EVERY_15M',
  30: 'EVERY_30M',
  60: 'EVERY_1H',
  120: 'EVERY_2H',
  360: 'EVERY_6H',
  720: 'EVERY_12H',
  1440: 'EVERY_24H',
};

export function convertFrequencyMinutes(minutes?: number): string {
  const m = minutes || 5;
  if (FREQUENCY_MAP_MINUTES[m]) return FREQUENCY_MAP_MINUTES[m];
  const sorted = Object.keys(FREQUENCY_MAP_MINUTES).map(Number).sort((a, b) => a - b);
  for (const f of sorted) {
    if (m <= f) return FREQUENCY_MAP_MINUTES[f];
  }
  return 'EVERY_24H';
}

/** Sanitize a string to a filename slug. Appends a short uniqueId suffix when
 * truncation would collide across names. */
export function sanitizeFilename(str: string, uniqueId?: string): string {
  const MAX_LEN = 50;
  const slug = str
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-|-$/g, '');
  if (slug.length <= MAX_LEN) return slug || 'check';
  if (uniqueId) {
    const suffix = '-' + uniqueId.replace(/[^a-zA-Z0-9]/g, '').toLowerCase().slice(0, 9);
    const head = slug.slice(0, MAX_LEN - suffix.length).replace(/-+$/, '');
    return head + suffix;
  }
  return slug.slice(0, MAX_LEN);
}

export function generateLogicalId(name: string): string {
  return (
    name
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-|-$/g, '')
      .replace(/-+/g, '-') || 'check'
  );
}

export function escapeString(str: string | undefined): string {
  if (!str) return '';
  return str
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"')
    .replace(/\n/g, '\\n')
    .replace(/\r/g, '\\r')
    .replace(/\t/g, '\\t');
}

export function escapeTemplateLiteral(str: string | undefined): string {
  if (!str) return '';
  return str
    .replace(/\\/g, '\\\\')
    .replace(/`/g, '\\`')
    .replace(/\$\{/g, '\\${');
}

/**
 * Pingdom probe filters use the format `region: NA` / `region: EU`.
 * Both colon forms appear in the wild (with or without the space after the colon),
 * so we normalize before matching.
 */
export const PINGDOM_REGION_TO_CHECKLY: Record<string, string[]> = {
  NA: ['us-east-1', 'us-east-2', 'us-west-1', 'us-west-2', 'ca-central-1'],
  EU: ['eu-west-1', 'eu-west-2', 'eu-west-3', 'eu-central-1', 'eu-north-1'],
  APAC: ['ap-southeast-1', 'ap-southeast-2', 'ap-northeast-1', 'ap-northeast-2', 'ap-south-1', 'ap-east-1'],
  LATAM: ['sa-east-1'],
};

export const DEFAULT_CHECKLY_LOCATIONS = [
  'us-east-2',
  'us-west-1',
  'ca-central-1',
  'eu-west-1',
  'eu-north-1',
  'eu-west-3',
];

/** Map Pingdom uptime check `probe_filters` to Checkly public locations.
 * If no region filter is present, returns DEFAULT_CHECKLY_LOCATIONS. */
export function mapUptimeProbeFiltersToChecklyLocations(probeFilters?: string[]): string[] {
  if (!probeFilters || probeFilters.length === 0) return DEFAULT_CHECKLY_LOCATIONS;

  const regions = new Set<string>();
  for (const raw of probeFilters) {
    const normalized = raw.replace(/\s+/g, '').toUpperCase();
    // formats observed: "region:NA", "REGION:NA"
    const match = normalized.match(/^REGION:(NA|EU|APAC|LATAM)$/);
    if (match) regions.add(match[1]);
  }

  if (regions.size === 0) return DEFAULT_CHECKLY_LOCATIONS;

  const locations = new Set<string>();
  for (const region of regions) {
    for (const loc of PINGDOM_REGION_TO_CHECKLY[region] ?? []) {
      locations.add(loc);
    }
  }
  return [...locations];
}

/** Map Pingdom TMS `region` (us-east, us-west, eu, au) to Checkly locations. */
export const PINGDOM_TMS_REGION_TO_CHECKLY: Record<string, string[]> = {
  'us-east': ['us-east-1'],
  'us-west': ['us-west-1'],
  eu: ['eu-west-1'],
  au: ['ap-southeast-2'],
};

export function mapTmsRegionToChecklyLocations(region?: string): string[] {
  if (!region) return ['us-east-1'];
  return PINGDOM_TMS_REGION_TO_CHECKLY[region.toLowerCase()] ?? ['us-east-1'];
}

/** Pingdom tags are array of { name, type, count } — reduce to string[]. */
export function flattenPingdomTags(tags?: Array<{ name: string; type?: string }>): string[] {
  if (!tags) return [];
  return tags.map((t) => t.name).filter(Boolean);
}

/** Return the pingdom tag type map so filterAndRemapTags can drop auto tags. */
export function pingdomTagTypeMap(
  tags?: Array<{ name: string; type?: string }>,
): Record<string, 'a' | 'u' | string> {
  const map: Record<string, string> = {};
  if (!tags) return map;
  for (const t of tags) if (t.name) map[t.name] = t.type ?? 'u';
  return map;
}

/**
 * Normalize Pingdom's `requestheaders` into a KeyValuePair array.
 *
 * The API returns headers in two shapes across response and request bodies:
 *   - Object:   { "X-Thing": "value", "X-Other": "value2" }
 *   - String[]: ["X-Thing:value", "X-Other:value2"]  (what POST /checks expects)
 *
 * We always emit [{ key, value }, ...].
 */
export function normalizeRequestHeaders(
  headers: Record<string, string> | string[] | undefined,
): Array<{ key: string; value: string }> {
  if (!headers) return [];
  if (Array.isArray(headers)) {
    const out: Array<{ key: string; value: string }> = [];
    for (const entry of headers) {
      if (typeof entry !== 'string') continue;
      const idx = entry.indexOf(':');
      if (idx === -1) continue;
      const key = entry.slice(0, idx).trim();
      const value = entry.slice(idx + 1).trim();
      if (key) out.push({ key, value });
    }
    return out;
  }
  return Object.entries(headers)
    .filter(([k]) => Boolean(k))
    .map(([key, value]) => ({ key, value: String(value) }));
}

/** Detect Checkly bodyType from Content-Type header. */
export function detectBodyType(
  headers: Array<{ key: string; value: string }>,
  hasBody: boolean,
): 'JSON' | 'FORM' | 'RAW' | 'GRAPHQL' | 'NONE' {
  if (!hasBody) return 'NONE';
  const ct = headers.find((h) => h.key.toLowerCase() === 'content-type')?.value?.toLowerCase() ?? '';
  if (ct.includes('application/json')) return 'JSON';
  if (ct.includes('application/x-www-form-urlencoded')) return 'FORM';
  if (ct.includes('application/graphql')) return 'GRAPHQL';
  return 'RAW';
}

/* --------- Tag filtering (parallel to datadog-migrator) --------- */

export function filterAndRemapTags(
  tags: string[],
  autoTagNames: Set<string> = new Set(),
): string[] {
  const excludeAllEnabled = process.env.PINGDOM_TAGS_EXCLUDE_ALL === 'true';
  const excludeRaw = process.env.PINGDOM_TAGS_EXCLUDE || '';
  const remapRaw = process.env.PINGDOM_TAGS_REMAP || '';

  let result = [...tags];

  if (excludeAllEnabled) {
    result = result.filter((t) => !autoTagNames.has(t));
  }

  if (excludeRaw.trim()) {
    const patterns = excludeRaw.split(',').map((p) => p.trim()).filter(Boolean);
    result = result.filter((tag) => {
      for (const pattern of patterns) {
        if (pattern.endsWith('*')) {
          const prefix = pattern.slice(0, -1);
          if (tag.startsWith(prefix)) return false;
        } else if (tag === pattern) {
          return false;
        }
      }
      return true;
    });
  }

  if (remapRaw.trim()) {
    const pairs = remapRaw.split(',').map((p) => p.trim()).filter(Boolean);
    const remap = new Map<string, string>();
    for (const pair of pairs) {
      const idx = pair.indexOf('->');
      if (idx === -1) {
        console.warn(`  Warning: invalid PINGDOM_TAGS_REMAP entry (missing ->): "${pair}"`);
        continue;
      }
      const oldTag = pair.slice(0, idx).trim();
      const newTag = pair.slice(idx + 2).trim();
      if (oldTag && newTag) remap.set(oldTag, newTag);
    }
    result = result.map((t) => remap.get(t) || t);
  }

  return result;
}

/** Linear retry strategy block derived from sendnotificationwhendown. */
export function retryStrategyFromPingdom(sendNotificationWhenDown?: number): string {
  // Pingdom "sendnotificationwhendown" = the number of consecutive down
  // responses before alerting. We mirror that with a linear retry so Checkly
  // waits similarly before alerting.
  const retries = Math.max(0, Math.min(5, (sendNotificationWhenDown ?? 1) - 1));
  if (retries === 0) return 'RetryStrategyBuilder.noRetries()';
  return `RetryStrategyBuilder.linearStrategy({
    maxRetries: ${retries},
    baseBackoffSeconds: 30,
  })`;
}

/** Build degraded/max response time pair from a single threshold, like
 * datadog-migrator does for TcpMonitor/DnsMonitor. */
export function responseTimeBounds(maxMs?: number): { max: number; degraded: number } {
  const max = Math.max(1, Math.min(30000, maxMs ?? 15000));
  const degraded = Math.max(1, Math.floor(max * 0.8));
  return { max, degraded };
}

export function sanitizeIdentifier(str: string): string {
  return (
    str
      .replace(/[^a-zA-Z0-9_]/g, '_')
      .replace(/^(\d)/, '_$1')
      .replace(/_+/g, '_')
      .replace(/^_|_$/g, '') || 'check'
  );
}
