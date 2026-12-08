/**
 * Shared TypeScript interfaces for Pingdom → Checkly migration.
 *
 * Mirrors the structure Pingdom's REST API returns for /checks and /tms/check,
 * plus the normalized shape emitted by step 02.
 */

export type PingdomCheckType =
  | 'http'
  | 'httpcustom'
  | 'tcp'
  | 'ping'
  | 'dns'
  | 'udp'
  | 'smtp'
  | 'pop3'
  | 'imap';

export interface PingdomTag {
  name: string;
  /** 'a' = auto-tagged by Pingdom, 'u' = user-tagged. */
  type?: 'a' | 'u' | string;
  count?: number;
}

/** Raw entry from GET /checks list response. */
export interface PingdomCheckListItem {
  id: number;
  name: string;
  type: PingdomCheckType | string;
  status?: 'up' | 'down' | 'unconfirmed_down' | 'unknown' | 'paused' | string;
  resolution?: number;
  hostname?: string;
  tags?: PingdomTag[];
  ipv6?: boolean;
  created?: number;
  lasttesttime?: number;
}

/** Raw check object returned by GET /checks/{id}. The `type` field is an
 * object keyed by the check's type (http, tcp, dns, etc). */
export interface PingdomCheckDetail {
  id: number;
  name: string;
  hostname?: string;
  status?: string;
  resolution?: number;
  ipv6?: boolean;
  created?: number;
  verify_certificate?: boolean;
  ssl_down_days_before?: number;
  tags?: PingdomTag[];
  probe_filters?: string[];
  sendnotificationwhendown?: number;
  notifyagainevery?: number;
  notifywhenbackup?: boolean;
  responsetime_threshold?: number;
  custom_message?: string;
  integrationids?: number[];
  type: {
    http?: PingdomHttpConfig;
    httpcustom?: PingdomHttpCustomConfig;
    tcp?: PingdomTcpConfig;
    ping?: PingdomPingConfig;
    dns?: PingdomDnsConfig;
    udp?: PingdomUdpConfig;
    smtp?: PingdomSmtpConfig;
    pop3?: PingdomPop3Config;
    imap?: PingdomImapConfig;
  };
}

export interface PingdomHttpConfig {
  url?: string;
  encryption?: boolean;
  port?: number;
  shouldcontain?: string;
  shouldnotcontain?: string;
  postdata?: string;
  requestheaders?: Record<string, string> | string[];
  verify_certificate?: boolean;
  ssl_down_days_before?: number;
  username?: string;
  password?: string;
}

export interface PingdomHttpCustomConfig {
  url?: string;
  encryption?: boolean;
  port?: number;
  additionalurls?: string;
  verify_certificate?: boolean;
  ssl_down_days_before?: number;
  username?: string;
  password?: string;
}

export interface PingdomTcpConfig {
  port: number;
  stringtosend?: string;
  stringtoexpect?: string;
}

export interface PingdomPingConfig {
  /* Pingdom's ping check has no type-specific fields. Target host is on the parent. */
}

export interface PingdomDnsConfig {
  nameserver: string;
  expectedip: string;
}

export interface PingdomUdpConfig {
  port: number;
  stringtosend: string;
  stringtoexpect: string;
}

export interface PingdomSmtpConfig {
  port?: number;
  encryption?: boolean;
  stringtoexpect?: string;
  username?: string;
  password?: string;
}

export interface PingdomPop3Config {
  port?: number;
  stringtoexpect?: string;
}

export interface PingdomImapConfig {
  port?: number;
  stringtoexpect?: string;
}

/** Raw TMS/transaction check summary from GET /tms/check. */
export interface PingdomTmsCheckListItem {
  id: number;
  name: string;
  type?: 'script' | 'recording' | string;
  active?: boolean;
  status?: 'successful' | 'failing' | 'unknown' | string;
  interval?: number;
  region?: 'us-east' | 'us-west' | 'eu' | 'au' | string;
  tags?: string[];
  created_at?: number;
  modified_at?: number;
}

/** Full TMS check (from GET /tms/check/{cid}). */
export interface PingdomTmsCheckDetail extends PingdomTmsCheckListItem {
  steps?: PingdomTmsStep[];
  contact_ids?: number[];
  team_ids?: number[];
  integration_ids?: number[];
  custom_message?: string;
  severity_level?: 'low' | 'high' | string;
  send_notification_when_down?: number;
  metadata?: {
    width?: number;
    height?: number;
    disableWebSecurity?: boolean;
    authentications?: {
      httpAuthentications?: Array<{
        host?: string;
        credentials?: { userName?: string; password?: string };
      }>;
    };
  };
}

/** A Pingdom TMS step. `fn` is the operation; `args` holds per-op parameters. */
export interface PingdomTmsStep {
  fn: string;
  args?: Partial<{
    url: string;
    element: string;
    input: string;
    value: string;
    username: string;
    password: string;
    form: string;
    option: string;
    checkbox: string;
    radio: string;
    select: string;
    seconds: string;
  }> & Record<string, string | undefined>;
}

/* ---------- normalized shapes (produced by step 02) ---------- */

/** Common fields every normalized check carries into downstream steps. */
export interface NormalizedCheckBase {
  pingdomId: string;
  name: string;
  pingdomType: PingdomCheckType | 'tms';
  tags: string[];
  /** Mapped public Checkly locations (empty when check uses only private ones, but Pingdom has no private concept so this is always public). */
  locations: string[];
  /** Original Pingdom probe_filters / region for reference and reporting. */
  originalLocations: string[];
  /** 'private' when the check targets an internal host (see shared/location-classifier.ts). */
  locationType: 'public' | 'private';
  /** Checkly Private Location slugs (only set when locationType === 'private'). */
  privateLocations: string[];
  /** Why the check was routed to a private location. */
  privateReason?: string;
  /** Primary host/URL the check hits — used for reporting. */
  target?: string;
  /** Pingdom status (e.g. 'up', 'down', 'paused'). */
  status?: string;
  /** Minutes (uptime `resolution` or TMS `interval`). */
  frequencyMinutes: number;
  /** Pingdom response time threshold in ms, when set. */
  responseTimeThresholdMs?: number;
  /** Pingdom sendnotificationwhendown → Checkly retry hint. */
  sendNotificationWhenDown?: number;
  /** Whether the Pingdom check was active. */
  activated: boolean;
  /** Contains any warnings surfaced while normalizing (e.g. field dropped). */
  warnings: string[];
}

export interface NormalizedHttpCheck extends NormalizedCheckBase {
  pingdomType: 'http' | 'httpcustom';
  request: {
    url: string;
    method: 'GET' | 'POST';
    headers: Array<{ key: string; value: string }>;
    body?: string;
    basicAuth?: { username: string; password: string };
  };
  assertions: {
    statusCode?: number;
    shouldContain?: string;
    shouldNotContain?: string;
    maxResponseTimeMs?: number;
  };
  additionalUrls?: string; // httpcustom extra XML target file (unsupported)
}

export interface NormalizedTcpCheck extends NormalizedCheckBase {
  pingdomType: 'tcp';
  hostname: string;
  port: number;
  stringToSend?: string;
  stringToExpect?: string;
}

export interface NormalizedDnsCheck extends NormalizedCheckBase {
  pingdomType: 'dns';
  query: string;
  nameServer: string;
  expectedIp: string;
}

export interface NormalizedUnsupportedCheck extends NormalizedCheckBase {
  pingdomType: 'udp' | 'ping' | 'smtp' | 'pop3' | 'imap';
  reason: string;
  rawType?: Record<string, unknown>;
}

export type NormalizedUptimeCheck =
  | NormalizedHttpCheck
  | NormalizedTcpCheck
  | NormalizedDnsCheck
  | NormalizedUnsupportedCheck;

export interface NormalizedTransactionCheck extends NormalizedCheckBase {
  pingdomType: 'tms';
  tmsType: 'script' | 'recording' | string;
  steps: PingdomTmsStep[];
  metadata?: PingdomTmsCheckDetail['metadata'];
  severity?: string;
}

/** The on-disk shape of each step's output JSON file. */
export interface UptimeExport {
  exportedAt: string;
  totalCount: number;
  checks: PingdomCheckDetail[];
}

export interface TransactionExport {
  exportedAt: string;
  totalCount: number;
  checks: PingdomTmsCheckDetail[];
}

export interface NormalizedUptimeExport {
  generatedAt: string;
  totalCount: number;
  checks: NormalizedUptimeCheck[];
}

export interface NormalizedTransactionExport {
  generatedAt: string;
  totalCount: number;
  checks: NormalizedTransactionCheck[];
}

/** Rows written by step 10 into migration-mapping.csv. */
export interface MigrationMappingRow {
  pingdom_id: string;
  pingdom_name: string;
  pingdom_type: string;
  checkly_logical_id: string;
  checkly_uuid: string;
  checkly_check_type: string;
  pingdom_regions: string;
  checkly_locations: string;
  filename: string;
  status: 'migrated' | 'skipped' | 'warning';
  reason: string;
}
