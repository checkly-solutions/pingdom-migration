# Pingdom → Checkly Migration Tool

Automated migration of Pingdom synthetic monitors (Uptime + TMS transaction checks) into
deployment-ready Checkly TypeScript constructs. Modeled after the Datadog → Checkly migrator.

## Quick Start

```bash
npm install
cp .env.example .env     # fill in PINGDOM_API_TOKEN, CHECKLY_API_KEY, etc.
npm run migrate:all      # runs the whole pipeline and writes checkly-migrated/<account>/
```

The pipeline reads `CHECKLY_ACCOUNT_NAME` from `.env` (e.g. `acme`) and writes all output to
`checkly-migrated/<account-name>/` — a self-contained Checkly project directory.

Start with **`checkly-migrated/<account-name>/migration-report.md`**. It lists:

- what was migrated, by check type, split **public vs private**
- Pingdom region → Checkly location mapping
- **private locations** to create in Checkly, and which checks need each one
- what was **not migrated** and why, plus settings that were dropped
- **credentials** copied inline that should become Checkly secrets, with suggested variable names
- which migrator `.env` variables are set or unset
- next steps: private locations, secrets, alert channels, test, deploy, UUID backfill

### Using a saved `/checks` response (curl)

If you already pulled the check list with curl, point the export at it:

```bash
curl -sH "Authorization: Bearer $PINGDOM_API_TOKEN" \
  "https://api.pingdom.com/api/3.1/checks?include_tags=true" > pingdom-checks.json

PINGDOM_CHECKS_FILE=./pingdom-checks.json npm run migrate:all
```

The file replaces the `GET /checks` index call. The export still calls `GET /checks/{id}` for
each check (so `PINGDOM_API_TOKEN` is still required), because the list response omits request
headers, `shouldcontain`, basic auth and `probe_filters`. Tag and ID filters still apply.

## Configuration

### Pingdom Credentials (Required)

```bash
PINGDOM_API_TOKEN=your_pingdom_api_token_here
```

Generate the token in **My Pingdom → Integrations → The Pingdom API**. The migrator only
reads, so `Read access` is enough. Authentication uses HTTP Bearer
(`Authorization: Bearer <token>`); no other mandatory headers are required.

If your API token has access to multiple Pingdom accounts, set
`PINGDOM_ACCOUNT_EMAIL=you@example.com` to pick which account to pull from (this is sent as
the `Account-Email` header, which Pingdom uses to disambiguate multi-account tokens).

Pingdom's public API rate limit is 400 requests per 10 seconds; the client in
`src/shared/pingdom-client.ts` throttles to ~150 ms between calls, which stays well clear of
the limit for typical migrations.

### Checkly Credentials

```bash
CHECKLY_API_KEY=cu_xxx
CHECKLY_ACCOUNT_ID=00000000-0000-0000-0000-000000000000
CHECKLY_ACCOUNT_NAME=acme        # used for the output directory name
```

These are only used by scripts in the **generated** project (variable import, test, deploy,
and UUID backfill). The migration pipeline itself needs only `PINGDOM_API_TOKEN`.

### Optional Settings

```bash
PINGDOM_CHECK_STATUS=true              # deactivate checks that are down/paused in Pingdom
PINGDOM_TAGS_TO_MIGRATE=prod,customer-facing   # OR-filter by Pingdom tag (case-insensitive)
PINGDOM_CHECK_IDS=12345,tms:67890      # only export these check IDs (prefix tms: or uptime:)
PINGDOM_TAGS_EXCLUDE=env:staging,temp:*
PINGDOM_TAGS_EXCLUDE_ALL=true          # drop Pingdom auto-tags (tag type 'a')
PINGDOM_TAGS_REMAP=old_tag->new_tag
CHECKLY_TCP_PROJECT_NAME=acme-tcp      # split TCP monitors into a standalone Checkly project
CHECKLY_DNS_PROJECT_NAME=acme-dns      # same, for DNS monitors
PINGDOM_CHECKS_FILE=./pingdom-checks.json      # use a saved GET /checks response as the check index
PINGDOM_PRIVATE_LOCATION_SLUG=pingdom-internal # private location slug for internal-target checks
PINGDOM_PRIVATE_HOST_PATTERNS=*.corp.acme.com,10.20.*  # extra hosts to force private
```

## Public vs Private Locations

Pingdom only runs checks from its own public probes, so it has no private locations. The
migrator classifies each check by the hosts it hits (HTTP URL, TCP host, DNS query **and**
nameserver, every TMS `go_to` URL). A check is **private** if any of those is:

- an RFC1918 / loopback / link-local / CGNAT IPv4 address, or an IPv6 ULA / link-local address
- `localhost` or a single-label hostname (e.g. `router`, `intranet`)
- on an internal-only suffix: `.local`, `.localdomain`, `.internal`, `.intranet`, `.corp`,
  `.lan`, `.home`, `.home.arpa`, `.private`, `.localhost`
- a match for `PINGDOM_PRIVATE_HOST_PATTERNS`

Private checks go to `__checks__/<type>/private/` (and `tests/browser/private/`), get
`locations: []` plus `privateLocations: ["<PINGDOM_PRIVATE_LOCATION_SLUG>"]`, and join the
private check group. Create that Private Location in Checkly and run the Checkly Agent in the
network before running `npm run test:private` / `deploy:private`. Pingdom's public probes can't
reach internal hosts either, so these checks were probably failing in Pingdom; the report says
which ones.


## What Gets Migrated

Pingdom ships uptime check types plus the TMS (Transaction Monitoring Service) type for scripted / recorded browser flows. Each row is the authoritative mapping to the best-fit Checkly construct.

### Pingdom source types → Checkly constructs

| Pingdom check type | Checkly target | Status | Notes |
|---|---|---|---|
| `http` | **UrlMonitor** when GET with no custom headers / body / basic auth / content assertion, else **ApiCheck** | ✅ Implemented | Routing lives in `src/shared/http-routing.ts`. UrlMonitor is cheaper and lighter — the right primitive for pure URL reachability. Any demand UrlMonitor cannot carry (POST, headers, body, basic auth, `shouldcontain` / `shouldnotcontain`) forces ApiCheck. In both cases: URL, method, response-time threshold, probe region filter → Checkly locations, `verify_certificate` → `skipSSL`, `ipv6` → `ipFamily`. |
| `httpcustom` | **ApiCheck** | ✅ Implemented | Always ApiCheck — `httpcustom` carries additional config beyond bare URL reachability. `additionalurls` (second XML file) is **not** migrated — Checkly `ApiCheck` has no equivalent; a WARNING comment is added. |
| `http` (cert-only shape: HTTPS, bare URL path `/`, no `shouldcontain`, `ssl_down_days_before` set) | **SslMonitor** | ✅ Implemented | Takes precedence over the UrlMonitor / ApiCheck decision. `ssl_down_days_before` → `sslConfig.alertDaysBeforeExpiry` + hard `SslAssertionBuilder.certificate("daysUntilExpiry").greaterThan(N)`. Hostname + port parsed from the URL (default 443). `verify_certificate: false` becomes `sslConfig.skipChainValidation: true` with a comment flagging the contradiction. |
| `tcp` | **TcpMonitor** | ✅ Implemented | Hostname + port, response-time threshold. `stringtosend` / `stringtoexpect` are not supported — Checkly `TcpMonitor` only validates the TCP handshake; a WARNING comment is added. |
| `dns` | **DnsMonitor** | ✅ Implemented | `nameserver` → `nameServer`, `hostname` → `query`, `expectedip` → `DnsAssertionBuilder.textAnswer().contains(...)`. Defaults to `recordType: "A"`. |
| `ping` (ICMP) | **IcmpMonitor** | ✅ Implemented | `detail.hostname` → `request.hostname`; `detail.ipv6: true` → `ipFamily: "IPv6"`. Pingdom's ping has no per-check config beyond the host — frequency, response-time threshold, alerting, tags, maintenance come from the common base like every other type. |
| `udp` | ❌ No Checkly equivalent | Documented | Checkly has no UDP monitor construct. |
| `smtp` / `pop3` / `imap` | ❌ No Checkly equivalent | Documented | Checkly has no mail protocol monitors. |
| TMS `script` | **BrowserCheck** + Playwright spec | ✅ Implemented | Each step is translated to Playwright. Unknown fn values become `// TODO:` blocks with the raw payload for manual review. |
| TMS `recording` | **BrowserCheck** + Playwright spec | ✅ Implemented | Same translator; recorded playback steps usually still land on supported fns. |

### Checkly constructs with no Pingdom equivalent

| Checkly construct | Why not produced |
|---|---|
| `MultiStepCheck` | Pingdom has no multi-step API test type. TMS covers browser flows; those map to BrowserCheck. |
| `TracerouteMonitor` | Pingdom has no traceroute check type. |
| `GrpcMonitor` | Pingdom has no gRPC check type. |
| `HeartbeatMonitor` | Pingdom has no scheduled-job heartbeat type. |
| `PlaywrightCheck` | Checkly-native multi-browser suite construct; no Pingdom source counterpart. |
| `AgenticCheck` | Checkly-native AI-driven monitor; no Pingdom source counterpart. |

### Runtime audit against Checkly's live construct list

Step 01 (`npm run export`) hits Checkly's official docs index (`/docs/llms.txt`) at startup and prints an audit line. If Checkly ships a construct that isn't in this migrator's known set (`src/shared/checkly-types-check.ts`), the exporter prints a `⚠` warning naming the new construct and pointing you here. The migration continues regardless — the audit is a passive signal, never a gate. Update `KNOWN_CHECKLY_TYPES` and `PINGDOM_MIGRATOR_PRODUCES` in that file when you teach a new mapping.

### Other items copied across

| Pingdom | Checkly | Notes |
|---|---|---|
| Pingdom tags       | Checkly tags         | Filterable via `PINGDOM_TAGS_EXCLUDE` / `PINGDOM_TAGS_REMAP`. Pingdom auto-tags (type `a`) can be dropped in one sweep with `PINGDOM_TAGS_EXCLUDE_ALL=true`. |
| Paused checks      | `activated: false`   | Preserves the paused state. |
| `userids`, `teams`, TMS `contact_ids` / `team_ids` | Email / SMS alert channels subscribed per check | One channel per unique Pingdom target (from `/alerting/contacts` and `/alerting/teams`), shared by every check that used it. Targets are filtered by the check's severity (HIGH/LOW). Paused contacts and mobile push targets are skipped. |
| `integrationids` / `integration_ids` | Slack / PagerDuty / Opsgenie / MS Teams / webhook channel per integration | The Pingdom API returns only integration IDs. Integrations described in the integrations file become real channels; the rest become placeholder webhooks (checks stay subscribed) and are listed in the report. See [Integrations](#integrations). |
| `sendnotificationwhendown` | `alertEscalationPolicy` run-based `failedRunThreshold` | Capped at 5. |
| `notifyagainevery` | Reminders (unlimited) | Interval = N × check interval, snapped to 1/2/3/4/5/10/15/30 min. |
| `notifywhenbackup` | Channel `sendRecovery` | Set per channel in Checkly, so a target whose checks disagree is split into two channels. |
| `ssl_down_days_before` | Channel `sslExpiry` + `sslExpiryThreshold` | 1-30 days; split per threshold like `notifywhenbackup`. |
| `verify_certificate: false` | `skipSSL: true` | API checks. |
| `ipv6` | `ipFamily: "IPv6"` | API checks and TCP monitors (DnsMonitor has no option; warned). |
| `custom_message` | Comment in the check file | No Checkly equivalent. |
| TMS `severity_level` | `severity:<level>` tag | Also drives which contact targets are used. |
| `/maintenance` windows | `MaintenanceWindow` constructs | Target checks by their `pingdom_<uptime\|tms>_id:<id>` tag; recurring windows keep their repeat settings. |
| Pingdom's down confirmation | `retryStrategy` single retry, different region | Kept separate from alerting (threshold and reminders). |
| `down` / `unknown` | `activated: false` + tag | Only when `PINGDOM_CHECK_STATUS=true`. See [Failing Test Deactivation](#failing-test-deactivation). |

### Edge cases and limitations

The mapping table above covers every Pingdom source type. These are the per-case limitations within the migrated types:

- **Multi-URL `httpcustom` checks** — Pingdom's `additionalurls` XML aggregation has no
  Checkly equivalent. The primary URL migrates as a plain `ApiCheck`; the extra XML target
  is listed in the warning comment and in the migration report.
- **Pingdom TCP `stringtosend` / `stringtoexpect`** — Checkly `TcpMonitor` doesn't support
  send/expect payloads. The migrated TCP monitor only verifies the handshake and is tagged
  with a WARNING comment.
- **DNS record types other than A** — the generator emits `recordType: "A"` by default.
  Update the `.check.ts` manually for AAAA/MX/TXT/etc.
- **TMS step functions the translator doesn't recognize** — written as a `// TODO:` block
  including the raw `fn` + `args`. These are summarized in `transaction-step-warnings.json`
  and in the final report.
- **Pingdom integration settings** — not exposed by the API; see [Integrations](#integrations).
- **Mobile push notification targets** — Checkly has no push channel; listed as warnings.

## Integrations

Pingdom's API tells you which integration IDs each check alerts, but not what they are.
The migrator keeps every check ↔ integration link either way, and supports both cases:

- **You know the details** (access to the customer's Pingdom UI or alerting tools): describe
  them in `pingdom-integrations.json` and they become real Checkly channels.
- **You don't**: each integration becomes a placeholder webhook, and `migration-report.md`
  lists every ID with the checks that use it and what is still needed, to hand to the customer.

After `npm run convert:api`, `exports/pingdom-integrations.template.json` lists every
integration ID in use, pre-filled with what is known. Fill it in, save it as
`pingdom-integrations.json` (or set `PINGDOM_INTEGRATIONS_FILE`), then re-run
`npm run convert:api && npm run add:defaults && npm run generate:report`.

```json
{
  "99":  { "type": "slack", "name": "Ops Slack", "url": "https://hooks.slack.com/services/...", "channel": "#ops" },
  "100": { "type": "pagerduty", "serviceKey": "...", "account": "acme", "serviceName": "prod" },
  "101": { "type": "opsgenie", "apiKey": "...", "region": "US", "priority": "P2" },
  "102": { "type": "msteams", "url": "https://acme.webhook.office.com/..." },
  "103": { "type": "webhook", "url": "https://example.com/hook", "method": "POST", "headers": { "Authorization": "Bearer ..." } }
}
```

Partial entries are fine (e.g. just `"type": "pagerduty"`); they stay placeholders and the
report names the missing fields. The file holds secrets and is git-ignored.

## Pipeline Scripts

| Script | Description |
|--------|-------------|
| `npm run migrate:all` | Full pipeline end to end. |
| `npm run export`      | Export `/checks` + `/tms/check`, plus `/alerting/contacts`, `/alerting/teams` and `/maintenance`, from Pingdom. |
| `npm run convert:api` | Normalize the raw export payloads and build `exports/alert-plan.json` (alert channels + maintenance windows). |
| `npm run filter-transaction` | Split normalized checks into `http-checks.json`, `tcp-checks.json`, `dns-checks.json`, `unsupported-checks.json`, `transaction-checks.json`. |
| `npm run migrate:api` | Runs `convert:api`, `generate:checkly`, `generate:tcp`, `generate:dns`, `generate:icmp`. |
| `npm run generate:checkly` | `http`/`httpcustom` → `SslMonitor` (cert-only shape), `UrlMonitor` (pure GET reachability), or `ApiCheck` (headers / body / auth / content assertion). |
| `npm run generate:tcp` | `tcp` → `TcpMonitor`. |
| `npm run generate:dns` | `dns` → `DnsMonitor`. |
| `npm run generate:icmp` | `ping` → `IcmpMonitor`. |
| `npm run migrate:transaction` | Runs `generate:transaction-specs` + `generate:transaction-checks`. |
| `npm run generate:transaction-specs` | TMS steps → `tests/browser/public/*.spec.ts`. |
| `npm run generate:transaction-checks` | `BrowserCheck` constructs wrapping each spec. |
| `npm run check:status` | Opt-in deactivation of checks that are `down`/`paused` in Pingdom. |
| `npm run generate:groups` | Emit the `public_locations_group` + `private_locations_group`. |
| `npm run add:defaults`    | Alert channels and maintenance windows (from `alert-plan.json`), checkly.config.ts, project package.json, variable scaffolding, update-mapping.ts, README. |
| `npm run generate:report` | `migration-report.{md,json}` + `migration-mapping.csv`. |

### Deploying the Generated Project

```bash
cd checkly-migrated/<account-name>
cat migration-report.md         # review what migrated / what needs manual attention
# Review default_resources/alertChannels.ts; set the URL of every TODO integration webhook
# Edit variables/secrets.json to fill in any secrets (step 05's basic_auth stays inline).
npm run create-variables        # optional: push env vars to Checkly
npm run test:public             # dry run
npm run deploy:public           # deploy; groups start deactivated as a kill switch
npm run update-mapping          # backfill checkly_uuid in migration-mapping.csv
```

Then go to [Checkly → Groups](https://app.checklyhq.com/checks) and activate
`Pingdom Migrated Public Checks` when you're ready for checks to start running.

## Region Mapping

### Uptime `probe_filters` → Checkly locations

Pingdom surfaces regions via `probe_filters` strings like `region: NA`:

| Pingdom region | Checkly locations |
|---|---|
| `NA`    | us-east-1, us-east-2, us-west-1, us-west-2, ca-central-1 |
| `EU`    | eu-west-1, eu-west-2, eu-west-3, eu-central-1, eu-north-1 |
| `APAC`  | ap-southeast-1, ap-southeast-2, ap-northeast-1, ap-northeast-2, ap-south-1, ap-east-1 |
| `LATAM` | sa-east-1 |
| _(no filter)_ | default set (us-east-2, us-west-1, ca-central-1, eu-west-1, eu-north-1, eu-west-3) |

### TMS `region` → Checkly locations

| Pingdom TMS region | Checkly locations |
|---|---|
| `us-east` | us-east-1 |
| `us-west` | us-west-1 |
| `eu`      | eu-west-1 |
| `au`      | ap-southeast-2 |

## Frequency Mapping

Pingdom `resolution` (uptime, minutes) and TMS `interval` (minutes):

| Minutes | Checkly `Frequency` |
|---|---|
| 1 | `EVERY_1M` |
| 2 | `EVERY_2M` |
| 5 | `EVERY_5M` |
| 10 | `EVERY_10M` |
| 15 | `EVERY_15M` |
| 20 | `EVERY_15M` (Checkly has no 20-minute option) |
| 30 | `EVERY_30M` |
| 60 | `EVERY_1H` |
| 120 | `EVERY_2H` |
| 360 | `EVERY_6H` |
| 720 | `EVERY_12H` |
| 1440 | `EVERY_24H` |

Anything in between is rounded up to the next supported frequency.

## Key Behaviors

### Check activation

- Groups are created with `activated: false` — nothing runs until you enable the group.
- Individual checks preserve Pingdom's status: `paused` → `activated: false`.
- With `PINGDOM_CHECK_STATUS=true`, checks that are `down`, `unconfirmed_down` or `unknown`
  in Pingdom are also forced to `activated: false` and tagged `failingInPingdom`
  (`pausedInPingdom` / `unknownInPingdom`), with an explanatory comment at the top of the file.

### Migration traceability

Every generated check gets a `migration_check_id:<pingdom_id>` tag plus a `source:pingdom`
tag. The `migration_check_id` tag is what `update-mapping` uses to backfill the Checkly UUID
into `migration-mapping.csv` after deploy.

### Pingdom auth headers taken into account

- **Authorization**: `Bearer <token>` — the only mandatory header.
- **Account-Email**: optional, only needed for multi-account tokens.
- **User-Agent**: optional; this migrator sends `pingdom-to-checkly-migrator/2.0` so your
  Pingdom audit log can recognize the client. Pingdom's per-check `requestheaders`'
  `User-Agent` is stripped from the migrated `ApiCheck` (Checkly sets its own).
- Pingdom's HTTP check-level `username`/`password` fields map to `ApiCheck.request.basicAuth`
  (Basic authentication). Any header named `Authorization` inside `requestheaders` is
  preserved verbatim — it's carried over to Checkly as-is.
- TMS `metadata.authentications.httpAuthentications` entries (per-host Basic credentials)
  are compiled into a `page.setExtraHTTPHeaders({ Authorization: 'Basic ...' })` at the
  start of the generated Playwright spec.

## Output Structure

```
checkly-migrated/<account-name>/
├── __checks__/
│   ├── ssl/{public,private}/        # SslMonitor constructs (cert-only http: bare HTTPS URL + ssl_down_days_before)
│   ├── url/{public,private}/        # UrlMonitor constructs (bare GET http checks)
│   ├── api/{public,private}/        # ApiCheck constructs (http with headers/body/auth/assertion, httpcustom)
│   ├── tcp/{public,private}/        # TcpMonitor constructs
│   ├── dns/{public,private}/        # DnsMonitor constructs
│   ├── icmp/{public,private}/       # IcmpMonitor constructs (from Pingdom ping checks)
│   ├── browser/{public,private}/    # BrowserCheck constructs (wraps Playwright specs)
│   ├── groups/{public,private}/     # CheckGroupV2 definitions
│   └── maintenance/{public,private}/ # MaintenanceWindow constructs from Pingdom /maintenance
├── tests/browser/{public,private}/  # Playwright specs translated from TMS
├── default_resources/alertChannels.ts   # one channel per Pingdom notification target
├── variables/
│   ├── env-variables.json
│   ├── secrets.json
│   ├── create-variables.ts
│   └── delete-variables.ts
├── exports/                         # raw + normalized Pingdom data
├── checkly.config.ts
├── checkly.public.config.ts
├── checkly.private.config.ts
├── package.json
├── update-mapping.ts
├── migration-mapping.csv
├── migration-report.md
├── migration-report.json
└── README.md
```

## Security Notes

- Never commit `.env` to version control.
- `checkly-migrated/` is in `.gitignore`.
- Pingdom basic-auth usernames and passwords live inline in the generated `.check.ts` files.
  If you'd rather drive them via secret environment variables, edit the files after
  generation (and add the keys to `variables/secrets.json`).
- Rotate your Pingdom API token after migration.

## License

MIT
