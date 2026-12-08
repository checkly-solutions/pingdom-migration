/**
 * Thin fetch-based Pingdom API client.
 *
 * Pingdom auth:  Bearer token via `Authorization: Bearer <token>`.
 * Multi-account tokens also need an `Account-Email` header to pick the target
 * account (unused by default). Base URL defaults to https://api.pingdom.com/api/3.1.
 *
 * All methods throw on non-2xx responses with a short error including the response body.
 */

export interface PingdomClientOptions {
  token: string;
  baseUrl?: string;
  accountEmail?: string;
  /** Minimum delay between successive requests (ms). Default 150ms to stay well
   * clear of Pingdom's 400 req / 10s rate limit. */
  minDelayMs?: number;
}

export class PingdomClient {
  private readonly baseUrl: string;
  private readonly headers: Record<string, string>;
  private readonly minDelayMs: number;
  private lastRequestAt = 0;

  constructor(opts: PingdomClientOptions) {
    if (!opts.token) throw new Error('PINGDOM_API_TOKEN is required');
    this.baseUrl = (opts.baseUrl || 'https://api.pingdom.com/api/3.1').replace(/\/$/, '');
    this.minDelayMs = opts.minDelayMs ?? 150;
    this.headers = {
      Authorization: `Bearer ${opts.token}`,
      Accept: 'application/json',
      'User-Agent': 'pingdom-to-checkly-migrator/2.0',
    };
    if (opts.accountEmail) {
      this.headers['Account-Email'] = opts.accountEmail;
    }
  }

  private async throttle() {
    const since = Date.now() - this.lastRequestAt;
    if (since < this.minDelayMs) {
      await new Promise((r) => setTimeout(r, this.minDelayMs - since));
    }
    this.lastRequestAt = Date.now();
  }

  async get<T>(path: string, params?: Record<string, string | number | boolean | undefined>): Promise<T> {
    await this.throttle();
    const url = new URL(this.baseUrl + path);
    if (params) {
      for (const [k, v] of Object.entries(params)) {
        if (v === undefined || v === null) continue;
        url.searchParams.set(k, String(v));
      }
    }
    const res = await fetch(url, { headers: this.headers });
    if (!res.ok) {
      const body = await res.text().catch(() => '');
      throw new Error(`Pingdom GET ${path} failed: ${res.status} ${res.statusText} ${body.slice(0, 500)}`);
    }
    return res.json() as Promise<T>;
  }
}

/** Build a client from env vars, erroring early if the required token is missing. */
export function clientFromEnv(): PingdomClient {
  const token = process.env.PINGDOM_API_TOKEN?.trim();
  if (!token || token === 'your_pingdom_api_token_here') {
    console.error('PINGDOM_API_TOKEN is not set. Copy .env.example to .env and fill it in.');
    process.exit(1);
  }
  return new PingdomClient({
    token,
    baseUrl: process.env.PINGDOM_API_BASE_URL?.trim() || undefined,
    accountEmail: process.env.PINGDOM_ACCOUNT_EMAIL?.trim() || undefined,
  });
}
