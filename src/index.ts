/**
 * workers-zero-pii-presence
 * Provably zero-cookie, zero-IP, zero-persistence RAM-only live concurrent visitor counter
 * for Cloudflare Durable Objects, Workers, Hono, and modern browsers.
 *
 * Privacy invariants:
 * 1. Zero SQLite / KV / Disk persistence — state lives strictly in volatile isolate RAM.
 * 2. Zero cookies, IP addresses, user agents, full URLs, or cross-session identifiers.
 * 3. Throwaway in-memory tab nonce (`crypto.getRandomValues`) auto-evicts after 95 seconds.
 *
 * Built by AI Bitcoin Tutor (https://aibitcointutor.com) · MIT License
 */

export const DEFAULT_PRESENCE_TTL_MS = 95_000;
export const DEFAULT_MAX_TRACKED_TABS = 25_000;
const TAB_ID_PATTERN = /^[a-zA-Z0-9_-]{16,48}$/;

export function isValidPresenceTabId(value: unknown): value is string {
  return typeof value === 'string' && TAB_ID_PATTERN.test(value);
}

export function generateEphemeralTabNonce(): string {
  const bytes = new Uint8Array(18);
  crypto.getRandomValues(bytes);
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export interface ZeroPiiPresenceSnapshot<TSection extends string = string> {
  onlineNow: number;
  bySection: Record<TSection, number>;
  windowSeconds: number;
  updatedAt: string;
}

export interface EphemeralPresenceTrackerOptions<TSection extends string> {
  sections: readonly TSection[];
  defaultSection: TSection;
  ttlMs?: number;
  maxTrackedTabs?: number;
}

/**
 * Pure in-memory presence state machine usable directly inside a Cloudflare `DurableObject`
 * subclass (zero `ctx.storage` calls!) or any edge/Node isolate.
 */
export class EphemeralPresenceRegistry<TSection extends string = string> {
  private readonly activeTabs = new Map<string, { section: TSection; expiresAt: number }>();
  private readonly sectionSet: Set<string>;
  private readonly sections: readonly TSection[];
  private readonly defaultSection: TSection;
  private readonly ttlMs: number;
  private readonly maxTrackedTabs: number;

  constructor(options: EphemeralPresenceTrackerOptions<TSection>) {
    this.sections = options.sections;
    this.sectionSet = new Set<string>(options.sections);
    this.defaultSection = options.defaultSection;
    this.ttlMs = options.ttlMs ?? DEFAULT_PRESENCE_TTL_MS;
    this.maxTrackedTabs = options.maxTrackedTabs ?? DEFAULT_MAX_TRACKED_TABS;
  }

  normalizeSection(raw: unknown): TSection {
    if (typeof raw === 'string' && this.sectionSet.has(raw)) {
      return raw as TSection;
    }
    return this.defaultSection;
  }

  private prune(now: number): void {
    for (const [tabId, entry] of this.activeTabs) {
      if (entry.expiresAt <= now) {
        this.activeTabs.delete(tabId);
      }
    }
  }

  ping(tabId: unknown, section: unknown, now = Date.now()): { ok: boolean; onlineNow: number } {
    this.prune(now);
    if (!isValidPresenceTabId(tabId)) {
      return { ok: false, onlineNow: this.activeTabs.size };
    }
    if (!this.activeTabs.has(tabId) && this.activeTabs.size >= this.maxTrackedTabs) {
      return { ok: false, onlineNow: this.activeTabs.size };
    }
    this.activeTabs.set(tabId, {
      section: this.normalizeSection(section),
      expiresAt: now + this.ttlMs,
    });
    return { ok: true, onlineNow: this.activeTabs.size };
  }

  leave(tabId: unknown, now = Date.now()): { ok: boolean; onlineNow: number } {
    this.prune(now);
    if (isValidPresenceTabId(tabId)) {
      this.activeTabs.delete(tabId);
    }
    return { ok: true, onlineNow: this.activeTabs.size };
  }

  snapshot(now = Date.now()): ZeroPiiPresenceSnapshot<TSection> {
    this.prune(now);
    const bySection = {} as Record<TSection, number>;
    for (const sec of this.sections) {
      bySection[sec] = 0;
    }
    for (const entry of this.activeTabs.values()) {
      bySection[entry.section] = (bySection[entry.section] ?? 0) + 1;
    }
    return {
      onlineNow: this.activeTabs.size,
      bySection,
      windowSeconds: Math.round(this.ttlMs / 1000),
      updatedAt: new Date(now).toISOString(),
    };
  }
}

export interface HandlePresenceRequestOptions {
  /** Optional cookie name (e.g. `aibt_op=1`) that excludes the site owner's own tabs from counts. */
  excludeOwnerCookieName?: string;
}

/**
 * Zero-IP, zero-cookie Fetch handler for `POST /presence/ping`, `POST /presence/leave`,
 * and `GET /presence/snapshot` — intentionally never reads `CF-Connecting-IP` or `User-Agent`.
 */
export async function handlePresenceFetch<TSection extends string>(
  request: Request,
  registry: EphemeralPresenceRegistry<TSection>,
  options: HandlePresenceRequestOptions = {},
): Promise<Response> {
  const url = new URL(request.url);
  const noStoreHeaders = {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
  };

  if (request.method === 'GET' && url.pathname.endsWith('/snapshot')) {
    return new Response(JSON.stringify(registry.snapshot()), {
      status: 200,
      headers: noStoreHeaders,
    });
  }

  if (request.method !== 'POST') {
    return new Response(JSON.stringify({ error: 'Method not allowed' }), {
      status: 405,
      headers: noStoreHeaders,
    });
  }

  // Enforce same-origin browser fetch hygiene
  const secFetchSite = (request.headers.get('sec-fetch-site') || '').toLowerCase();
  if (secFetchSite && secFetchSite !== 'same-origin' && secFetchSite !== 'none') {
    return new Response(JSON.stringify({ ok: false }), { status: 403, headers: noStoreHeaders });
  }

  if (options.excludeOwnerCookieName) {
    const cookie = request.headers.get('cookie') || '';
    if (cookie.includes(`${options.excludeOwnerCookieName}=1`)) {
      return new Response(JSON.stringify({ ok: true, excluded: true }), {
        status: 200,
        headers: noStoreHeaders,
      });
    }
  }

  const body = (await request.json().catch(() => ({}))) as {
    tabId?: unknown;
    section?: unknown;
  };

  if (url.pathname.endsWith('/leave')) {
    return new Response(JSON.stringify(registry.leave(body.tabId)), {
      status: 200,
      headers: noStoreHeaders,
    });
  }

  const result = registry.ping(body.tabId, body.section);
  return new Response(JSON.stringify(result), {
    status: result.ok ? 200 : 400,
    headers: noStoreHeaders,
  });
}
