# `workers-zero-pii-presence`

**Provably zero-cookie, zero-IP, zero-disk-write RAM-only live concurrent visitor counter for Cloudflare Durable Objects, Workers, Hono, and modern browsers.**

Built and used in production by **[AI Bitcoin Tutor](https://aibitcointutor.com/open-source)** — proving you can monitor real-time concurrent traffic across site sections without storing a single cookie, IP address, or persistent identifier.

---

## Provable Privacy Invariants

1. **Volatile Isolate RAM Only:** `EphemeralPresenceRegistry` never writes to SQLite, Durable Object `ctx.storage`, KV, or D1. If an isolate evicts, state disappears cleanly.
2. **Zero PII Read or Stored:** `handlePresenceFetch` never reads `CF-Connecting-IP`, `X-Forwarded-For`, `User-Agent`, or full page URLs—accepting only an in-memory random tab nonce (`generateEphemeralTabNonce()`) and a coarse section enum (`'home' | 'docs' | 'labs'`).
3. **Automatic 95-Second Eviction & Same-Origin Guard:** Inactive tabs vanish automatically after `ttlMs`, cross-site `Sec-Fetch-Site: cross-site` pings are rejected (`403`), and an optional founder self-exclusion cookie check prevents your own tabs from inflating counts.

---

## Quickstart (Cloudflare Durable Object)

```ts
import { DurableObject } from 'cloudflare:workers';
import {
  EphemeralPresenceRegistry,
  handlePresenceFetch,
} from 'workers-zero-pii-presence';

export class LivePresenceDO extends DurableObject {
  private readonly registry = new EphemeralPresenceRegistry({
    sections: ['home', 'docs', 'labs', 'pricing', 'other'] as const,
    defaultSection: 'other',
    ttlMs: 95_000,
  });

  async fetch(request: Request): Promise<Response> {
    return handlePresenceFetch(request, this.registry, {
      excludeOwnerCookieName: 'site_owner',
    });
  }
}
```

---

## Running the Test Suite

```bash
npm test
```

## License

MIT © [AI Bitcoin Tutor](https://aibitcointutor.com)
