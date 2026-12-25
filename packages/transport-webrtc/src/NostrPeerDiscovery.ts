import { putBounded, type FipsIdentity, type Logger } from "@fips/core";

import { NostrRelayClient, type NostrEvent, type NostrFilter } from "./NostrRelayClient.js";
import { computeEventId, signEvent, verifyEventSignature } from "./nostrEvent.js";
import { advertExpiryMs } from "./WebRtcTransportSupport.js";

export const FIPS_ADVERT_KIND = 37_195;
export const FIPS_ADVERT_IDENTIFIER = "fips-overlay-v1";
export const FIPS_ADVERT_D_TAG = FIPS_ADVERT_IDENTIFIER;
export const FIPS_DEFAULT_DISCOVERY_APP = "fips-overlay-v1";
export const FIPS_PROTOCOL_VERSION = "1";
export const DEFAULT_FIPS_ADVERT_TTL_MS = 60 * 60 * 1_000;
const RELAY_OPERATION_WARMUP_MS = 1_500;
const MAX_VERIFIED_EVENT_SIGS = 512;
const MAX_ADVERT_CONTENT_BYTES = 8 * 1_024;
const MAX_ADVERT_ENTRIES = 32;
const MAX_ADVERT_CREATED_AT_AHEAD_SECS = 5;
const utf8 = new TextEncoder();

const MAX_ADVERT_TAGS = 64;
const HEX_64_RE = /^[0-9a-f]{64}$/;
const HEX_128_RE = /^[0-9a-f]{128}$/;

export interface FipsAdvertContent {
  identifier: typeof FIPS_ADVERT_IDENTIFIER;
  version: 1;
  endpoints: Array<{ transport: string; addr: string }>;
  stunServers: string[];
}

/** Application-selected event routing/storage; no transport dependency on pubsub. */
export interface NostrDiscoveryProvider {
  publish(event: NostrEvent): Promise<void>;
  subscribe(filter: NostrFilter, onEvent: (event: NostrEvent, source: string) => void): Promise<() => void>;
}

export interface NostrPeerDiscoveryOptions {
  identity: FipsIdentity;
  relays: NostrRelayClient[];
  provider?: NostrDiscoveryProvider;
  discoveryApp?: string;
  advertTtlMs?: number;
  logger?: Logger;
}

/** Public Nostr peer adverts. Private transport negotiation happens over FSP. */
export class NostrPeerDiscovery {
  private readonly provider?: NostrDiscoveryProvider;
  private readonly identity: FipsIdentity;
  private readonly relays: NostrRelayClient[];
  private readonly discoveryApp: string;
  private readonly advertTtlMs: number;
  private readonly logger?: Logger;
  private readonly cleanups: Array<() => void> = [];
  private readonly verifiedEventSigs = new Map<string, string>();
  private lastPublishedCreatedAt = 0;
  private stopped = false;

  constructor(opts: NostrPeerDiscoveryOptions) {
    this.identity = opts.identity;
    this.provider = opts.provider;
    this.relays = opts.relays;
    this.discoveryApp = normalizeDiscoveryApp(opts.discoveryApp);
    this.advertTtlMs = opts.advertTtlMs ?? DEFAULT_FIPS_ADVERT_TTL_MS;
    this.logger = opts.logger;
  }

  stop(): void {
    this.stopped = true;
    this.verifiedEventSigs.clear();
    for (const cleanup of this.cleanups.splice(0)) cleanup();
  }

  async publishAdvert(advert: FipsAdvertContent): Promise<void> {
    if (this.stopped) throw new Error("Peer discovery is stopped");
    const nowSecs = Math.floor(Date.now() / 1_000);
    const createdAt = this.nextAdvertCreatedAt(nowSecs);
    const expiresAt = createdAt + Math.floor(this.advertTtlMs / 1_000);
    const content = JSON.stringify({
      ...advert,
      endpoints: advert.endpoints.slice(0, MAX_ADVERT_ENTRIES),
      stunServers: advert.stunServers.slice(0, MAX_ADVERT_ENTRIES),
    });
    if (!fitsAdvertContent(content)) throw new RangeError("discovery advert exceeds 8 KiB");
    const event = signEvent(this.identity, {
      created_at: createdAt,
      kind: FIPS_ADVERT_KIND,
      tags: [
        ["d", this.discoveryApp],
        ["protocol", this.discoveryApp],
        ["version", FIPS_PROTOCOL_VERSION],
        ["expiration", String(expiresAt)],
      ],
      content,
    });
    if (this.provider) { await this.provider.publish(event); return; }
    const results = await Promise.all(this.relays.map(async (relay) => {
      try {
        await relay.publish(event);
        return true;
      } catch (error) {
        this.logger?.warn("advert publish failed", relay.url, error);
        return false;
      }
    }));
    if (!results.some(Boolean)) throw new Error("no Nostr relay accepted peer advert");
  }

  async subscribeAdverts(
    cb: (event: NostrEvent, advert: FipsAdvertContent, sourceRelayUrl: string) => void,
    extraFilter: { authors?: string[] } = {},
  ): Promise<() => void> {
    if (this.stopped) throw new Error("Peer discovery is stopped");
    const deliver = (event: NostrEvent, source: string): void => {
      if (this.stopped || !isValidAdvertEvent(event)
        || event.kind !== FIPS_ADVERT_KIND
        || tagValue(event, "d") !== this.discoveryApp
        || tagValue(event, "protocol") !== this.discoveryApp
        || (extraFilter.authors && !extraFilter.authors.includes(event.pubkey))) return;
      const version = tagValue(event, "version");
      if (version && version !== FIPS_PROTOCOL_VERSION) return;
      const now = Date.now();
      const expiry = advertExpiryMs(event, this.advertTtlMs, now);
      if (expiry === undefined || expiry <= now) return;
      const advert = parseAdvertContent(event.content);
      if (!advert || !this.verifyCachedEvent(event)) return;
      cb(event, advert, source);
    };
    if (this.provider) {
      const close = await this.provider.subscribe(
        { kinds: [FIPS_ADVERT_KIND], "#d": [this.discoveryApp], ...extraFilter }, deliver);
      if (this.stopped) { close(); return () => {}; }
      this.cleanups.push(close);
      return () => {
        close();
        const index = this.cleanups.indexOf(close);
        if (index >= 0) this.cleanups.splice(index, 1);
      };
    }
    const localCleanups: Array<() => void> = [];
    const operations = this.relays.map(async (relay) => {
      try {
        const cleanup = await relay.subscribe(
          {
            kinds: [FIPS_ADVERT_KIND],
            "#d": [this.discoveryApp],
            ...extraFilter,
          },
          {
            onEvent: (event) => deliver(event, normalizeRelayUrl(relay.url)),
          },
        );
        if (this.stopped) { cleanup(); return false; }
        localCleanups.push(cleanup);
        this.cleanups.push(cleanup);
        return true;
      } catch (error) {
        this.logger?.warn("advert subscription failed", relay.url, error);
        return false;
      }
    });
    await waitForRelayWarmup(operations);
    return () => {
      for (const cleanup of localCleanups) {
        cleanup();
        const index = this.cleanups.indexOf(cleanup);
        if (index >= 0) this.cleanups.splice(index, 1);
      }
    };
  }

  private nextAdvertCreatedAt(nowSecs: number): number {
    const ceiling = nowSecs + MAX_ADVERT_CREATED_AT_AHEAD_SECS;
    const next = this.lastPublishedCreatedAt === 0
      ? nowSecs
      : Math.max(nowSecs, Math.min(this.lastPublishedCreatedAt + 1, ceiling));
    this.lastPublishedCreatedAt = next;
    return next;
  }

  private verifyCachedEvent(event: NostrEvent): boolean {
    if (computeEventId(event) !== event.id) return false;
    if (this.verifiedEventSigs.get(event.id) === event.sig) return true;
    if (!verifyEventSignature(event.sig, event.id, event.pubkey)) return false;
    putBounded(this.verifiedEventSigs, event.id, event.sig, MAX_VERIFIED_EVENT_SIGS);
    return true;
  }
}

async function waitForRelayWarmup(operations: Array<Promise<boolean>>): Promise<void> {
  if (operations.length === 0) return;
  await Promise.race([
    Promise.any(operations.map((operation) => operation.then((ok) => {
      if (!ok) throw new Error("relay operation failed");
      return true;
    }))).catch(() => false),
    Promise.all(operations).catch(() => []),
    new Promise((resolve) => {
      setTimeout(resolve, RELAY_OPERATION_WARMUP_MS);
    }),
  ]);
}

function normalizeRelayUrl(url: string): string {
  const parsed = new URL(url);
  if (parsed.protocol !== "ws:" && parsed.protocol !== "wss:") {
    throw new Error(`unsupported Nostr relay protocol: ${parsed.protocol}`);
  }
  return parsed.toString();
}

function normalizeDiscoveryApp(app: string | undefined): string {
  const normalized = app?.trim();
  return normalized || FIPS_DEFAULT_DISCOVERY_APP;
}

function tagValue(event: NostrEvent, tagName: string): string | undefined {
  return event.tags.find((tag) => tag[0] === tagName)?.[1];
}

function fitsAdvertContent(content: string): boolean {
  return content.length <= MAX_ADVERT_CONTENT_BYTES && utf8.encode(content).length <= MAX_ADVERT_CONTENT_BYTES;
}

function parseAdvertContent(content: string): FipsAdvertContent | undefined {
  let advert: FipsAdvertContent & { signalRelays?: unknown };
  try {
    advert = JSON.parse(content);
  } catch { return undefined; }
  if (!advert || typeof advert !== "object" || Array.isArray(advert)
    || advert.identifier !== FIPS_ADVERT_IDENTIFIER || advert.version !== 1
    || !Array.isArray(advert.endpoints) || advert.endpoints.length > MAX_ADVERT_ENTRIES) return;
  // Native peers can omit relay and STUN hints, or encode them as null.
  for (const hints of [advert.stunServers, advert.signalRelays]) {
    if (hints != null && (!Array.isArray(hints) || hints.length > MAX_ADVERT_ENTRIES)) return;
  }
  return advert;
}

function isValidAdvertEvent(value: unknown): value is NostrEvent {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const event = value as Record<string, unknown>;
  return typeof event.id === "string" && HEX_64_RE.test(event.id)
    && typeof event.pubkey === "string" && HEX_64_RE.test(event.pubkey)
    && typeof event.sig === "string" && HEX_128_RE.test(event.sig)
    && typeof event.content === "string" && fitsAdvertContent(event.content)
    && Number.isSafeInteger(event.created_at)
    && Number.isSafeInteger(event.kind)
    && Array.isArray(event.tags)
    && event.tags.length <= MAX_ADVERT_TAGS
    && boundedAdvertTags(event.tags);
}

function boundedAdvertTags(tags: unknown[]): boolean {
  let remaining = MAX_ADVERT_CONTENT_BYTES;
  for (const tag of tags) {
    if (!Array.isArray(tag) || tag.length > MAX_ADVERT_TAGS) return false;
    for (const item of tag) {
      if (typeof item !== "string" || item.length > remaining) return false;
      remaining -= utf8.encode(item).length + 1;
      if (remaining < 0) return false;
    }
  }
  return true;
}
