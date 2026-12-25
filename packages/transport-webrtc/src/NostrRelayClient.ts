/**
 * Minimal Nostr relay WebSocket client for FIPS peerfinding and datagrams:
 *   - publish an EVENT
 *   - REQ a single filter with a callback for matched events
 *   - close subscriptions / disconnect
 *
 * Avoids any framework. Works in browser and Node (where the consumer
 * supplies a WebSocket-like constructor).
 */

export type WebSocketCtor = typeof WebSocket;

const textDecoder = new TextDecoder();

export interface NostrEvent {
  id: string;
  pubkey: string;
  created_at: number;
  kind: number;
  tags: string[][];
  content: string;
  sig: string;
}

export interface NostrFilter {
  authors?: string[];
  kinds?: number[];
  since?: number;
  until?: number;
  limit?: number;
  "#p"?: string[];
  "#d"?: string[];
  [key: string]: unknown;
}

export interface NostrRelayClientOptions {
  url: string;
  webSocket?: WebSocketCtor;
  connectTimeoutMs?: number;
  publishAckTimeoutMs?: number;
  closedReopenInitialMs?: number;
  closedReopenMaxMs?: number;
  onClose?: () => void;
  logger?: { debug: (...a: unknown[]) => void; warn: (...a: unknown[]) => void };
}

type SubCallbacks = {
  onEvent: (ev: NostrEvent) => void;
  onEose?: () => void;
};

type ActiveSubscription = SubCallbacks & {
  request: string;
  reopenTimer?: ReturnType<typeof setTimeout>;
  reopenBackoffMs: number;
  openedAtMs: number;
};

const DEFAULT_CLOSED_REOPEN_INITIAL_MS = 2_000;
const DEFAULT_CLOSED_REOPEN_MAX_MS = 60_000;
const CLOSED_REOPEN_RESET_MS = 60_000;
const MAX_CLOSED_REASON_CHARS = 128;

type PendingPublish = {
  promise: Promise<void>;
  resolve: () => void;
  reject: (error: Error) => void;
  timer: ReturnType<typeof setTimeout>;
};

export class NostrRelayClient {
  readonly url: string;
  private ws?: WebSocket;
  private readyPromise?: Promise<void>;
  private readonly subs = new Map<string, ActiveSubscription>();
  private readonly pendingPublishes = new Map<string, PendingPublish>();
  private readonly WS: WebSocketCtor;
  private readonly connectTimeoutMs: number;
  private readonly publishAckTimeoutMs: number;
  private readonly closedReopenInitialMs: number;
  private readonly closedReopenMaxMs: number;
  private closed = false;
  private subCounter = 0;
  private readonly logger: NostrRelayClientOptions["logger"];

  constructor(opts: NostrRelayClientOptions) {
    this.url = opts.url;
    this.WS = opts.webSocket ?? (globalThis as { WebSocket: WebSocketCtor }).WebSocket;
    if (!this.WS) throw new Error("no WebSocket constructor available");
    this.connectTimeoutMs = opts.connectTimeoutMs ?? 8_000;
    this.publishAckTimeoutMs = opts.publishAckTimeoutMs ?? 2_500;
    this.closedReopenInitialMs = opts.closedReopenInitialMs ?? DEFAULT_CLOSED_REOPEN_INITIAL_MS;
    this.closedReopenMaxMs = opts.closedReopenMaxMs ?? DEFAULT_CLOSED_REOPEN_MAX_MS;
    this.logger = opts.logger;
  }

  isConnected(): boolean {
    return this.ws?.readyState === this.WS.OPEN;
  }

  connect(): Promise<void> {
    if (this.ws?.readyState === this.WS.OPEN) {
      return Promise.resolve();
    }
    if (this.readyPromise) return this.readyPromise;
    this.closed = false;
    const ready = new Promise<void>((resolve, reject) => {
      let settled = false;
      let ws: WebSocket | null = null;
      const finish = (fn: () => void): void => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        fn();
      };
      const fail = (message: string): void => {
        finish(() => {
          try {
            ws?.close();
          } catch {
            /* ignore */
          }
          if (this.ws === ws) {
            this.ws = undefined;
          }
          this.readyPromise = undefined;
          reject(new Error(message));
        });
      };
      const timer = setTimeout(() => {
        this.logger?.warn("relay connect timeout", this.url);
        fail("relay connect timeout");
      }, this.connectTimeoutMs);
      try {
        ws = new this.WS(this.url);
        this.ws = ws;
        ws.binaryType = "arraybuffer";
        ws.addEventListener("open", () => {
          this.logger?.debug("relay open", this.url);
          try {
            const now = Date.now();
            for (const sub of this.subs.values()) {
              if (sub.reopenTimer) {
                clearTimeout(sub.reopenTimer);
                sub.reopenTimer = undefined;
              }
              sub.openedAtMs = now;
              ws!.send(sub.request);
            }
          } catch (err) {
            this.logger?.warn("relay subscription replay failed", this.url, err);
            fail("relay subscription replay failed");
            return;
          }
          finish(resolve);
        });
        ws.addEventListener("error", (e) => {
          this.logger?.warn("relay error", this.url, e);
          if (!this.closed) fail("relay connect error");
        });
        ws.addEventListener("close", () => {
          const wasConnecting = !settled;
          if (this.ws === ws) {
            this.ws = undefined;
          }
          this.readyPromise = undefined;
          this.logger?.debug("relay closed", this.url);
          this.rejectPendingPublishes(new Error("relay closed before publish OK"));
          if (wasConnecting) fail("relay closed before open");
        });
        ws.addEventListener("message", (m) => {
          if (this.ws === ws) this.onMessage(m);
        });
      } catch (err) {
        this.logger?.warn("relay constructor failed", this.url, err);
        fail("relay connect error");
      }
    });
    this.readyPromise = ready;
    void ready.catch(() => {
      if (this.readyPromise === ready) this.readyPromise = undefined;
    });
    return ready;
  }

  async publish(event: NostrEvent): Promise<void> {
    await this.connect();
    const existing = this.pendingPublishes.get(event.id);
    if (existing) return existing.promise;
    let resolve!: () => void;
    let reject!: (error: Error) => void;
    const promise = new Promise<void>((done, fail) => { resolve = done; reject = fail; });
    const timer = setTimeout(() => {
      this.pendingPublishes.delete(event.id);
      reject(new Error("relay publish OK timeout"));
    }, this.publishAckTimeoutMs);
    this.pendingPublishes.set(event.id, { promise, resolve, reject, timer });
    try {
      this.ws!.send(JSON.stringify(["EVENT", event]));
    } catch (error) {
      this.clearPendingPublish(event.id);
      reject(error instanceof Error ? error : new Error(String(error)));
    }
    return promise;
  }

  async subscribe(
    filter: NostrFilter,
    cb: SubCallbacks,
  ): Promise<() => void> {
    const subId = `s${++this.subCounter}`;
    const request = JSON.stringify(["REQ", subId, filter]);
    const wasConnected = this.isConnected();
    this.subs.set(subId, {
      ...cb,
      request,
      reopenBackoffMs: this.closedReopenInitialMs,
      openedAtMs: Date.now(),
    });
    await this.connect();
    if (wasConnected) this.ws!.send(request);
    return () => {
      const sub = this.subs.get(subId);
      if (!sub) return;
      if (sub.reopenTimer) {
        clearTimeout(sub.reopenTimer);
        sub.reopenTimer = undefined;
      }
      this.subs.delete(subId);
      try {
        this.ws?.send(JSON.stringify(["CLOSE", subId]));
      } catch {
        /* ignore */
      }
    };
  }

  close(): void {
    this.closed = true;
    for (const sub of this.subs.values()) {
      if (sub.reopenTimer) {
        clearTimeout(sub.reopenTimer);
        sub.reopenTimer = undefined;
      }
    }
    this.subs.clear();
    this.rejectPendingPublishes(new Error("relay closed"));
    try {
      this.ws?.close();
    } catch {
      /* ignore */
    }
  }

  private onMessage(m: MessageEvent): void {
    let arr: unknown;
    try {
      arr = JSON.parse(typeof m.data === "string" ? m.data : textDecoder.decode(m.data as ArrayBuffer));
    } catch {
      return;
    }
    if (!Array.isArray(arr) || arr.length < 2) return;
    const tag = arr[0];
    if (tag === "EVENT" && typeof arr[1] === "string") {
      const sub = this.subs.get(arr[1] as string);
      if (sub && isNostrEventObject(arr[2])) sub.onEvent(arr[2]);
    } else if (tag === "EOSE" && typeof arr[1] === "string") {
      const sub = this.subs.get(arr[1] as string);
      sub?.onEose?.();
    } else if (tag === "CLOSED" && typeof arr[1] === "string") {
      this.onSubscriptionClosed(arr[1], typeof arr[2] === "string" ? arr[2] : "");
    } else if (tag === "OK") {
      this.onPublishOk(arr);
    } else if (tag === "NOTICE") {
      this.logger?.warn("relay notice", arr[1]);
    }
  }

  private onSubscriptionClosed(subId: string, reason: string): void {
    const sub = this.subs.get(subId);
    if (!sub || this.closed || sub.reopenTimer) return;
    const now = Date.now();
    if (now - sub.openedAtMs >= CLOSED_REOPEN_RESET_MS) {
      sub.reopenBackoffMs = this.closedReopenInitialMs;
    }
    const delayMs = sub.reopenBackoffMs;
    sub.reopenBackoffMs = Math.min(delayMs * 2, this.closedReopenMaxMs);
    this.logger?.warn(
      "relay closed subscription; scheduling reopen",
      this.url,
      subId,
      delayMs,
      sanitizeClosedReason(reason),
    );
    sub.reopenTimer = setTimeout(() => {
      sub.reopenTimer = undefined;
      if (this.closed || this.subs.get(subId) !== sub) return;
      if (!this.isConnected()) return;
      sub.openedAtMs = Date.now();
      try {
        this.ws!.send(sub.request);
      } catch (err) {
        this.logger?.warn("relay subscription reopen failed", this.url, subId, err);
      }
    }, delayMs);
  }

  private onPublishOk(arr: unknown[]): void {
    const eventId = arr[1];
    if (typeof eventId !== "string") return;
    const pending = this.pendingPublishes.get(eventId);
    if (!pending) return;
    this.pendingPublishes.delete(eventId);
    clearTimeout(pending.timer);
    const accepted = arr[2] === true;
    if (accepted) {
      pending.resolve();
      return;
    }
    const message = typeof arr[3] === "string" && arr[3].trim()
      ? arr[3]
      : "relay rejected event";
    pending.reject(new Error(message));
  }

  private clearPendingPublish(eventId: string): void {
    const pending = this.pendingPublishes.get(eventId);
    if (!pending) return;
    this.pendingPublishes.delete(eventId);
    clearTimeout(pending.timer);
  }

  private rejectPendingPublishes(error: Error): void {
    for (const [eventId, pending] of this.pendingPublishes) {
      this.pendingPublishes.delete(eventId);
      clearTimeout(pending.timer);
      pending.reject(error);
    }
  }
}

function sanitizeClosedReason(reason: string): string {
  let out = "";
  for (const ch of reason.slice(0, MAX_CLOSED_REASON_CHARS)) {
    const code = ch.charCodeAt(0);
    out += code < 0x20 || code === 0x7f ? `\\x${code.toString(16).padStart(2, "0")}` : ch;
  }
  return out;
}

function isNostrEventObject(value: unknown): value is NostrEvent {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const ev = value as Record<string, unknown>;
  return typeof ev.id === "string"
    && typeof ev.pubkey === "string"
    && typeof ev.sig === "string"
    && typeof ev.content === "string"
    && Number.isSafeInteger(ev.created_at)
    && Number.isSafeInteger(ev.kind)
    && Array.isArray(ev.tags)
    && ev.tags.every((tag) => Array.isArray(tag) && tag.every((item) => typeof item === "string"));
}
