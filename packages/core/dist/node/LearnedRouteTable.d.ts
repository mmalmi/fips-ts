interface LearnedRoute {
    nextHop: string;
    lastSeenMs: number;
    expiresAtMs: number;
    successes: number;
    failures: number;
    score: number;
    primary: boolean;
    currentWeight: number;
    weight: number;
    pathMtu?: number;
    pathMtuExpiresAtMs?: number;
}
/**
 * TypeScript port of Rust fips-core's reply-learned route table.
 *
 * Route reinforcement, expiry, truncation, and smooth weighted round-robin
 * intentionally follow `crates/fips-core/src/proto/routing.rs`.
 */
export declare class LearnedRouteTable {
    private readonly routes;
    private lastPruneMs;
    learn(destination: string, nextHop: string, nowMs: number, ttlSeconds: number, maxRoutesPerDestination: number, pathMtu?: number): void;
    hasAlternatives(destination: string): boolean;
    candidates(destination: string): readonly LearnedRoute[] | undefined;
    get hasAny(): boolean;
    pathMtu(destination: string, nextHop: string, nowMs: number): number | undefined;
    recordFailure(destination: string, nextHop: string): void;
    clampPathMtu(destination: string, nextHop: string, mtu: number, nowMs: number, ttlSeconds: number, maxRoutesPerDestination: number): void;
    private liveRoutes;
    selectPrimaryHop(destination: string, nowMs: number, canSend: (nextHop: string) => boolean, advance?: boolean): string | undefined;
    selectNextHop(destination: string, nowMs: number, canSend: (nextHop: string) => boolean, advance?: boolean): string | undefined;
    hasHop(destination: string, nextHop: string, nowMs: number): boolean;
    has(destination: string, nowMs?: number): boolean;
    clear(): void;
    private pruneExpired;
    private retainLive;
    private sortAndTruncate;
}
export {};
