const MIN_ROUTE_SCORE = 0.05;
const MAX_ROUTE_SCORE = 64;
const MAX_ROUTE_WEIGHT = 512;
const MAX_LEARNED_DESTINATIONS = 4_096;
const PRUNE_INTERVAL_MS = 60_000;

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
export class LearnedRouteTable {
  private readonly routes = new Map<string, LearnedRoute[]>();
  private lastPruneMs = -Infinity;

  learn(
    destination: string,
    nextHop: string,
    nowMs: number,
    ttlSeconds: number,
    maxRoutesPerDestination: number,
    pathMtu?: number,
  ): void {
    if (destination === nextHop || maxRoutesPerDestination === 0) return;
    if (this.routes.size > 0 && (nowMs - this.lastPruneMs >= PRUNE_INTERVAL_MS || nowMs < this.lastPruneMs)) {
      this.pruneExpired(nowMs);
    }
    const expiresAtMs = nowMs + ttlSeconds * 1_000;
    const routes = this.routes.get(destination) ?? [];
    const existing = routes.find((route) => route.nextHop === nextHop);
    if (existing) {
      if (existing.expiresAtMs <= nowMs) existing.primary = false;
      existing.successes += 1;
      existing.failures = 0;
      existing.lastSeenMs = nowMs;
      existing.expiresAtMs = expiresAtMs;
      existing.score = clamp(existing.score + 1, MIN_ROUTE_SCORE, MAX_ROUTE_SCORE);
      existing.weight = routeWeight(existing);
      if (pathMtu !== undefined) {
        existing.pathMtu = pathMtu;
        existing.pathMtuExpiresAtMs = expiresAtMs;
      }
    } else {
      routes.push({
        nextHop,
        lastSeenMs: nowMs,
        expiresAtMs,
        successes: 1,
        failures: 0,
        score: 1,
        primary: false,
        currentWeight: 0,
        weight: 1,
        pathMtu,
        pathMtuExpiresAtMs: pathMtu === undefined ? undefined : expiresAtMs,
      });
    }
    this.sortAndTruncate(routes, maxRoutesPerDestination, nowMs);
    this.routes.delete(destination);
    if (this.routes.size >= MAX_LEARNED_DESTINATIONS) {
      this.pruneExpired(nowMs);
      if (this.routes.size >= MAX_LEARNED_DESTINATIONS) {
        const oldest = this.routes.keys().next().value as string | undefined;
        if (oldest !== undefined) this.routes.delete(oldest);
      }
    }
    this.routes.set(destination, routes);
  }

  hasAlternatives(destination: string): boolean {
    return (this.routes.get(destination)?.length ?? 0) > 1;
  }

  candidates(destination: string): readonly LearnedRoute[] | undefined {
    return this.routes.get(destination);
  }

  get hasAny(): boolean {
    return this.routes.size > 0;
  }

  pathMtu(destination: string, nextHop: string, nowMs: number): number | undefined {
    const route = this.routes.get(destination)?.find((candidate) => candidate.nextHop === nextHop);
    return route && (route.pathMtuExpiresAtMs ?? 0) > nowMs ? route.pathMtu : undefined;
  }

  recordFailure(destination: string, nextHop: string): void {
    const route = this.routes.get(destination)?.find((candidate) => candidate.nextHop === nextHop);
    if (!route) return;
    route.primary = false;
    route.failures += 1;
    route.score = Math.max(route.score * 0.5, MIN_ROUTE_SCORE);
    route.weight = routeWeight(route);
    route.currentWeight = Math.min(route.currentWeight, 0);
  }

  clampPathMtu(
    destination: string,
    nextHop: string,
    mtu: number,
    nowMs: number,
    ttlSeconds: number,
    maxRoutesPerDestination: number,
  ): void {
    const existing = this.routes.get(destination)?.find((candidate) => candidate.nextHop === nextHop);
    if (existing) {
      const expiresAtMs = nowMs + ttlSeconds * 1_000;
      const current = (existing.pathMtuExpiresAtMs ?? 0) > nowMs ? existing.pathMtu : undefined;
      existing.pathMtu = current === undefined ? mtu : Math.min(current, mtu);
      existing.pathMtuExpiresAtMs = expiresAtMs;
      return;
    }
    this.learn(destination, nextHop, nowMs, ttlSeconds, maxRoutesPerDestination, mtu);
    // An MTU error alone cannot qualify a new relay for an automatic trial.
    const hint = this.routes.get(destination)?.find(route => route.nextHop === nextHop);
    if (hint) hint.successes = 0;
  }

  private liveRoutes(destination: string, nowMs: number): LearnedRoute[] | undefined {
    const routes = this.routes.get(destination);
    if (!routes) return undefined;
    if (routes.length > 1) this.retainLive(routes, nowMs);
    if (routes.length > 1 || (routes.length && routes[0].expiresAtMs > nowMs)) return routes;
    this.routes.delete(destination);
    return undefined;
  }

  // Local traffic stays on a usable primary even as reverse traffic changes scores.
  selectPrimaryHop(
    destination: string,
    nowMs: number,
    canSend: (nextHop: string) => boolean,
    advance = true,
  ): string | undefined {
    const routes = this.liveRoutes(destination, nowMs);
    if (!routes) return undefined;
    if (routes.length === 1) {
      const only = routes[0];
      if (only.failures || !only.successes || !canSend(only.nextHop)) return undefined;
      if (advance) only.primary = true;
      return only.nextHop;
    }
    const current = routes.find(route => route.primary);
    if (current && canSend(current.nextHop)) return current.nextHop;
    const backup = routes.find(route =>
      route !== current && route.successes && !route.failures && canSend(route.nextHop),
    );
    if (advance) {
      if (current) current.primary = false;
      if (backup) backup.primary = true;
    }
    return backup?.nextHop;
  }

  // Transit retains the weighted selection used by the Rust router.
  selectNextHop(
    destination: string,
    nowMs: number,
    canSend: (nextHop: string) => boolean,
    advance = true,
  ): string | undefined {
    const routes = this.liveRoutes(destination, nowMs);
    if (!routes) return undefined;
    if (routes.length === 1) return canSend(routes[0].nextHop) ? routes[0].nextHop : undefined;

    let totalWeight = 0;
    let selected: LearnedRoute | undefined;
    let best = -Infinity;
    for (const route of routes) {
      if (!canSend(route.nextHop)) continue;
      const weight = route.weight;
      totalWeight += weight;
      const candidate = route.currentWeight + weight;
      if (advance) route.currentWeight = candidate;
      if (
        !selected
        || candidate > best
        || (candidate === best && compareRoutes(route, selected) < 0)
      ) {
        selected = route;
        best = candidate;
      }
    }
    if (!selected) return undefined;

    if (advance) selected.currentWeight -= totalWeight;
    return selected.nextHop;
  }

  hasHop(destination: string, nextHop: string, nowMs: number): boolean {
    return this.routes.get(destination)?.some(route => route.nextHop === nextHop && route.expiresAtMs > nowMs) ?? false;
  }

  has(destination: string, nowMs = performance.now()): boolean {
    return this.liveRoutes(destination, nowMs) !== undefined;
  }

  clear(): void {
    this.routes.clear();
    this.lastPruneMs = -Infinity;
  }

  private pruneExpired(nowMs: number): void {
    this.lastPruneMs = nowMs;
    for (const [destination, routes] of this.routes) {
      this.retainLive(routes, nowMs);
      if (routes.length === 0) this.routes.delete(destination);
    }
  }

  private retainLive(routes: LearnedRoute[], nowMs: number): void {
    let write = 0;
    for (const route of routes) {
      if (route.expiresAtMs > nowMs) {
        if (routes[write] !== route) routes[write] = route;
        write++;
      }
    }
    if (routes.length !== write) routes.length = write;
  }

  private sortAndTruncate(routes: LearnedRoute[], maximum: number, nowMs: number): void {
    if (routes.length > 1) routes.sort(compareRoutes);
    if (routes.length <= maximum) return;
    // Keep the live primary within the same bounded candidate set.
    const primary = routes.find(route => route.primary && route.expiresAtMs > nowMs);
    routes.length = maximum;
    if (primary && !routes.includes(primary)) routes[maximum - 1] = primary;
  }
}

function routeWeight(route: LearnedRoute): number {
  return clamp(
    Math.pow(clamp(route.score, MIN_ROUTE_SCORE, MAX_ROUTE_SCORE), 1.5),
    MIN_ROUTE_SCORE,
    MAX_ROUTE_WEIGHT,
  );
}

function compareRoutes(left: LearnedRoute, right: LearnedRoute): number {
  if (left.score !== right.score) return right.score - left.score;
  if (left.lastSeenMs !== right.lastSeenMs) return right.lastSeenMs - left.lastSeenMs;
  return left.nextHop.localeCompare(right.nextHop);
}

function clamp(value: number, minimum: number, maximum: number): number {
  return Math.min(maximum, Math.max(minimum, value));
}
