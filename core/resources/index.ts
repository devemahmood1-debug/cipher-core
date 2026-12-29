/**
 * AARAG VPN CORE — Resource Management Engine
 *
 * Tracks acquired logical/platform handles (TUN descriptor, sockets, timers,
 * listeners, wakelocks) to guarantee deterministic cleanup on stop, cancel,
 * timeout, or component crash, and detect leaks in tests.
 */

import { CoreError, CoreErrorCode } from '../errors';

export type ResourceKind =
  | 'TUN_INTERFACE'
  | 'PROTOCOL_BACKEND'
  | 'DNS_RESOLVER'
  | 'NETWORK_CALLBACK'
  | 'TIMER'
  | 'KEY_SESSION'
  | 'FOREGROUND_SERVICE';

export interface ResourceHandle {
  readonly id: string;
  readonly kind: ResourceKind;
  readonly label: string;
  readonly acquiredAtMs: number;
  readonly cleanup: () => Promise<void> | void;
}

export interface ResourceSnapshot {
  readonly activeCount: number;
  readonly totalAcquired: number;
  readonly totalReleased: number;
  readonly cleanupFailures: number;
  readonly activeHandles: ReadonlyArray<{
    readonly id: string;
    readonly kind: ResourceKind;
    readonly label: string;
    readonly acquiredAtMs: number;
  }>;
}

export class ResourceManager {
  private readonly active = new Map<string, ResourceHandle>();
  private readonly releasedIds = new Set<string>();
  private nextSeq = 1;
  private totalAcquired = 0;
  private totalReleased = 0;
  private cleanupFailures = 0;
  private readonly maxActiveResources: number;

  constructor(maxActiveResources = 128) {
    this.maxActiveResources = Math.max(1, maxActiveResources);
  }

  public acquire(
    kind: ResourceKind,
    label: string,
    cleanup: () => Promise<void> | void
  ): ResourceHandle {
    if (this.active.size >= this.maxActiveResources) {
      throw new CoreError(
        CoreErrorCode.RESOURCE_LEAK,
        `Resource cap reached (${this.maxActiveResources}); refusing allocation of ${kind}.`
      );
    }

    const id = `res-${this.nextSeq++}-${kind.toLowerCase()}`;
    const handle: ResourceHandle = Object.freeze({
      id,
      kind,
      label,
      acquiredAtMs: Date.now(),
      cleanup,
    });

    this.active.set(id, handle);
    this.totalAcquired += 1;
    return handle;
  }

  public async release(id: string): Promise<boolean> {
    const handle = this.active.get(id);
    if (!handle) {
      // Idempotent release: already released or unknown
      return false;
    }

    this.active.delete(id);
    this.releasedIds.add(id);
    this.totalReleased += 1;

    try {
      await handle.cleanup();
      return true;
    } catch {
      this.cleanupFailures += 1;
      return false;
    }
  }

  public async releaseAll(): Promise<{ released: number; failures: number }> {
    // LIFO order so dependent layers tear down cleanly before underlying TUN/service
    const handles = Array.from(this.active.values()).reverse();
    let released = 0;
    let failures = 0;

    for (const handle of handles) {
      this.active.delete(handle.id);
      this.releasedIds.add(handle.id);
      this.totalReleased += 1;
      try {
        await handle.cleanup();
        released += 1;
      } catch {
        this.cleanupFailures += 1;
        failures += 1;
      }
    }

    return { released, failures };
  }

  public snapshot(): ResourceSnapshot {
    return Object.freeze({
      activeCount: this.active.size,
      totalAcquired: this.totalAcquired,
      totalReleased: this.totalReleased,
      cleanupFailures: this.cleanupFailures,
      activeHandles: Array.from(this.active.values()).map((h) => ({
        id: h.id,
        kind: h.kind,
        label: h.label,
        acquiredAtMs: h.acquiredAtMs,
      })),
    });
  }

  public assertNoLeaks(): void {
    if (this.active.size > 0) {
      const kinds = Array.from(this.active.values()).map((h) => `${h.kind}:${h.label}`);
      throw new CoreError(
        CoreErrorCode.RESOURCE_LEAK,
        `Detected ${this.active.size} unreleased resource(s): ${kinds.join(', ')}`
      );
    }
  }

  public resetCounters(): void {
    if (this.active.size > 0) {
      throw new CoreError(
        CoreErrorCode.RESOURCE_LEAK,
        'Cannot reset counters while active handles remain allocated.'
      );
    }
    this.releasedIds.clear();
    this.totalAcquired = 0;
    this.totalReleased = 0;
    this.cleanupFailures = 0;
  }
}
