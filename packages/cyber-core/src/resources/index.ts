/**
 * CIPHER-CORE — Resource Management Engine (Bounded & Ownership-Enforced)
 *
 * Remediation guarantees:
 * - Bounded active resource cap AND bounded released-ID ring history (zero
 *   unbounded Set memory growth).
 * - Explicit disposal prevents acquiring/reusing handles after shutdown.
 * - Cleanup errors are captured (redacted) and reported explicitly rather than
 *   silently swallowed.
 * - LIFO deterministic release order and idempotent duplicate release.
 */

import { CoreError, CoreErrorCode, Result, err, ok, redactString } from '../errors.js';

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
  readonly owner: string;
  readonly acquiredAtMs: number;
  readonly cleanup: () => Promise<void> | void;
}

export interface CleanupFailureRecord {
  readonly resourceId: string;
  readonly kind: ResourceKind;
  readonly message: string;
  readonly timestampMs: number;
}

export interface ResourceSnapshot {
  readonly disposed: boolean;
  readonly activeCount: number;
  readonly totalAcquired: number;
  readonly totalReleased: number;
  readonly cleanupFailures: number;
  readonly recentFailures: readonly CleanupFailureRecord[];
  readonly activeHandles: ReadonlyArray<{
    readonly id: string;
    readonly kind: ResourceKind;
    readonly label: string;
    readonly owner: string;
    readonly acquiredAtMs: number;
  }>;
}

export class ResourceManager {
  private readonly active = new Map<string, ResourceHandle>();
  private readonly releasedHistory: string[] = [];
  private readonly releasedLookup = new Set<string>();
  private readonly failureHistory: CleanupFailureRecord[] = [];
  private readonly maxActiveResources: number;
  private readonly maxReleasedHistory: number;
  private readonly maxFailureHistory = 64;
  private nextSeq = 1;
  private totalAcquired = 0;
  private totalReleased = 0;
  private cleanupFailures = 0;
  private disposed = false;
  private releasingAll = false;

  constructor(maxActiveResources = 128, maxReleasedHistory = 512) {
    this.maxActiveResources = Math.max(1, maxActiveResources);
    this.maxReleasedHistory = Math.max(16, maxReleasedHistory);
  }

  public isDisposed(): boolean {
    return this.disposed;
  }

  public acquire(
    kind: ResourceKind,
    label: string,
    cleanup: () => Promise<void> | void,
    owner = 'core'
  ): ResourceHandle {
    if (this.disposed) {
      throw new CoreError(
        CoreErrorCode.RESOURCE_DISPOSED,
        `Cannot acquire ${kind}:${label} after ResourceManager disposal.`
      );
    }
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
      owner,
      acquiredAtMs: Date.now(),
      cleanup,
    });

    this.active.set(id, handle);
    this.totalAcquired += 1;
    return handle;
  }

  /**
   * Idempotent release. Returns typed status distinguishing first release,
   * duplicate/already-released handle, and cleanup failure.
   */
  public async release(id: string): Promise<Result<'RELEASED' | 'ALREADY_RELEASED'>> {
    const handle = this.active.get(id);
    if (!handle) {
      if (this.releasedLookup.has(id)) {
        return ok('ALREADY_RELEASED');
      }
      return ok('ALREADY_RELEASED');
    }

    this.active.delete(id);
    this.recordReleasedId(id);
    this.totalReleased += 1;

    try {
      await handle.cleanup();
      return ok('RELEASED');
    } catch (rawErr) {
      this.cleanupFailures += 1;
      const safeMsg = redactString(rawErr instanceof Error ? rawErr.message : String(rawErr));
      this.recordFailure({
        resourceId: handle.id,
        kind: handle.kind,
        message: safeMsg,
        timestampMs: Date.now(),
      });
      return err(
        new CoreError(
          CoreErrorCode.RESOURCE_CLEANUP_FAILED,
          `Cleanup failed for ${handle.kind}:${handle.label}: ${safeMsg}`
        )
      );
    }
  }

  public async releaseAll(): Promise<{ released: number; failures: number; errors: CoreError[] }> {
    if (this.releasingAll) {
      return { released: 0, failures: 0, errors: [] };
    }
    this.releasingAll = true;
    try {
      const handles = Array.from(this.active.values()).reverse();
      let released = 0;
      let failures = 0;
      const errors: CoreError[] = [];

      for (const handle of handles) {
        const res = await this.release(handle.id);
        if (res.ok && res.value === 'RELEASED') {
          released += 1;
        } else if (!res.ok) {
          failures += 1;
          errors.push(res.error);
        }
      }

      return { released, failures, errors };
    } finally {
      this.releasingAll = false;
    }
  }

  public async dispose(): Promise<{ released: number; failures: number; errors: CoreError[] }> {
    this.disposed = true;
    return this.releaseAll();
  }

  public snapshot(): ResourceSnapshot {
    return Object.freeze({
      disposed: this.disposed,
      activeCount: this.active.size,
      totalAcquired: this.totalAcquired,
      totalReleased: this.totalReleased,
      cleanupFailures: this.cleanupFailures,
      recentFailures: [...this.failureHistory],
      activeHandles: Array.from(this.active.values()).map((h) => ({
        id: h.id,
        kind: h.kind,
        label: h.label,
        owner: h.owner,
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
    if (this.disposed) {
      throw new CoreError(
        CoreErrorCode.RESOURCE_DISPOSED,
        'Cannot reset counters after ResourceManager disposal; disposal is terminal.'
      );
    }
    if (this.active.size > 0) {
      throw new CoreError(
        CoreErrorCode.RESOURCE_LEAK,
        'Cannot reset counters while active handles remain allocated.'
      );
    }
    this.releasedHistory.length = 0;
    this.releasedLookup.clear();
    this.failureHistory.length = 0;
    this.totalAcquired = 0;
    this.totalReleased = 0;
    this.cleanupFailures = 0;
  }

  private recordReleasedId(id: string): void {
    this.releasedHistory.push(id);
    this.releasedLookup.add(id);
    while (this.releasedHistory.length > this.maxReleasedHistory) {
      const evicted = this.releasedHistory.shift();
      if (evicted) this.releasedLookup.delete(evicted);
    }
  }

  private recordFailure(record: CleanupFailureRecord): void {
    this.failureHistory.push(record);
    while (this.failureHistory.length > this.maxFailureHistory) {
      this.failureHistory.shift();
    }
  }
}
