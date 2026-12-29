/**
 * CIPHER-CORE — Connection Manager (Bounded Reconnect + Network Coordination)
 *
 * Guarantees:
 * - Bounded exponential backoff with injectable jitter (NO infinite retry loop).
 * - Coordinates with NetworkStateEngine so OS connectivity alone never restores
 *   tunnel trust before backend revalidation succeeds.
 * - Coalesces concurrent reconnect calls.
 */

import { CoreError, CoreErrorCode, Result, err, ok } from '../errors.js';
import { TunnelEngine, TunnelState } from '../tunnel/index.js';
import { NetworkStateEngine } from '../network/index.js';

export interface BackoffConfig {
  readonly baseDelayMs: number;
  readonly maxDelayMs: number;
  readonly maxAttempts: number;
  readonly jitterRatio: number;
}

export const DEFAULT_BACKOFF_CONFIG: BackoffConfig = Object.freeze({
  baseDelayMs: 500,
  maxDelayMs: 30_000,
  maxAttempts: 6,
  jitterRatio: 0.2,
});

export function computeBackoffDelayMs(
  attempt: number,
  config: BackoffConfig = DEFAULT_BACKOFF_CONFIG,
  randomUnit = 0.5
): number {
  if (attempt <= 0) return 0;
  const clampedUnit = Math.max(0, Math.min(1, randomUnit));
  const exp = Math.min(attempt - 1, 16);
  const raw = Math.min(config.maxDelayMs, config.baseDelayMs * 2 ** exp);
  const jitterWindow = raw * Math.max(0, Math.min(0.5, config.jitterRatio));
  const offset = (clampedUnit * 2 - 1) * jitterWindow;
  return Math.max(0, Math.min(config.maxDelayMs, Math.round(raw + offset)));
}

export interface RetryAttemptResult {
  readonly attempt: number;
  readonly delayMs: number;
  readonly succeeded: boolean;
  readonly state: TunnelState;
  readonly errorCode?: CoreErrorCode;
}

export class ConnectionManager {
  private readonly tunnel: TunnelEngine;
  private readonly network: NetworkStateEngine;
  private readonly backoff: BackoffConfig;
  private attemptCount = 0;
  private cancelled = false;
  private deviceSleeping = false;
  private activeRetryPromise: Promise<Result<readonly RetryAttemptResult[]>> | null = null;

  constructor(
    tunnel: TunnelEngine,
    backoff: BackoffConfig = DEFAULT_BACKOFF_CONFIG,
    network: NetworkStateEngine = new NetworkStateEngine()
  ) {
    this.tunnel = tunnel;
    this.backoff = Object.freeze({ ...backoff });
    this.network = network;
  }

  public getNetworkEngine(): NetworkStateEngine {
    return this.network;
  }

  public getAttemptCount(): number {
    return this.attemptCount;
  }

  public cancelRetries(): void {
    this.cancelled = true;
  }

  public onDeviceSleep(): void {
    this.deviceSleeping = true;
  }

  public onDeviceResume(): void {
    this.deviceSleeping = false;
  }

  public isDeviceSleeping(): boolean {
    return this.deviceSleeping;
  }

  public reconnectWithBackoff(options: {
    readonly attemptConnect: (attempt: number) => Promise<Result<TunnelState>>;
    readonly sleep?: (ms: number) => Promise<void>;
    readonly random?: () => number;
  }): Promise<Result<readonly RetryAttemptResult[]>> {
    if (this.activeRetryPromise) {
      return this.activeRetryPromise;
    }

    this.cancelled = false;
    const sleepFn = options.sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms)));
    const randFn = options.random ?? (() => 0.5);

    const run = (async (): Promise<Result<readonly RetryAttemptResult[]>> => {
      const results: RetryAttemptResult[] = [];
      this.attemptCount = 0;

      for (let attempt = 1; attempt <= this.backoff.maxAttempts; attempt += 1) {
        if (this.cancelled) {
          return err(new CoreError(CoreErrorCode.OPERATION_CANCELLED, 'Reconnection cancelled.'));
        }
        if (this.deviceSleeping) {
          return err(
            new CoreError(CoreErrorCode.OPERATION_CANCELLED, 'Reconnection paused while sleeping.')
          );
        }

        this.attemptCount = attempt;
        const delayMs = computeBackoffDelayMs(attempt, this.backoff, randFn());
        if (attempt > 1 && delayMs > 0) {
          await sleepFn(delayMs);
        }

        if (this.cancelled) {
          return err(
            new CoreError(CoreErrorCode.OPERATION_CANCELLED, 'Reconnection cancelled during backoff.')
          );
        }

        const currentState = this.tunnel.getState();
        if (currentState === TunnelState.CONNECTED || currentState === TunnelState.FAILED) {
          this.tunnel.startReconnecting(`Backoff attempt ${attempt}/${this.backoff.maxAttempts}`);
        }

        const outcome = await options.attemptConnect(attempt);
        if (outcome.ok) {
          results.push({ attempt, delayMs, succeeded: true, state: outcome.value });
          return ok(Object.freeze(results));
        }

        results.push({
          attempt,
          delayMs,
          succeeded: false,
          state: this.tunnel.getState(),
          errorCode: outcome.error.code,
        });
      }

      this.tunnel.markFailed(
        CoreErrorCode.RETRY_EXHAUSTED,
        `Reconnection exhausted after ${this.backoff.maxAttempts} bounded attempts.`
      );
      return err(
        new CoreError(
          CoreErrorCode.RETRY_EXHAUSTED,
          `Reconnection exhausted after ${this.backoff.maxAttempts} attempts; fail-closed remains active.`,
          { details: { attempts: results.length } }
        )
      );
    })();

    this.activeRetryPromise = run.finally(() => {
      this.activeRetryPromise = null;
    });

    return this.activeRetryPromise;
  }

  public onNetworkLoss(): Result<TunnelState> {
    const state = this.tunnel.getState();
    if (
      state === TunnelState.CONNECTED ||
      state === TunnelState.HANDSHAKING ||
      state === TunnelState.CONNECTING
    ) {
      return this.tunnel.startReconnecting('Underlying network lost; awaiting recovery & revalidation.');
    }
    return ok(state);
  }
}
