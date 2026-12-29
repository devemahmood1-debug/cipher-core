/**
 * AARAG VPN CORE — Tunnel Engine (Formal Finite State Machine)
 *
 * States:
 *   DISCONNECTED -> INITIALIZING -> CONNECTING -> CONNECTED
 *   CONNECTED -> DEGRADED | STOPPING | FAILED
 *   DEGRADED -> RECONNECTING | CONNECTED | STOPPING | FAILED
 *   RECONNECTING -> CONNECTING | CONNECTED | STOPPING | FAILED
 *   INITIALIZING -> CONNECTING | STOPPING | FAILED
 *   CONNECTING -> CONNECTED | DEGRADED | RECONNECTING | STOPPING | FAILED
 *   STOPPING -> DISCONNECTED | FAILED
 *   FAILED -> INITIALIZING | RECONNECTING | STOPPING | DISCONNECTED
 *
 * Guarantees:
 * - Strictly validated transition matrix (all illegal transitions rejected)
 * - Idempotent connect / disconnect operations
 * - Serialized operation queue (prevents concurrent state corruption)
 * - Cancellation safety via AbortController during INIT/CONNECT/RECONNECT
 * - Deterministic timeout enforcement and resource cleanup on failure
 */

import { CoreError, CoreErrorCode, Result, err, ok } from '../errors';
import { DiagnosticsEngine } from '../diagnostics';
import { ResourceManager } from '../resources';

export enum TunnelState {
  DISCONNECTED = 'DISCONNECTED',
  INITIALIZING = 'INITIALIZING',
  CONNECTING = 'CONNECTING',
  CONNECTED = 'CONNECTED',
  DEGRADED = 'DEGRADED',
  RECONNECTING = 'RECONNECTING',
  STOPPING = 'STOPPING',
  FAILED = 'FAILED',
}

export const ALL_TUNNEL_STATES: readonly TunnelState[] = Object.freeze([
  TunnelState.DISCONNECTED,
  TunnelState.INITIALIZING,
  TunnelState.CONNECTING,
  TunnelState.CONNECTED,
  TunnelState.DEGRADED,
  TunnelState.RECONNECTING,
  TunnelState.STOPPING,
  TunnelState.FAILED,
]);

export const LEGAL_TRANSITIONS: Readonly<Record<TunnelState, readonly TunnelState[]>> =
  Object.freeze({
    [TunnelState.DISCONNECTED]: Object.freeze([TunnelState.INITIALIZING]),
    [TunnelState.INITIALIZING]: Object.freeze([
      TunnelState.CONNECTING,
      TunnelState.STOPPING,
      TunnelState.FAILED,
    ]),
    [TunnelState.CONNECTING]: Object.freeze([
      TunnelState.CONNECTED,
      TunnelState.DEGRADED,
      TunnelState.RECONNECTING,
      TunnelState.STOPPING,
      TunnelState.FAILED,
    ]),
    [TunnelState.CONNECTED]: Object.freeze([
      TunnelState.DEGRADED,
      TunnelState.STOPPING,
      TunnelState.FAILED,
    ]),
    [TunnelState.DEGRADED]: Object.freeze([
      TunnelState.CONNECTED,
      TunnelState.RECONNECTING,
      TunnelState.STOPPING,
      TunnelState.FAILED,
    ]),
    [TunnelState.RECONNECTING]: Object.freeze([
      TunnelState.CONNECTING,
      TunnelState.CONNECTED,
      TunnelState.STOPPING,
      TunnelState.FAILED,
    ]),
    [TunnelState.STOPPING]: Object.freeze([
      TunnelState.DISCONNECTED,
      TunnelState.FAILED,
    ]),
    [TunnelState.FAILED]: Object.freeze([
      TunnelState.INITIALIZING,
      TunnelState.RECONNECTING,
      TunnelState.STOPPING,
      TunnelState.DISCONNECTED,
    ]),
  });

export interface TransitionRecord {
  readonly seq: number;
  readonly from: TunnelState;
  readonly to: TunnelState;
  readonly reason: string;
  readonly timestampMs: number;
  readonly outcome: 'APPLIED' | 'REJECTED' | 'IDEMPOTENT';
}

export interface TunnelLifecycleHooks {
  readonly onInitialize?: (signal: AbortSignal) => Promise<void>;
  readonly onConnect?: (signal: AbortSignal) => Promise<void>;
  readonly onStop?: () => Promise<void>;
}

export interface TunnelEngineOptions {
  readonly diagnostics?: DiagnosticsEngine;
  readonly resources?: ResourceManager;
  readonly connectTimeoutMs?: number;
  readonly maxHistory?: number;
}

export class TunnelEngine {
  private currentState: TunnelState = TunnelState.DISCONNECTED;
  private readonly diagnostics: DiagnosticsEngine;
  private readonly resources: ResourceManager;
  private readonly connectTimeoutMs: number;
  private readonly maxHistory: number;
  private readonly history: TransitionRecord[] = [];
  private readonly listeners = new Set<(state: TunnelState, record: TransitionRecord) => void>();
  private activeAbortController: AbortController | null = null;
  private inFlightChain: Promise<unknown> = Promise.resolve();
  private inFlightCount = 0;
  private epoch = 0;
  private lastDisconnectEpoch = 0;
  private seq = 1;
  private lastErrorCode: CoreErrorCode | null = null;
  private lastErrorMessage: string | null = null;

  constructor(options?: TunnelEngineOptions) {
    this.diagnostics = options?.diagnostics ?? new DiagnosticsEngine();
    this.resources = options?.resources ?? new ResourceManager();
    this.connectTimeoutMs = options?.connectTimeoutMs ?? 5_000;
    this.maxHistory = options?.maxHistory ?? 200;
  }

  public getState(): TunnelState {
    return this.currentState;
  }

  public getLastError(): { code: CoreErrorCode; message: string } | null {
    if (!this.lastErrorCode || !this.lastErrorMessage) {
      return null;
    }
    return { code: this.lastErrorCode, message: this.lastErrorMessage };
  }

  public getHistory(): readonly TransitionRecord[] {
    return [...this.history];
  }

  public subscribe(listener: (state: TunnelState, record: TransitionRecord) => void): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  public canTransition(from: TunnelState, to: TunnelState): boolean {
    return LEGAL_TRANSITIONS[from].includes(to);
  }

  public getAllowedNextStates(): readonly TunnelState[] {
    return LEGAL_TRANSITIONS[this.currentState];
  }

  /**
   * Direct, strictly validated FSM transition. Rejects illegal jumps and records
   * every applied or rejected attempt in the audit history.
   */
  public transition(to: TunnelState, reason: string): Result<TunnelState> {
    const from = this.currentState;
    if (!this.canTransition(from, to)) {
      const record = this.recordTransition(from, to, reason, 'REJECTED');
      this.diagnostics.log(
        'SECURITY',
        'TunnelEngine',
        `Rejected illegal transition ${from} -> ${to}`,
        { reason, seq: record.seq }
      );
      return err(
        new CoreError(
          CoreErrorCode.INVALID_STATE_TRANSITION,
          `Illegal tunnel state transition from ${from} to ${to}.`,
          { details: { from, to, reason } }
        )
      );
    }

    this.currentState = to;
    if (to === TunnelState.CONNECTED || to === TunnelState.DISCONNECTED) {
      this.lastErrorCode = null;
      this.lastErrorMessage = null;
    }

    const record = this.recordTransition(from, to, reason, 'APPLIED');
    this.diagnostics.log('INFO', 'TunnelEngine', `State transition ${from} -> ${to}`, {
      reason,
      seq: record.seq,
    });
    for (const listener of this.listeners) {
      listener(to, record);
    }
    return ok(to);
  }

  /**
   * High-level connect flow with idempotency, cancellation safety, timeout,
   * resource tracking, and serialized concurrency protection.
   */
  public connect(hooks?: TunnelLifecycleHooks, timeoutMs?: number): Promise<Result<TunnelState>> {
    // Idempotent fast path ONLY when no operations are queued or active
    if (this.inFlightCount === 0 && this.currentState === TunnelState.CONNECTED) {
      this.recordTransition(
        TunnelState.CONNECTED,
        TunnelState.CONNECTED,
        'Duplicate connect request ignored (idempotent)',
        'IDEMPOTENT'
      );
      return Promise.resolve(ok(TunnelState.CONNECTED));
    }

    const requestEpoch = ++this.epoch;

    return this.enqueue(async () => {
      // If a disconnect() arrived after this connect() was queued, cancel cleanly.
      if (requestEpoch < this.lastDisconnectEpoch) {
        this.recordTransition(
          this.currentState,
          this.currentState,
          'Queued connect cancelled by subsequent disconnect',
          'REJECTED'
        );
        return err(
          new CoreError(
            CoreErrorCode.OPERATION_CANCELLED,
            'Connect cancelled by a subsequent disconnect request.'
          )
        );
      }

      if (this.currentState === TunnelState.CONNECTED) {
        this.recordTransition(
          TunnelState.CONNECTED,
          TunnelState.CONNECTED,
          'Duplicate connect request coalesced (idempotent)',
          'IDEMPOTENT'
        );
        return ok(TunnelState.CONNECTED);
      }

      if (
        this.currentState !== TunnelState.DISCONNECTED &&
        this.currentState !== TunnelState.FAILED
      ) {
        return err(
          new CoreError(
            CoreErrorCode.CONCURRENT_OPERATION,
            `Cannot initiate connect while tunnel is in state ${this.currentState}.`
          )
        );
      }

      const myEpoch = requestEpoch;
      const controller = new AbortController();
      this.activeAbortController = controller;
      const effectiveTimeout = timeoutMs ?? this.connectTimeoutMs;

      const initRes = this.transition(TunnelState.INITIALIZING, 'Connect requested');
      if (!initRes.ok) {
        return initRes;
      }

      const fgHandle = this.resources.acquire('FOREGROUND_SERVICE', 'tunnel-service', () => {
        /* platform adapter detaches service */
      });

      try {
        await this.withTimeoutAndAbort(
          async (signal) => {
            if (hooks?.onInitialize) {
              await hooks.onInitialize(signal);
            }
          },
          effectiveTimeout,
          controller.signal,
          'INITIALIZING'
        );

        if (this.epoch !== myEpoch || controller.signal.aborted) {
          return await this.abortAndCleanup(myEpoch, 'Cancelled during initialization');
        }

        const tunHandle = this.resources.acquire('TUN_INTERFACE', 'aarag-tun0', () => {
          /* platform adapter closes TUN fd */
        });
        void tunHandle;

        const connRes = this.transition(TunnelState.CONNECTING, 'Initialization complete');
        if (!connRes.ok) {
          await this.resources.releaseAll();
          return connRes;
        }

        await this.withTimeoutAndAbort(
          async (signal) => {
            if (hooks?.onConnect) {
              await hooks.onConnect(signal);
            }
          },
          effectiveTimeout,
          controller.signal,
          'CONNECTING'
        );

        if (this.epoch !== myEpoch || controller.signal.aborted) {
          return await this.abortAndCleanup(myEpoch, 'Cancelled during connecting');
        }

        const connectedRes = this.transition(TunnelState.CONNECTED, 'Tunnel handshake verified');
        return connectedRes;
      } catch (rawError) {
        const coreErr = this.normalizeError(rawError);
        if (coreErr.code === CoreErrorCode.OPERATION_CANCELLED || controller.signal.aborted) {
          return await this.abortAndCleanup(myEpoch, 'Operation cancelled');
        }

        this.lastErrorCode = coreErr.code;
        this.lastErrorMessage = coreErr.message;
        await this.resources.releaseAll();
        if (this.canTransition(this.currentState, TunnelState.FAILED)) {
          this.transition(TunnelState.FAILED, coreErr.message);
        }
        return err(coreErr);
      } finally {
        void fgHandle;
        if (this.activeAbortController === controller) {
          this.activeAbortController = null;
        }
      }
    });
  }

  /**
   * Idempotent, cancellation-safe disconnect. Immediately signals any in-flight
   * INITIALIZING/CONNECTING operation to abort, cleans up all tracked resources,
   * and transitions cleanly to DISCONNECTED.
   */
  public disconnect(hooks?: TunnelLifecycleHooks, reason = 'Disconnect requested'): Promise<Result<TunnelState>> {
    // Signal abort immediately even before acquiring the serialized queue
    this.epoch += 1;
    this.lastDisconnectEpoch = this.epoch;
    if (this.activeAbortController) {
      this.activeAbortController.abort();
    }

    if (
      this.inFlightCount === 0 &&
      this.currentState === TunnelState.DISCONNECTED &&
      this.resources.snapshot().activeCount === 0
    ) {
      this.recordTransition(
        TunnelState.DISCONNECTED,
        TunnelState.DISCONNECTED,
        'Duplicate disconnect request ignored (idempotent)',
        'IDEMPOTENT'
      );
      return Promise.resolve(ok(TunnelState.DISCONNECTED));
    }

    return this.enqueue(async () => {
      if (this.currentState === TunnelState.DISCONNECTED) {
        await this.resources.releaseAll();
        this.recordTransition(
          TunnelState.DISCONNECTED,
          TunnelState.DISCONNECTED,
          'Duplicate disconnect request coalesced (idempotent)',
          'IDEMPOTENT'
        );
        return ok(TunnelState.DISCONNECTED);
      }

      if (this.canTransition(this.currentState, TunnelState.STOPPING)) {
        this.transition(TunnelState.STOPPING, reason);
      }

      try {
        if (hooks?.onStop) {
          await hooks.onStop();
        }
      } catch (rawError) {
        const coreErr = this.normalizeError(rawError);
        this.diagnostics.log('WARN', 'TunnelEngine', `Stop hook error: ${coreErr.message}`);
      } finally {
        await this.resources.releaseAll();
      }

      if (this.currentState === TunnelState.STOPPING) {
        return this.transition(TunnelState.DISCONNECTED, 'Cleanup complete');
      }

      if (this.currentState === TunnelState.FAILED) {
        return this.transition(TunnelState.DISCONNECTED, 'Recovered from FAILED via disconnect');
      }

      return ok(this.currentState);
    });
  }

  public markDegraded(reason: string): Result<TunnelState> {
    return this.transition(TunnelState.DEGRADED, reason);
  }

  public startReconnecting(reason: string): Result<TunnelState> {
    return this.transition(TunnelState.RECONNECTING, reason);
  }

  public markFailed(code: CoreErrorCode, message: string): Result<TunnelState> {
    this.lastErrorCode = code;
    this.lastErrorMessage = message;
    void this.resources.releaseAll();
    if (this.currentState === TunnelState.FAILED) {
      this.recordTransition(TunnelState.FAILED, TunnelState.FAILED, message, 'IDEMPOTENT');
      return ok(TunnelState.FAILED);
    }
    return this.transition(TunnelState.FAILED, message);
  }

  public resetToDisconnected(): Result<TunnelState> {
    this.epoch += 1;
    if (this.activeAbortController) {
      this.activeAbortController.abort();
      this.activeAbortController = null;
    }
    void this.resources.releaseAll();
    if (this.currentState === TunnelState.DISCONNECTED) {
      return ok(TunnelState.DISCONNECTED);
    }
    if (this.canTransition(this.currentState, TunnelState.STOPPING)) {
      this.transition(TunnelState.STOPPING, 'Forced safe reset');
    }
    return this.transition(TunnelState.DISCONNECTED, 'Forced safe reset complete');
  }

  private async abortAndCleanup(_epoch: number, reason: string): Promise<Result<TunnelState>> {
    await this.resources.releaseAll();
    if (this.canTransition(this.currentState, TunnelState.STOPPING)) {
      this.transition(TunnelState.STOPPING, reason);
    }
    if (this.canTransition(this.currentState, TunnelState.DISCONNECTED)) {
      this.transition(TunnelState.DISCONNECTED, 'Aborted and cleaned up');
    }
    return err(new CoreError(CoreErrorCode.OPERATION_CANCELLED, reason));
  }

  private enqueue<T>(task: () => Promise<T>): Promise<T> {
    this.inFlightCount += 1;
    const run = this.inFlightChain.then(task, task).finally(() => {
      this.inFlightCount -= 1;
    });
    this.inFlightChain = run.then(
      () => undefined,
      () => undefined
    );
    return run;
  }

  private withTimeoutAndAbort(
    fn: (signal: AbortSignal) => Promise<void>,
    timeoutMs: number,
    signal: AbortSignal,
    stage: string
  ): Promise<void> {
    if (signal.aborted) {
      return Promise.reject(
        new CoreError(CoreErrorCode.OPERATION_CANCELLED, `Cancelled before ${stage}.`)
      );
    }

    return new Promise<void>((resolve, reject) => {
      let settled = false;

      const onAbort = () => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          reject(new CoreError(CoreErrorCode.OPERATION_CANCELLED, `Cancelled during ${stage}.`));
        }
      };

      const timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          signal.removeEventListener('abort', onAbort);
          reject(
            new CoreError(
              CoreErrorCode.OPERATION_TIMEOUT,
              `Timeout (${timeoutMs}ms) during ${stage}.`
            )
          );
        }
      }, timeoutMs);

      signal.addEventListener('abort', onAbort, { once: true });

      Promise.resolve()
        .then(() => fn(signal))
        .then(() => {
          if (!settled) {
            settled = true;
            clearTimeout(timer);
            signal.removeEventListener('abort', onAbort);
            resolve();
          }
        })
        .catch((error) => {
          if (!settled) {
            settled = true;
            clearTimeout(timer);
            signal.removeEventListener('abort', onAbort);
            reject(error);
          }
        });
    });
  }

  private normalizeError(raw: unknown): CoreError {
    if (raw instanceof CoreError) {
      return raw;
    }
    if (raw instanceof Error) {
      return new CoreError(CoreErrorCode.COMPONENT_CRASH, raw.message, { cause: raw });
    }
    return new CoreError(CoreErrorCode.COMPONENT_CRASH, String(raw));
  }

  private recordTransition(
    from: TunnelState,
    to: TunnelState,
    reason: string,
    outcome: TransitionRecord['outcome']
  ): TransitionRecord {
    const record: TransitionRecord = Object.freeze({
      seq: this.seq++,
      from,
      to,
      reason,
      timestampMs: Date.now(),
      outcome,
    });
    if (this.history.length >= this.maxHistory) {
      this.history.shift();
    }
    this.history.push(record);
    return record;
  }
}
