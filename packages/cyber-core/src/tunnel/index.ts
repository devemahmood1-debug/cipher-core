/**
 * CIPHER-CORE — Tunnel Engine (Hardened 9-State Finite State Machine)
 *
 * States:
 *   IDLE -> PREPARING -> CONNECTING -> HANDSHAKING -> CONNECTED
 *   CONNECTED -> RECONNECTING | DISCONNECTING | FAILED
 *   RECONNECTING -> PREPARING | CONNECTING | HANDSHAKING | DISCONNECTING | FAILED
 *   PREPARING -> CONNECTING | DISCONNECTING | FAILED
 *   CONNECTING -> HANDSHAKING | DISCONNECTING | FAILED
 *   HANDSHAKING -> CONNECTED | RECONNECTING | DISCONNECTING | FAILED
 *   DISCONNECTING -> DISCONNECTED | FAILED
 *   DISCONNECTED -> PREPARING | IDLE
 *   FAILED -> PREPARING | RECONNECTING | DISCONNECTING | DISCONNECTED
 *
 * Security Invariants:
 * 1. CONNECTED is NEVER reachable without an explicit backend driver that
 *    completes prepare() -> connect() -> verifyHandshake().
 * 2. Absent/missing backend drivers fail closed with BACKEND_NOT_IMPLEMENTED.
 * 3. Simulated backends MUST declare `kind: 'SIMULATED_OFFLINE'` and are
 *    rejected unless `allowSimulatedBackend: true` is explicitly configured.
 * 4. Every async boundary checks epoch + AbortSignal so stale completions can
 *    never mutate a newer session or reach CONNECTED after cancellation.
 * 5. disconnect() is idempotent, cancels queued connect() requests, and waits
 *    for LIFO resource teardown.
 */

import { CoreError, CoreErrorCode, Result, err, ok } from '../errors.js';
import { DiagnosticsEngine } from '../diagnostics/index.js';
import { ResourceManager } from '../resources/index.js';

export enum TunnelState {
  IDLE = 'IDLE',
  PREPARING = 'PREPARING',
  CONNECTING = 'CONNECTING',
  HANDSHAKING = 'HANDSHAKING',
  CONNECTED = 'CONNECTED',
  RECONNECTING = 'RECONNECTING',
  DISCONNECTING = 'DISCONNECTING',
  DISCONNECTED = 'DISCONNECTED',
  FAILED = 'FAILED',
}

export const ALL_TUNNEL_STATES: readonly TunnelState[] = Object.freeze([
  TunnelState.IDLE,
  TunnelState.PREPARING,
  TunnelState.CONNECTING,
  TunnelState.HANDSHAKING,
  TunnelState.CONNECTED,
  TunnelState.RECONNECTING,
  TunnelState.DISCONNECTING,
  TunnelState.DISCONNECTED,
  TunnelState.FAILED,
]);

export const LEGAL_TRANSITIONS: Readonly<Record<TunnelState, readonly TunnelState[]>> =
  Object.freeze({
    [TunnelState.IDLE]: Object.freeze([TunnelState.PREPARING, TunnelState.DISCONNECTED]),
    [TunnelState.PREPARING]: Object.freeze([
      TunnelState.CONNECTING,
      TunnelState.DISCONNECTING,
      TunnelState.FAILED,
    ]),
    [TunnelState.CONNECTING]: Object.freeze([
      TunnelState.HANDSHAKING,
      TunnelState.DISCONNECTING,
      TunnelState.FAILED,
    ]),
    [TunnelState.HANDSHAKING]: Object.freeze([
      TunnelState.CONNECTED,
      TunnelState.RECONNECTING,
      TunnelState.DISCONNECTING,
      TunnelState.FAILED,
    ]),
    [TunnelState.CONNECTED]: Object.freeze([
      TunnelState.RECONNECTING,
      TunnelState.DISCONNECTING,
      TunnelState.FAILED,
    ]),
    [TunnelState.RECONNECTING]: Object.freeze([
      TunnelState.PREPARING,
      TunnelState.CONNECTING,
      TunnelState.HANDSHAKING,
      TunnelState.DISCONNECTING,
      TunnelState.FAILED,
    ]),
    [TunnelState.DISCONNECTING]: Object.freeze([
      TunnelState.DISCONNECTED,
      TunnelState.FAILED,
    ]),
    [TunnelState.DISCONNECTED]: Object.freeze([
      TunnelState.PREPARING,
      TunnelState.IDLE,
    ]),
    [TunnelState.FAILED]: Object.freeze([
      TunnelState.PREPARING,
      TunnelState.RECONNECTING,
      TunnelState.DISCONNECTING,
      TunnelState.DISCONNECTED,
    ]),
  });

export type BackendKind = 'REAL' | 'SIMULATED_OFFLINE';

export interface HandshakeEvidence {
  readonly authenticated: boolean;
  readonly backendKind: BackendKind;
  readonly peerKeyFingerprint: string;
  readonly verifiedAtMs: number;
  readonly evidenceType: 'CRYPTOGRAPHIC_NOISE_IK' | 'OFFLINE_SIMULATION_ONLY';
}

export interface TunnelBackendDriver {
  readonly backendId: string;
  readonly kind: BackendKind;
  prepare(signal: AbortSignal): Promise<Result<void>>;
  connect(signal: AbortSignal): Promise<Result<void>>;
  verifyHandshake(signal: AbortSignal): Promise<Result<HandshakeEvidence>>;
  teardown(): Promise<void>;
}

export interface TransitionRecord {
  readonly seq: number;
  readonly from: TunnelState;
  readonly to: TunnelState;
  readonly reason: string;
  readonly timestampMs: number;
  readonly outcome: 'APPLIED' | 'REJECTED' | 'IDEMPOTENT';
  readonly sessionEpoch: number;
}

export interface TunnelEngineOptions {
  readonly diagnostics?: DiagnosticsEngine;
  readonly resources?: ResourceManager;
  readonly connectTimeoutMs?: number;
  readonly maxHistory?: number;
  /**
   * Secure default: FALSE.
   * Simulated backends cannot reach CONNECTED unless explicitly opted in
   * for offline development/testing.
   */
  readonly allowSimulatedBackend?: boolean;
}

export class TunnelEngine {
  private currentState: TunnelState = TunnelState.DISCONNECTED;
  private readonly diagnostics: DiagnosticsEngine;
  private readonly resources: ResourceManager;
  private readonly connectTimeoutMs: number;
  private readonly maxHistory: number;
  private readonly allowSimulatedBackend: boolean;
  private readonly history: TransitionRecord[] = [];
  private readonly listeners = new Set<(state: TunnelState, record: TransitionRecord) => void>();
  private activeAbortController: AbortController | null = null;
  private activeBackend: TunnelBackendDriver | null = null;
  private activeEvidence: HandshakeEvidence | null = null;
  private activeConnectionMode: BackendKind | null = null;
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
    this.allowSimulatedBackend = options?.allowSimulatedBackend ?? false;
  }

  public getState(): TunnelState {
    return this.currentState;
  }

  public getConnectionMode(): BackendKind | null {
    return this.activeConnectionMode;
  }

  public getHandshakeEvidence(): HandshakeEvidence | null {
    return this.activeEvidence;
  }

  /**
   * Returns true ONLY when connected through a REAL (non-simulated) backend
   * with verified cryptographic handshake evidence.
   */
  public isAuthenticatedRealTunnel(): boolean {
    return (
      this.currentState === TunnelState.CONNECTED &&
      this.activeConnectionMode === 'REAL' &&
      this.activeEvidence?.authenticated === true &&
      this.activeEvidence.evidenceType === 'CRYPTOGRAPHIC_NOISE_IK'
    );
  }

  public getLastError(): { code: CoreErrorCode; message: string } | null {
    if (!this.lastErrorCode || !this.lastErrorMessage) return null;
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
   * Public state transitions can never enter CONNECTED. Runtime-supplied extra
   * arguments are ignored; there is no public authorization flag.
   */
  public transition(to: TunnelState, reason: string): Result<TunnelState> {
    if (to === TunnelState.CONNECTED) {
      this.recordTransition(
        this.currentState,
        to,
        `${reason} (blocked: verified backend handshake required)`,
        'REJECTED'
      );
      return err(
        new CoreError(
          CoreErrorCode.HANDSHAKE_UNVERIFIED,
          'Public transition to CONNECTED is forbidden; use the verified backend connection path.'
        )
      );
    }
    return this.#applyTransition(to, reason);
  }

  #transitionAuthenticatedConnected(
    evidence: HandshakeEvidence,
    expectedKind: BackendKind
  ): Result<TunnelState> {
    this.validateHandshakeEvidence(evidence, expectedKind);
    return this.#applyTransition(
      TunnelState.CONNECTED,
      expectedKind === 'SIMULATED_OFFLINE'
        ? 'Connected (SIMULATED_OFFLINE — NOT a real VPN tunnel)'
        : 'Connected with backend-supplied handshake evidence',
      evidence
    );
  }

  #applyTransition(
    to: TunnelState,
    reason: string,
    evidence?: HandshakeEvidence
  ): Result<TunnelState> {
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
    if (to === TunnelState.CONNECTED) {
      this.lastErrorCode = null;
      this.lastErrorMessage = null;
      if (evidence) {
        this.activeEvidence = Object.freeze({ ...evidence });
        this.activeConnectionMode = evidence.backendKind;
      }
    } else if (to === TunnelState.DISCONNECTED || to === TunnelState.IDLE || to === TunnelState.FAILED) {
      this.activeEvidence = null;
      this.activeConnectionMode = null;
      if (to === TunnelState.DISCONNECTED || to === TunnelState.IDLE) {
        this.lastErrorCode = null;
        this.lastErrorMessage = null;
      }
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
   * Establishes a tunnel ONLY through an explicit, validated backend driver.
   * Rejects absent backends and rejects simulated backends unless opted in.
   */
  public connect(
    backend?: TunnelBackendDriver | null,
    timeoutMs?: number
  ): Promise<Result<TunnelState>> {
    if (!backend) {
      this.recordTransition(
        this.currentState,
        TunnelState.CONNECTED,
        'Rejected connect: no backend driver supplied',
        'REJECTED'
      );
      return Promise.resolve(
        err(
          new CoreError(
            CoreErrorCode.BACKEND_NOT_IMPLEMENTED,
            'No VPN backend driver provided; cannot establish a tunnel connection.'
          )
        )
      );
    }

    // There is no trusted native WireGuard backend in this repository yet.
    // A caller-supplied JavaScript object claiming kind='REAL' cannot establish
    // authenticity, even if it returns plausible HandshakeEvidence.
    if (backend.kind === 'REAL') {
      this.recordTransition(
        this.currentState,
        TunnelState.CONNECTED,
        'Rejected REAL backend: trusted native attestation is not implemented',
        'REJECTED'
      );
      return Promise.resolve(
        err(
          new CoreError(
            CoreErrorCode.BACKEND_NOT_IMPLEMENTED,
            'REAL backends are disabled until a maintained native WireGuard backend and verifiable attestation bridge are integrated.'
          )
        )
      );
    }

    if (backend.kind !== 'SIMULATED_OFFLINE') {
      return Promise.resolve(
        err(new CoreError(CoreErrorCode.INVALID_CONFIG, 'Unknown or unsupported backend kind.'))
      );
    }

    if (backend.kind === 'SIMULATED_OFFLINE' && !this.allowSimulatedBackend) {
      this.recordTransition(
        this.currentState,
        TunnelState.CONNECTED,
        'Rejected simulated backend (allowSimulatedBackend=false)',
        'REJECTED'
      );
      return Promise.resolve(
        err(
          new CoreError(
            CoreErrorCode.SIMULATION_REJECTED,
            'Simulated backend rejected because allowSimulatedBackend is disabled.'
          )
        )
      );
    }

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
        this.currentState !== TunnelState.IDLE &&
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

      const controller = new AbortController();
      this.activeAbortController = controller;
      this.activeBackend = backend;
      const effectiveTimeout = timeoutMs ?? this.connectTimeoutMs;

      const prepRes = this.transition(TunnelState.PREPARING, `Preparing backend ${backend.backendId} (${backend.kind})`);
      if (!prepRes.ok) {
        return prepRes;
      }

      // Acquire tracked backend resource BEFORE awaiting prepare()
      this.resources.acquire('PROTOCOL_BACKEND', backend.backendId, async () => {
        await backend.teardown();
      });

      try {
        const prepareResult = await this.runStage(
          (signal) => backend.prepare(signal),
          effectiveTimeout,
          controller.signal,
          'PREPARING'
        );
        if (this.isStale(requestEpoch, controller.signal)) {
          return await this.abortAndCleanup('Cancelled during PREPARING');
        }
        if (!prepareResult.ok) {
          throw prepareResult.error;
        }

        const connStateRes = this.transition(TunnelState.CONNECTING, 'Backend prepared');
        if (!connStateRes.ok) throw connStateRes.error;

        const connectResult = await this.runStage(
          (signal) => backend.connect(signal),
          effectiveTimeout,
          controller.signal,
          'CONNECTING'
        );
        if (this.isStale(requestEpoch, controller.signal)) {
          return await this.abortAndCleanup('Cancelled during CONNECTING');
        }
        if (!connectResult.ok) {
          throw connectResult.error;
        }

        const hsStateRes = this.transition(TunnelState.HANDSHAKING, 'Transport ready; awaiting handshake verification');
        if (!hsStateRes.ok) throw hsStateRes.error;

        const evidenceResult = await this.runStage(
          (signal) => backend.verifyHandshake(signal),
          effectiveTimeout,
          controller.signal,
          'HANDSHAKING'
        );
        if (this.isStale(requestEpoch, controller.signal)) {
          return await this.abortAndCleanup('Cancelled during HANDSHAKING');
        }
        if (!evidenceResult.ok) {
          throw evidenceResult.error;
        }

        const evidence = evidenceResult.value;
        const connectedRes = this.#transitionAuthenticatedConnected(evidence, backend.kind);
        return connectedRes;
      } catch (rawError) {
        const coreErr = this.normalizeError(rawError);
        if (coreErr.code === CoreErrorCode.OPERATION_CANCELLED || this.isStale(requestEpoch, controller.signal)) {
          return await this.abortAndCleanup(coreErr.message);
        }

        this.lastErrorCode = coreErr.code;
        this.lastErrorMessage = coreErr.message;
        await this.resources.releaseAll();
        this.activeBackend = null;
        this.activeEvidence = null;
        this.activeConnectionMode = null;

        if (this.canTransition(this.currentState, TunnelState.FAILED)) {
          this.transition(TunnelState.FAILED, coreErr.message);
        }
        return err(coreErr);
      } finally {
        if (this.activeAbortController === controller) {
          this.activeAbortController = null;
        }
      }
    });
  }

  public disconnect(reason = 'Disconnect requested'): Promise<Result<TunnelState>> {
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
        this.activeBackend = null;
        this.activeEvidence = null;
        this.activeConnectionMode = null;
        this.recordTransition(
          TunnelState.DISCONNECTED,
          TunnelState.DISCONNECTED,
          'Duplicate disconnect request coalesced (idempotent)',
          'IDEMPOTENT'
        );
        return ok(TunnelState.DISCONNECTED);
      }

      if (this.canTransition(this.currentState, TunnelState.DISCONNECTING)) {
        this.transition(TunnelState.DISCONNECTING, reason);
      }

      const releaseSummary = await this.resources.releaseAll();
      this.activeBackend = null;
      this.activeEvidence = null;
      this.activeConnectionMode = null;

      if (releaseSummary.failures > 0) {
        this.diagnostics.log(
          'ERROR',
          'TunnelEngine',
          `Resource cleanup encountered ${releaseSummary.failures} failure(s) during disconnect.`
        );
      }

      if (this.currentState === TunnelState.DISCONNECTING || this.currentState === TunnelState.FAILED) {
        return this.transition(TunnelState.DISCONNECTED, 'Teardown complete');
      }

      return ok(this.currentState);
    });
  }

  public startReconnecting(reason: string): Result<TunnelState> {
    this.activeEvidence = null;
    this.activeConnectionMode = null;
    return this.transition(TunnelState.RECONNECTING, reason);
  }

  public markFailed(code: CoreErrorCode, message: string): Result<TunnelState> {
    this.lastErrorCode = code;
    this.lastErrorMessage = message;
    this.activeEvidence = null;
    this.activeConnectionMode = null;
    void this.resources.releaseAll();
    if (this.currentState === TunnelState.FAILED) {
      this.recordTransition(TunnelState.FAILED, TunnelState.FAILED, message, 'IDEMPOTENT');
      return ok(TunnelState.FAILED);
    }
    return this.transition(TunnelState.FAILED, message);
  }

  public async resetToDisconnected(): Promise<Result<TunnelState>> {
    return this.disconnect('Forced safe reset');
  }

  private validateHandshakeEvidence(evidence: HandshakeEvidence, expectedKind: BackendKind): void {
    if (!evidence || typeof evidence !== 'object') {
      throw new CoreError(
        CoreErrorCode.HANDSHAKE_UNVERIFIED,
        'Backend returned empty handshake evidence.'
      );
    }
    if (evidence.backendKind !== expectedKind) {
      throw new CoreError(
        CoreErrorCode.HANDSHAKE_UNVERIFIED,
        `Handshake evidence kind mismatch: expected ${expectedKind}, got ${evidence.backendKind}.`
      );
    }
    if (!evidence.peerKeyFingerprint || evidence.peerKeyFingerprint.length < 8) {
      throw new CoreError(
        CoreErrorCode.HANDSHAKE_UNVERIFIED,
        'Handshake evidence missing peerKeyFingerprint.'
      );
    }
    if (expectedKind === 'REAL') {
      if (!evidence.authenticated || evidence.evidenceType !== 'CRYPTOGRAPHIC_NOISE_IK') {
        throw new CoreError(
          CoreErrorCode.HANDSHAKE_UNVERIFIED,
          'REAL backend must provide authenticated CRYPTOGRAPHIC_NOISE_IK handshake evidence.'
        );
      }
    } else if (evidence.authenticated || evidence.evidenceType !== 'OFFLINE_SIMULATION_ONLY') {
      throw new CoreError(
        CoreErrorCode.HANDSHAKE_UNVERIFIED,
        'Simulated backend cannot claim CRYPTOGRAPHIC_NOISE_IK evidence.'
      );
    }
  }

  private isStale(requestEpoch: number, signal: AbortSignal): boolean {
    return requestEpoch < this.lastDisconnectEpoch || requestEpoch !== this.epoch || signal.aborted;
  }

  private async abortAndCleanup(reason: string): Promise<Result<TunnelState>> {
    await this.resources.releaseAll();
    this.activeBackend = null;
    this.activeEvidence = null;
    this.activeConnectionMode = null;

    if (this.canTransition(this.currentState, TunnelState.DISCONNECTING)) {
      this.transition(TunnelState.DISCONNECTING, reason);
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

  private runStage<T>(
    fn: (signal: AbortSignal) => Promise<Result<T>>,
    timeoutMs: number,
    signal: AbortSignal,
    stage: string
  ): Promise<Result<T>> {
    if (signal.aborted) {
      return Promise.reject(
        new CoreError(CoreErrorCode.OPERATION_CANCELLED, `Cancelled before ${stage}.`)
      );
    }

    const stageController = new AbortController();
    const onParentAbort = () => stageController.abort();
    signal.addEventListener('abort', onParentAbort, { once: true });

    return new Promise<Result<T>>((resolve, reject) => {
      let settled = false;

      const finish = (cb: () => void) => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          signal.removeEventListener('abort', onParentAbort);
          cb();
        }
      };

      const onAbort = () => {
        stageController.abort();
        finish(() =>
          reject(new CoreError(CoreErrorCode.OPERATION_CANCELLED, `Cancelled during ${stage}.`))
        );
      };
      stageController.signal.addEventListener('abort', onAbort, { once: true });

      const timer = setTimeout(() => {
        // Propagate abort directly to the underlying stage promise on timeout!
        stageController.abort();
        finish(() =>
          reject(
            new CoreError(
              CoreErrorCode.OPERATION_TIMEOUT,
              `Timeout (${timeoutMs}ms) during ${stage}.`
            )
          )
        );
      }, timeoutMs);

      Promise.resolve()
        .then(() => fn(stageController.signal))
        .then((res) => finish(() => resolve(res)))
        .catch((error) => finish(() => reject(error)));
    });
  }

  private normalizeError(raw: unknown): CoreError {
    if (raw instanceof CoreError) return raw;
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
      sessionEpoch: this.epoch,
    });
    if (this.history.length >= this.maxHistory) {
      this.history.shift();
    }
    this.history.push(record);
    return record;
  }

  public getActiveBackendId(): string | null {
    return this.activeBackend?.backendId ?? null;
  }
}

export * from './native-attestation.js';
