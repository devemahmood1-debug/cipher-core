/**
 * CIPHER-CORE — Network State Engine
 *
 * Prevents immediate TRANSITIONING -> ACTIVE jumps and stale/out-of-order
 * callback restoration. A network change MUST hold traffic in a fail-closed
 * transition window until the tunnel backend explicitly revalidates on the
 * new network identity.
 */

import { CoreError, CoreErrorCode, Result, err, ok } from '../errors';

export type NetworkTransport = 'NONE' | 'WIFI' | 'CELLULAR' | 'ETHERNET' | 'OTHER';

export type NetworkLifecycleState =
  | 'UNAVAILABLE'
  | 'TRANSITIONING'
  | 'REVALIDATING'
  | 'ACTIVE';

export interface NetworkIdentityEvent {
  readonly networkId: string;
  readonly interfaceName: string;
  readonly transport: NetworkTransport;
  readonly osValidated: boolean;
  readonly callbackSeq: number;
}

export interface NetworkSnapshot {
  readonly state: NetworkLifecycleState;
  readonly activeNetworkId: string | null;
  readonly activeInterface: string | null;
  readonly transport: NetworkTransport;
  readonly osValidated: boolean;
  readonly backendRevalidated: boolean;
  readonly lastSeq: number;
  readonly transitionCount: number;
}

export class NetworkStateEngine {
  private state: NetworkLifecycleState = 'UNAVAILABLE';
  private activeNetworkId: string | null = null;
  private activeInterface: string | null = null;
  private transport: NetworkTransport = 'NONE';
  private osValidated = false;
  private backendRevalidated = false;
  private lastSeq = 0;
  private transitionCount = 0;
  private disposed = false;

  public getSnapshot(): NetworkSnapshot {
    return Object.freeze({
      state: this.state,
      activeNetworkId: this.activeNetworkId,
      activeInterface: this.activeInterface,
      transport: this.transport,
      osValidated: this.osValidated,
      backendRevalidated: this.backendRevalidated,
      lastSeq: this.lastSeq,
      transitionCount: this.transitionCount,
    });
  }

  public isTrafficBlocked(): boolean {
    return this.state !== 'ACTIVE' || !this.backendRevalidated;
  }

  /**
   * Processes a network availability/replacement event.
   * NEVER transitions directly to ACTIVE; OS connectivity alone does not
   * restore tunnel trust.
   */
  public onNetworkAvailable(event: NetworkIdentityEvent): Result<NetworkSnapshot> {
    if (this.disposed) {
      return err(
        new CoreError(CoreErrorCode.RESOURCE_DISPOSED, 'NetworkStateEngine is disposed.')
      );
    }

    if (
      !event.networkId ||
      typeof event.networkId !== 'string' ||
      !event.interfaceName ||
      !Number.isInteger(event.callbackSeq) ||
      event.callbackSeq <= 0
    ) {
      return err(
        new CoreError(CoreErrorCode.INVALID_CONFIG, 'Malformed NetworkIdentityEvent.')
      );
    }

    // Reject stale or out-of-order callbacks
    if (event.callbackSeq <= this.lastSeq) {
      return err(
        new CoreError(
          CoreErrorCode.STALE_CALLBACK,
          `Rejected stale network callback seq=${event.callbackSeq} (lastSeq=${this.lastSeq}).`
        )
      );
    }

    this.lastSeq = event.callbackSeq;

    if (event.transport === 'NONE') {
      return this.markUnavailable();
    }

    const identityChanged =
      this.activeNetworkId !== null &&
      (this.activeNetworkId !== event.networkId ||
        this.activeInterface !== event.interfaceName ||
        this.transport !== event.transport);

    this.activeNetworkId = event.networkId;
    this.activeInterface = event.interfaceName;
    this.transport = event.transport;
    this.osValidated = event.osValidated;

    if (identityChanged || this.state === 'UNAVAILABLE') {
      this.state = 'TRANSITIONING';
      this.backendRevalidated = false;
      this.transitionCount += 1;
    } else if (this.state === 'ACTIVE' && !event.osValidated) {
      // OS lost validation: require revalidation before trusting again
      this.state = 'REVALIDATING';
      this.backendRevalidated = false;
      this.transitionCount += 1;
    }

    return ok(this.getSnapshot());
  }

  public beginRevalidation(networkId: string): Result<NetworkSnapshot> {
    if (this.disposed) {
      return err(new CoreError(CoreErrorCode.RESOURCE_DISPOSED, 'NetworkStateEngine is disposed.'));
    }
    if (this.activeNetworkId !== networkId) {
      return err(
        new CoreError(
          CoreErrorCode.STALE_CALLBACK,
          `Cannot begin revalidation for non-active network "${networkId}".`
        )
      );
    }
    if (this.state === 'UNAVAILABLE') {
      return err(
        new CoreError(CoreErrorCode.NETWORK_UNAVAILABLE, 'Cannot revalidate while network is UNAVAILABLE.')
      );
    }
    this.state = 'REVALIDATING';
    this.backendRevalidated = false;
    return ok(this.getSnapshot());
  }

  /**
   * Transitions to ACTIVE ONLY after explicit backend handshake revalidation
   * matching the current active network identity.
   */
  public confirmBackendRevalidation(
    networkId: string,
    authenticatedHandshakeConfirmed: boolean
  ): Result<NetworkSnapshot> {
    if (this.disposed) {
      return err(new CoreError(CoreErrorCode.RESOURCE_DISPOSED, 'NetworkStateEngine is disposed.'));
    }
    if (this.activeNetworkId !== networkId) {
      return err(
        new CoreError(
          CoreErrorCode.STALE_CALLBACK,
          `Stale revalidation ignored for network "${networkId}" (active="${this.activeNetworkId ?? 'none'}").`
        )
      );
    }
    if (!authenticatedHandshakeConfirmed) {
      this.state = 'TRANSITIONING';
      this.backendRevalidated = false;
      return err(
        new CoreError(
          CoreErrorCode.HANDSHAKE_UNVERIFIED,
          'Backend revalidation denied without authenticated handshake confirmation.'
        )
      );
    }
    if (this.state !== 'REVALIDATING' && this.state !== 'TRANSITIONING') {
      return err(
        new CoreError(
          CoreErrorCode.INVALID_STATE_TRANSITION,
          `Cannot confirm revalidation while network state is ${this.state}.`
        )
      );
    }
    this.state = 'ACTIVE';
    this.backendRevalidated = true;
    return ok(this.getSnapshot());
  }

  public onNetworkLost(networkId: string, callbackSeq: number): Result<NetworkSnapshot> {
    if (this.disposed) {
      return err(new CoreError(CoreErrorCode.RESOURCE_DISPOSED, 'NetworkStateEngine is disposed.'));
    }
    if (!Number.isInteger(callbackSeq) || callbackSeq <= this.lastSeq) {
      return err(
        new CoreError(
          CoreErrorCode.STALE_CALLBACK,
          `Ignored stale onNetworkLost seq=${callbackSeq} (lastSeq=${this.lastSeq}).`
        )
      );
    }
    this.lastSeq = callbackSeq;

    if (this.activeNetworkId === networkId) {
      return this.markUnavailable();
    }
    return ok(this.getSnapshot());
  }

  public dispose(): void {
    this.disposed = true;
    this.markUnavailable();
  }

  private markUnavailable(): Result<NetworkSnapshot> {
    this.state = 'UNAVAILABLE';
    this.activeNetworkId = null;
    this.activeInterface = null;
    this.transport = 'NONE';
    this.osValidated = false;
    this.backendRevalidated = false;
    this.transitionCount += 1;
    return ok(this.getSnapshot());
  }
}
