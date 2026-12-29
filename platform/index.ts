/**
 * CIPHER-CORE — Platform Abstraction Layer (PAL)
 *
 * Isolates Core Engine from Android Runtime, Linux TUN ioctls, Keystore,
 * Foreground Services, and ConnectivityManager callbacks.
 *
 * Contains ONLY strictly labeled offline test/workbench doubles.
 * Zero real sockets, OS interfaces, or external network connections exist here.
 */

import { CoreError, CoreErrorCode, Result, err, ok } from '../core/errors';
import { NetworkKind } from '../core/security';
import { RoutingPlan } from '../core/routing';
import { HandshakeEvidence, TunnelBackendDriver } from '../core/tunnel';

export interface TunInterfaceConfig {
  readonly mtu: number;
  readonly addresses: readonly string[];
  readonly dnsResolvers: readonly string[];
  readonly routingPlan: RoutingPlan;
  readonly blockingMode: boolean;
}

export interface TunInterfaceAdapter {
  open(config: TunInterfaceConfig): Promise<Result<{ descriptorId: string }>>;
  close(descriptorId: string): Promise<void>;
  isOpen(): boolean;
  protectSocket(socketId: number): Promise<boolean>;
}

export interface NetworkStateSnapshot {
  readonly kind: NetworkKind;
  readonly networkId: string | null;
  readonly interfaceName: string | null;
  readonly metered: boolean;
  readonly validated: boolean;
  readonly callbackSeq: number;
}

export interface NetworkStateAdapter {
  getCurrent(): NetworkStateSnapshot;
  subscribe(listener: (next: NetworkStateSnapshot) => void): () => void;
}

export interface SecureStorageAdapter {
  setItem(key: string, value: string): Promise<Result<void>>;
  getItem(key: string): Promise<Result<string | null>>;
  deleteItem(key: string): Promise<Result<void>>;
}

export interface ForegroundServiceAdapter {
  start(notificationTitle: string): Promise<Result<void>>;
  stop(): Promise<void>;
  isRunning(): boolean;
}

export interface AndroidVpnPlatformAdapter {
  readonly tun: TunInterfaceAdapter;
  readonly network: NetworkStateAdapter;
  readonly storage: SecureStorageAdapter;
  readonly service: ForegroundServiceAdapter;
  hasVpnPermission(): Promise<boolean>;
}

export interface SimulatedBackendOptions {
  readonly backendId?: string;
  readonly prepareDelayMs?: number;
  readonly connectDelayMs?: number;
  readonly handshakeDelayMs?: number;
  readonly failStage?: 'prepare' | 'connect' | 'verifyHandshake';
  readonly failErrorCode?: CoreErrorCode;
  readonly failMessage?: string;
  readonly onPrepare?: (signal: AbortSignal) => Promise<Result<void>> | Result<void>;
  readonly onConnect?: (signal: AbortSignal) => Promise<Result<void>> | Result<void>;
  readonly onVerifyHandshake?: (
    signal: AbortSignal
  ) => Promise<Result<HandshakeEvidence>> | Result<HandshakeEvidence>;
  readonly onTeardown?: () => Promise<void> | void;
  readonly peerKeyFingerprint?: string;
}

function sleepWithAbort(ms: number, signal: AbortSignal): Promise<Result<void>> {
  if (ms <= 0) {
    return Promise.resolve(
      signal.aborted
        ? err(new CoreError(CoreErrorCode.OPERATION_CANCELLED, 'Simulated operation aborted.'))
        : ok(undefined)
    );
  }
  return new Promise<Result<void>>((resolve) => {
    if (signal.aborted) {
      resolve(err(new CoreError(CoreErrorCode.OPERATION_CANCELLED, 'Simulated operation aborted.')));
      return;
    }
    const timer = setTimeout(() => {
      signal.removeEventListener('abort', onAbort);
      resolve(ok(undefined));
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      resolve(err(new CoreError(CoreErrorCode.OPERATION_CANCELLED, 'Simulated operation aborted.')));
    };
    signal.addEventListener('abort', onAbort, { once: true });
  });
}

/**
 * Explicitly labeled SIMULATED_OFFLINE backend driver for deterministic unit,
 * integration, adversarial, and workbench testing.
 *
 * SECURITY BOUNDARY:
 * - Always declares `kind: 'SIMULATED_OFFLINE'` and
 *   `evidenceType: 'OFFLINE_SIMULATION_ONLY'`.
 * - Rejected by TunnelEngine by default unless `allowSimulatedBackend: true`.
 * - Never sends packets, performs Curve25519 handshakes, or creates a VPN tunnel.
 */
export function createSimulatedOfflineBackend(
  options: SimulatedBackendOptions = {}
): TunnelBackendDriver {
  const backendId = options.backendId ?? 'sim-offline-driver-v1';
  const fingerprint = options.peerKeyFingerprint ?? 'SIM-ONLY-NO-CRYPTO-0000';

  return {
    backendId,
    kind: 'SIMULATED_OFFLINE',
    prepare: async (signal) => {
      const wait = await sleepWithAbort(options.prepareDelayMs ?? 0, signal);
      if (!wait.ok) return wait;
      if (options.failStage === 'prepare') {
        return err(
          new CoreError(
            options.failErrorCode ?? CoreErrorCode.COMPONENT_CRASH,
            options.failMessage ?? 'Simulated prepare failure.'
          )
        );
      }
      return options.onPrepare ? await options.onPrepare(signal) : ok(undefined);
    },
    connect: async (signal) => {
      const wait = await sleepWithAbort(options.connectDelayMs ?? 0, signal);
      if (!wait.ok) return wait;
      if (options.failStage === 'connect') {
        return err(
          new CoreError(
            options.failErrorCode ?? CoreErrorCode.NETWORK_UNAVAILABLE,
            options.failMessage ?? 'Simulated transport connect failure.'
          )
        );
      }
      return options.onConnect ? await options.onConnect(signal) : ok(undefined);
    },
    verifyHandshake: async (signal) => {
      const wait = await sleepWithAbort(options.handshakeDelayMs ?? 0, signal);
      if (!wait.ok) return wait;
      if (options.failStage === 'verifyHandshake') {
        return err(
          new CoreError(
            options.failErrorCode ?? CoreErrorCode.HANDSHAKE_UNVERIFIED,
            options.failMessage ?? 'Simulated handshake verification failure.'
          )
        );
      }
      if (options.onVerifyHandshake) {
        return await options.onVerifyHandshake(signal);
      }
      return ok({
        authenticated: false,
        backendKind: 'SIMULATED_OFFLINE',
        peerKeyFingerprint: fingerprint,
        verifiedAtMs: Date.now(),
        evidenceType: 'OFFLINE_SIMULATION_ONLY',
      });
    },
    teardown: async () => {
      if (options.onTeardown) {
        await options.onTeardown();
      }
    },
  };
}

/**
 * Deterministic in-memory offline adapter for unit/integration/adversarial tests.
 * Never opens network sockets or touches OS interfaces.
 */
export class OfflinePlatformAdapter implements AndroidVpnPlatformAdapter {
  private tunOpen = false;
  private tunDescriptor: string | null = null;
  private serviceRunning = false;
  private permissionGranted = true;
  private seq = 1;
  private currentNetwork: NetworkStateSnapshot = {
    kind: 'WIFI',
    networkId: 'offline-wifi-1',
    interfaceName: 'wlan0-sim',
    metered: false,
    validated: true,
    callbackSeq: 1,
  };
  private readonly networkListeners = new Set<(next: NetworkStateSnapshot) => void>();
  private readonly store = new Map<string, string>();
  private failNextTunOpen = false;
  private failNextStorageWrite = false;
  private protectedSockets = new Set<number>();

  public readonly tun: TunInterfaceAdapter = {
    open: async (config) => {
      if (this.failNextTunOpen) {
        this.failNextTunOpen = false;
        return err(
          new CoreError(CoreErrorCode.COMPONENT_CRASH, 'Simulated TUN interface open failure.')
        );
      }
      if (!this.permissionGranted) {
        return err(
          new CoreError(CoreErrorCode.POLICY_VIOLATION, 'Android VpnService permission denied.')
        );
      }
      if (config.mtu < 1280 || config.mtu > 1500) {
        return err(new CoreError(CoreErrorCode.INVALID_MTU, `Invalid TUN MTU: ${config.mtu}`));
      }
      this.tunDescriptor = `offline-tun-${Date.now()}`;
      this.tunOpen = true;
      return ok({ descriptorId: this.tunDescriptor });
    },
    close: async (descriptorId) => {
      if (this.tunDescriptor === descriptorId || descriptorId === '*') {
        this.tunOpen = false;
        this.tunDescriptor = null;
        this.protectedSockets.clear();
      }
    },
    isOpen: () => this.tunOpen,
    protectSocket: async (socketId) => {
      if (!this.tunOpen) return false;
      this.protectedSockets.add(socketId);
      return true;
    },
  };

  public readonly network: NetworkStateAdapter = {
    getCurrent: () => this.currentNetwork,
    subscribe: (listener) => {
      this.networkListeners.add(listener);
      return () => {
        this.networkListeners.delete(listener);
      };
    },
  };

  public readonly storage: SecureStorageAdapter = {
    setItem: async (key, value) => {
      if (this.failNextStorageWrite) {
        this.failNextStorageWrite = false;
        return err(
          new CoreError(CoreErrorCode.STORAGE_FAILURE, 'Simulated SecureStorage write failure.')
        );
      }
      this.store.set(key, value);
      return ok(undefined);
    },
    getItem: async (key) => ok(this.store.get(key) ?? null),
    deleteItem: async (key) => {
      this.store.delete(key);
      return ok(undefined);
    },
  };

  public readonly service: ForegroundServiceAdapter = {
    start: async () => {
      this.serviceRunning = true;
      return ok(undefined);
    },
    stop: async () => {
      this.serviceRunning = false;
    },
    isRunning: () => this.serviceRunning,
  };

  public async hasVpnPermission(): Promise<boolean> {
    return this.permissionGranted;
  }

  public setPermissionGranted(granted: boolean): void {
    this.permissionGranted = granted;
  }

  public simulateTunDrop(): void {
    this.tunOpen = false;
    this.tunDescriptor = null;
  }

  public setFailNextTunOpen(fail: boolean): void {
    this.failNextTunOpen = fail;
  }

  public setFailNextStorageWrite(fail: boolean): void {
    this.failNextStorageWrite = fail;
  }

  public emitNetworkChange(next: Omit<NetworkStateSnapshot, 'callbackSeq'> & { callbackSeq?: number }): void {
    const seq = next.callbackSeq ?? ++this.seq;
    this.currentNetwork = {
      ...next,
      callbackSeq: seq,
    };
    for (const listener of this.networkListeners) {
      listener(this.currentNetwork);
    }
  }
}
