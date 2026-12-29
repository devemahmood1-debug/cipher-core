/**
 * AARAG VPN CORE — Platform Abstraction Layer (PAL)
 *
 * Isolates Core Engine from Android Runtime, Linux TUN ioctls, Keystore,
 * Foreground Services, and ConnectivityManager callbacks.
 * Includes strictly offline reference adapters for deterministic local testing.
 */

import { CoreError, CoreErrorCode, Result, err, ok } from '../core/errors';
import { NetworkKind } from '../core/security';
import { RoutingPlan } from '../core/routing';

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
  readonly metered: boolean;
  readonly validated: boolean;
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

/**
 * Deterministic in-memory offline adapter for unit/integration/adversarial tests.
 * Never opens network sockets or touches OS interfaces.
 */
export class OfflinePlatformAdapter implements AndroidVpnPlatformAdapter {
  private tunOpen = false;
  private tunDescriptor: string | null = null;
  private serviceRunning = false;
  private permissionGranted = true;
  private currentNetwork: NetworkStateSnapshot = {
    kind: 'WIFI',
    metered: false,
    validated: true,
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

  // Test injection controls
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

  public emitNetworkChange(next: NetworkStateSnapshot): void {
    this.currentNetwork = next;
    for (const listener of this.networkListeners) {
      listener(next);
    }
  }
}
