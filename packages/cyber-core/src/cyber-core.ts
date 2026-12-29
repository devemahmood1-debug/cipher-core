import { AdapterRegistry, type AdapterDescriptor, type CompatibilityResult, type EncapsulationAdapterDescriptor, type ProtocolAdapterDescriptor, type ProtocolAdapterPlugin, type ProtocolAdapterContext, type TransportAdapterDescriptor, type EncapsulationId, type ProtocolId, type TransportId } from './adapters/index.js';
import { ConnectionManager, type BackoffConfig } from './connection/index.js';
import { DnsEngine, type DnsConfig } from './dns/index.js';
import { CoreError, CoreErrorCode, err, type Result } from './errors.js';
import { DiagnosticsEngine, type DiagnosticsOptions, type LogEntry, type LogLevel } from './diagnostics/index.js';
import { NetworkStateEngine, type NetworkSnapshot } from './network/index.js';
import { type CorePolicy } from './policy/index.js';
import { ResourceManager, type ResourceSnapshot } from './resources/index.js';
import { RoutingEngine, type RoutingEngineInput, type RoutingPlan } from './routing/index.js';
import { SecurityEngine } from './security/index.js';
import { TunnelEngine, type BackendKind, type TunnelBackendDriver, type TunnelEngineOptions, type TunnelState, type TransitionRecord } from './tunnel/index.js';
import { createNativeAttestationSessionId } from './tunnel/native-attestation.js';

export interface CyberCoreResourceLimits {
  readonly maxActiveResources?: number;
  readonly maxReleasedHistory?: number;
}

export interface CyberCoreOptions {
  readonly policy?: CorePolicy;
  readonly diagnostics?: DiagnosticsOptions;
  readonly resourceLimits?: CyberCoreResourceLimits;
  readonly tunnel?: Omit<TunnelEngineOptions, 'diagnostics' | 'resources'>;
  readonly backoff?: BackoffConfig;
}

export interface CyberCoreDisposeResult {
  readonly tunnel: Result<TunnelState>;
  readonly resources: {
    readonly released: number;
    readonly failures: number;
    readonly errors: readonly CoreError[];
  };
}

/**
 * Public composition root for the platform-neutral CYBER Core.
 *
 * This class wires existing engines together; it does not implement a VPN
 * protocol, create sockets/TUN devices, install OS routes, or attest a backend.
 * A missing backend fails closed. A caller-supplied JavaScript REAL backend is
 * rejected by TunnelEngine until a trusted native attestation bridge exists.
 */
export class CyberCore {
  private readonly adapterRegistry: AdapterRegistry;
  private readonly protocolPlugins = new Map<ProtocolId, ProtocolAdapterPlugin<unknown>>();
  private readonly diagnostics: DiagnosticsEngine;
  private readonly resources: ResourceManager;
  private readonly tunnel: TunnelEngine;
  private readonly security: SecurityEngine;
  private readonly network: NetworkStateEngine;
  private readonly routing: RoutingEngine;
  private readonly dns: DnsEngine;
  private readonly connection: ConnectionManager;

  private readonly subscriptions = new Set<() => void>();
  private disposed = false;
  private sessionEpoch = 0;
  private disposePromise: Promise<CyberCoreDisposeResult> | null = null;

  constructor(options: CyberCoreOptions = {}) {
    this.adapterRegistry = new AdapterRegistry();
    this.diagnostics = new DiagnosticsEngine(options.diagnostics);
    this.resources = new ResourceManager(
      options.resourceLimits?.maxActiveResources,
      options.resourceLimits?.maxReleasedHistory
    );
    this.network = new NetworkStateEngine();
    this.tunnel = new TunnelEngine({
      ...options.tunnel,
      diagnostics: this.diagnostics,
      resources: this.resources,
    });
    this.security = new SecurityEngine(options.policy, { diagnostics: this.diagnostics });
    this.routing = new RoutingEngine();
    this.dns = new DnsEngine();
    this.connection = new ConnectionManager(this.tunnel, options.backoff, this.network);
  }

  public isDisposed(): boolean {
    return this.disposed;
  }

  public getState(): TunnelState {
    return this.tunnel.getState();
  }

  public getPolicy(): CorePolicy {
    return this.security.getPolicy();
  }

  public getNetworkSnapshot(): NetworkSnapshot {
    return this.network.getSnapshot();
  }

  public isTrafficBlocked(): boolean {
    return this.network.isTrafficBlocked();
  }

  public getConnectionMode(): BackendKind | null {
    return this.tunnel.getConnectionMode();
  }

  public getLastError(): ReturnType<TunnelEngine['getLastError']> {
    return this.tunnel.getLastError();
  }

  public getActiveBackendId(): string | null {
    return this.tunnel.getActiveBackendId();
  }

  public getTunnelHistory(): readonly TransitionRecord[] {
    return this.tunnel.getHistory();
  }

  public getResourceSnapshot(): ResourceSnapshot {
    return this.resources.snapshot();
  }

  public getDiagnosticsEntries(level?: LogLevel): readonly LogEntry[] {
    return this.diagnostics.getEntries(level);
  }

  public getRedactedDiagnosticsExport(): string {
    return this.diagnostics.getRedactedExport();
  }

  public getReconnectAttemptCount(): number {
    return this.connection.getAttemptCount();
  }

  public subscribe(
    listener: (state: TunnelState, record: TransitionRecord) => void
  ): () => void {
    this.assertActive();
    const unsubscribe = this.tunnel.subscribe(listener);
    this.subscriptions.add(unsubscribe);
    return () => {
      if (this.subscriptions.delete(unsubscribe)) unsubscribe();
    };
  }

  public onDeviceSleep(): void {
    this.assertActive();
    this.connection.onDeviceSleep();
  }

  public onDeviceResume(): void {
    this.assertActive();
    this.connection.onDeviceResume();
  }

  public onNetworkLoss(): Result<TunnelState> {
    this.assertActive();
    return this.connection.onNetworkLoss();
  }

  public reconnectWithBackoff(
    options: Parameters<ConnectionManager['reconnectWithBackoff']>[0]
  ): ReturnType<ConnectionManager['reconnectWithBackoff']> {
    this.assertActive();
    return this.connection.reconnectWithBackoff(options);
  }

  public registerProtocolAdapter<TConfig>(plugin: ProtocolAdapterPlugin<TConfig>): void {
    this.assertActive();
    if (!plugin || typeof plugin.validateConfig !== 'function' ||
        typeof plugin.createBackendDriver !== 'function') {
      throw new TypeError('Protocol adapter plugin must provide validateConfig and createBackendDriver.');
    }

    const protocol = plugin.descriptor.protocol;
    this.adapterRegistry.registerProtocol(plugin.descriptor);
    const descriptor = this.adapterRegistry.list().find(
      (candidate): candidate is ProtocolAdapterDescriptor =>
        candidate.kind === 'PROTOCOL' && candidate.protocol === protocol
    );
    if (!descriptor) {
      throw new CoreError(
        CoreErrorCode.INVALID_CONFIG,
        'Protocol adapter descriptor could not be registered.'
      );
    }

    // Snapshot immutable metadata while retaining the plugin's method receiver.
    // The host application still owns/trusts the plugin implementation itself.
    const registeredPlugin: ProtocolAdapterPlugin<unknown> = Object.freeze({
      descriptor,
      validateConfig: (input: unknown) => plugin.validateConfig(input),
      createBackendDriver: (config: unknown, context: ProtocolAdapterContext) =>
        plugin.createBackendDriver(config as TConfig, context),
    });
    this.protocolPlugins.set(descriptor.protocol, registeredPlugin);
  }

  public validateProtocolConfig(protocol: ProtocolId, input: unknown): Result<unknown> {
    this.assertActive();
    const plugin = this.protocolPlugins.get(protocol);
    if (!plugin) {
      return err(new CoreError(
        CoreErrorCode.BACKEND_NOT_IMPLEMENTED,
        `No protocol adapter is registered for ${protocol}.`
      ));
    }
    try {
      const result = plugin.validateConfig(input);
      if (!result || typeof result !== 'object' || typeof result.ok !== 'boolean') {
        return err(new CoreError(
          CoreErrorCode.COMPONENT_CRASH,
          `Protocol adapter ${plugin.descriptor.id} returned an invalid configuration result.`
        ));
      }
      return result;
    } catch {
      return err(new CoreError(
        CoreErrorCode.COMPONENT_CRASH,
        `Protocol adapter ${plugin.descriptor.id} threw while validating its configuration.`
      ));
    }
  }

  public async connectWithProtocol(
    protocol: ProtocolId,
    protocolTransport: TransportId,
    config: unknown,
    options: {
      readonly encapsulation?: EncapsulationId;
      readonly outerTransport?: TransportId;
      readonly timeoutMs?: number;
    } = {}
  ): Promise<Result<TunnelState>> {
    this.assertActive();

    const plugin = this.protocolPlugins.get(protocol);
    if (!plugin) {
      return err(new CoreError(
        CoreErrorCode.BACKEND_NOT_IMPLEMENTED,
        `No executable protocol adapter is registered for ${protocol}.`
      ));
    }

    if (plugin.descriptor.status !== 'IMPLEMENTED_AND_TESTED') {
      return err(new CoreError(
        CoreErrorCode.BACKEND_NOT_IMPLEMENTED,
        `Protocol adapter ${plugin.descriptor.id} is not declared as implemented and tested.`
      ));
    }

    const compatibility = this.adapterRegistry.resolve(
      protocol,
      protocolTransport,
      options.encapsulation,
      options.outerTransport
    );
    if (!compatibility.compatible) {
      return err(new CoreError(
        CoreErrorCode.INVALID_CONFIG,
        `Requested protocol/transport combination is incompatible (${compatibility.reason}).`
      ));
    }

    const validation = this.validateProtocolConfig(protocol, config);
    if (!validation.ok) return err(validation.error);

    if (this.sessionEpoch >= Number.MAX_SAFE_INTEGER) {
      return err(new CoreError(
        CoreErrorCode.INVALID_CONFIG,
        'Protocol session epoch is exhausted; create a new CYBER Core instance.'
      ));
    }

    let sessionId: string;
    try {
      sessionId = createNativeAttestationSessionId();
    } catch {
      return err(new CoreError(
        CoreErrorCode.CRYPTO_UNAVAILABLE,
        'Secure random generation is unavailable for protocol session binding.'
      ));
    }

    this.sessionEpoch += 1;
    const context: ProtocolAdapterContext = Object.freeze({
      protocol,
      protocolTransport,
      sessionId,
      sessionEpoch: this.sessionEpoch,
      networkGeneration: this.network.getSnapshot().lastSeq,
      ...(options.encapsulation ? { encapsulation: options.encapsulation } : {}),
      ...(options.outerTransport ? { outerTransport: options.outerTransport } : {}),
    });

    let driverResult: Result<TunnelBackendDriver>;
    try {
      driverResult = await plugin.createBackendDriver(validation.value, context);
    } catch {
      return err(new CoreError(
        CoreErrorCode.COMPONENT_CRASH,
        `Protocol adapter ${plugin.descriptor.id} threw while creating its backend driver.`
      ));
    }

    if (!driverResult || typeof driverResult !== 'object' ||
        typeof driverResult.ok !== 'boolean') {
      return err(new CoreError(
        CoreErrorCode.COMPONENT_CRASH,
        `Protocol adapter ${plugin.descriptor.id} returned an invalid backend result.`
      ));
    }
    if (!driverResult.ok) return err(driverResult.error);

    const driver = driverResult.value as unknown;
    if (!driver || typeof driver !== 'object' ||
        typeof (driver as TunnelBackendDriver).backendId !== 'string' ||
        typeof (driver as TunnelBackendDriver).prepare !== 'function' ||
        typeof (driver as TunnelBackendDriver).connect !== 'function' ||
        typeof (driver as TunnelBackendDriver).verifyHandshake !== 'function' ||
        typeof (driver as TunnelBackendDriver).teardown !== 'function' ||
        !['REAL', 'SIMULATED_OFFLINE'].includes((driver as TunnelBackendDriver).kind)) {
      return err(new CoreError(
        CoreErrorCode.COMPONENT_CRASH,
        `Protocol adapter ${plugin.descriptor.id} returned a malformed backend driver.`
      ));
    }
    if ((driver as TunnelBackendDriver).backendId !== plugin.descriptor.id) {
      return err(new CoreError(
        CoreErrorCode.INVALID_CONFIG,
        'Protocol adapter returned a backend driver with a mismatched backend ID.'
      ));
    }

    // TunnelEngine remains the sole authority for connection state and rejects
    // JavaScript REAL drivers until native backend attestation is available.
    return this.tunnel.connect(driver as TunnelBackendDriver, options.timeoutMs);
  }

  public registerProtocol(descriptor: ProtocolAdapterDescriptor): void {
    this.assertActive();
    this.adapterRegistry.registerProtocol(descriptor);
  }

  public registerTransport(descriptor: TransportAdapterDescriptor): void {
    this.assertActive();
    this.adapterRegistry.registerTransport(descriptor);
  }

  public registerEncapsulation(descriptor: EncapsulationAdapterDescriptor): void {
    this.assertActive();
    this.adapterRegistry.registerEncapsulation(descriptor);
  }

  public listAdapters(): readonly AdapterDescriptor[] {
    return this.adapterRegistry.list();
  }

  public resolveAdapter(
    protocol: ProtocolId,
    protocolTransport: TransportId,
    encapsulation?: EncapsulationId,
    outerTransport?: TransportId
  ): CompatibilityResult {
    return this.adapterRegistry.resolve(protocol, protocolTransport, encapsulation, outerTransport);
  }

  public updatePolicy(candidate: unknown): Result<CorePolicy> {
    this.assertActive();
    return this.security.updatePolicy(candidate);
  }

  public buildRoutingPlan(input: RoutingEngineInput): Result<RoutingPlan> {
    return this.routing.buildPlan(input);
  }

  public validateDnsConfig(config: DnsConfig): Result<DnsConfig> {
    return this.dns.validateConfig(config);
  }

  public connect(
    backend?: TunnelBackendDriver | null,
    timeoutMs?: number
  ): Promise<Result<TunnelState>> {
    this.assertActive();
    return this.tunnel.connect(backend, timeoutMs);
  }

  public disconnect(reason = 'Application requested disconnect'): Promise<Result<TunnelState>> {
    if (this.disposePromise) {
      return this.disposePromise.then((result) => result.tunnel);
    }
    return this.tunnel.disconnect(reason);
  }

  /**
   * Idempotent terminal teardown. Concurrent callers share the same promise.
   * It cancels reconnect attempts, disconnects the tunnel, disposes network
   * state and resources, and clears registered diagnostic redaction secrets.
   */
  public dispose(): Promise<CyberCoreDisposeResult> {
    if (this.disposePromise) return this.disposePromise;

    this.disposed = true;
    this.connection.cancelRetries();
    for (const unsubscribe of this.subscriptions) unsubscribe();
    this.subscriptions.clear();

    this.disposePromise = (async (): Promise<CyberCoreDisposeResult> => {
      let tunnel: Result<TunnelState> | null = null;
      let resourceSummary: Awaited<ReturnType<ResourceManager['dispose']>> | null = null;
      let teardownError: unknown;

      try {
        tunnel = await this.tunnel.disconnect('CYBER Core disposal');
      } catch (error) {
        teardownError = error;
      }

      this.network.dispose();

      try {
        resourceSummary = await this.resources.dispose();
      } catch (error) {
        teardownError ??= error;
      }

      this.diagnostics.clearRegisteredSecrets();

      if (teardownError !== undefined) throw teardownError;
      if (!tunnel || !resourceSummary) {
        throw new Error('CYBER Core teardown did not complete all required cleanup stages.');
      }

      return Object.freeze({
        tunnel,
        resources: Object.freeze({
          released: resourceSummary.released,
          failures: resourceSummary.failures,
          errors: Object.freeze([...resourceSummary.errors]),
        }),
      });
    })();

    return this.disposePromise;
  }

  private assertActive(): void {
    if (this.disposed) {
      throw new CoreError(
        CoreErrorCode.RESOURCE_DISPOSED,
        'CYBER Core instance has been disposed and cannot perform new operations.'
      );
    }
  }
}
