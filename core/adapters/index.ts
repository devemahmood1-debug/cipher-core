/**
 * CYBER adapter catalog.
 *
 * This registry describes declared compatibility only. It does not load,
 * execute, authenticate, or attest third-party adapter code.
 */
export type AdapterImplementationStatus =
  | 'IMPLEMENTED_AND_TESTED'
  | 'IMPLEMENTED_UNVERIFIED'
  | 'CONFIG_VALIDATION_ONLY'
  | 'ARCHITECTURE_ONLY'
  | 'UNAVAILABLE';

export type ProtocolId = 'WIREGUARD' | 'OPENVPN' | 'IKEV2_IPSEC';
export type TransportId = 'UDP' | 'TCP' | 'WEBSOCKET' | 'TLS' | 'HTTP2';
export type EncapsulationId = 'WSTUNNEL' | 'WEBSOCKET_TLS' | 'HTTP2_TUNNEL';

export interface AdapterDescriptorBase {
  readonly id: string;
  readonly version: string;
  readonly status: AdapterImplementationStatus;
}

export interface ProtocolAdapterDescriptor extends AdapterDescriptorBase {
  readonly kind: 'PROTOCOL';
  readonly protocol: ProtocolId;
  /** Transports explicitly supported by this protocol implementation. */
  readonly supportedTransports: readonly TransportId[];
}

export interface TransportAdapterDescriptor extends AdapterDescriptorBase {
  readonly kind: 'TRANSPORT';
  readonly transport: TransportId;
  readonly mode: 'DATAGRAM' | 'STREAM';
  readonly compatibleProtocols: readonly ProtocolId[];
}

export interface EncapsulationAdapterDescriptor extends AdapterDescriptorBase {
  readonly kind: 'ENCAPSULATION';
  readonly encapsulation: EncapsulationId;
  readonly compatibleProtocols: readonly ProtocolId[];
  readonly underlyingTransports: readonly TransportId[];
}

export type AdapterDescriptor =
  | ProtocolAdapterDescriptor
  | TransportAdapterDescriptor
  | EncapsulationAdapterDescriptor;

export type CompatibilityResult =
  | { readonly compatible: true; readonly executable: boolean; readonly reason: 'COMPATIBLE' | 'IMPLEMENTATION_NOT_VERIFIED' }
  | { readonly compatible: false; readonly executable: false; readonly reason: 'UNKNOWN_PROTOCOL' | 'UNKNOWN_TRANSPORT' | 'PROTOCOL_TRANSPORT_MISMATCH' | 'UNKNOWN_ENCAPSULATION' | 'ENCAPSULATION_MISMATCH' };

const ID_PATTERN = /^[a-z][a-z0-9-]{1,63}$/;
const SEMVER_PATTERN = /^(0|[1-9]\\d*)\\.(0|[1-9]\\d*)\\.(0|[1-9]\\d*)(?:-[0-9A-Za-z.-]+)?(?:\\+[0-9A-Za-z.-]+)?$/;

function validateDescriptor(descriptor: AdapterDescriptor): void {
  if (!descriptor || typeof descriptor !== 'object') {
    throw new TypeError('Adapter descriptor must be an object.');
  }
  if (!ID_PATTERN.test(descriptor.id)) {
    throw new TypeError('Adapter id must be a lowercase stable identifier.');
  }
  if (!SEMVER_PATTERN.test(descriptor.version)) {
    throw new TypeError(`Adapter ${descriptor.id} must declare a semantic version.`);
  }
  if (!Array.isArray(descriptor.status) && ![
    'IMPLEMENTED_AND_TESTED',
    'IMPLEMENTED_UNVERIFIED',
    'CONFIG_VALIDATION_ONLY',
    'ARCHITECTURE_ONLY',
    'UNAVAILABLE',
  ].includes(descriptor.status)) {
    throw new TypeError(`Adapter ${descriptor.id} has an invalid implementation status.`);
  }
  if (descriptor.kind === 'PROTOCOL') {
    if (!Array.isArray(descriptor.supportedTransports) || descriptor.supportedTransports.length === 0) {
      throw new TypeError('Protocol adapters must declare at least one compatible transport.');
    }
  } else if (descriptor.kind === 'TRANSPORT') {
    if (!Array.isArray(descriptor.compatibleProtocols) || descriptor.compatibleProtocols.length === 0) {
      throw new TypeError('Transport adapters must declare compatible protocols.');
    }
    if (descriptor.mode !== 'DATAGRAM' && descriptor.mode !== 'STREAM') {
      throw new TypeError('Transport mode must be DATAGRAM or STREAM.');
    }
  } else if (descriptor.kind === 'ENCAPSULATION') {
    if (!Array.isArray(descriptor.compatibleProtocols) || descriptor.compatibleProtocols.length === 0 ||
        !Array.isArray(descriptor.underlyingTransports) || descriptor.underlyingTransports.length === 0) {
      throw new TypeError('Encapsulation adapters must declare protocol and transport compatibility.');
    }
  } else {
    throw new TypeError('Unknown adapter kind.');
  }
}

/**
 * Metadata-only compatibility registry. Registration never means the adapter
 * is trusted or executable; production execution requires a separately
 * verified native integration and the core's backend attestation boundary.
 */
export class AdapterRegistry {
  private readonly protocols = new Map<ProtocolId, ProtocolAdapterDescriptor>();
  private readonly transports = new Map<TransportId, TransportAdapterDescriptor>();
  private readonly encapsulations = new Map<EncapsulationId, EncapsulationAdapterDescriptor>();

  public registerProtocol(descriptor: ProtocolAdapterDescriptor): void {
    validateDescriptor(descriptor);
    if (this.protocols.has(descriptor.protocol)) throw new TypeError(`Protocol already registered: ${descriptor.protocol}`);
    this.protocols.set(descriptor.protocol, Object.freeze({ ...descriptor, supportedTransports: Object.freeze([...descriptor.supportedTransports]) }));
  }

  public registerTransport(descriptor: TransportAdapterDescriptor): void {
    validateDescriptor(descriptor);
    if (this.transports.has(descriptor.transport)) throw new TypeError(`Transport already registered: ${descriptor.transport}`);
    this.transports.set(descriptor.transport, Object.freeze({ ...descriptor, compatibleProtocols: Object.freeze([...descriptor.compatibleProtocols]) }));
  }

  public registerEncapsulation(descriptor: EncapsulationAdapterDescriptor): void {
    validateDescriptor(descriptor);
    if (this.encapsulations.has(descriptor.encapsulation)) throw new TypeError(`Encapsulation already registered: ${descriptor.encapsulation}`);
    this.encapsulations.set(descriptor.encapsulation, Object.freeze({
      ...descriptor,
      compatibleProtocols: Object.freeze([...descriptor.compatibleProtocols]),
      underlyingTransports: Object.freeze([...descriptor.underlyingTransports]),
    }));
  }

  public resolve(protocol: ProtocolId, transport: TransportId, encapsulation?: EncapsulationId): CompatibilityResult {
    const protocolAdapter = this.protocols.get(protocol);
    if (!protocolAdapter) return { compatible: false, executable: false, reason: 'UNKNOWN_PROTOCOL' };
    const transportAdapter = this.transports.get(transport);
    if (!transportAdapter) return { compatible: false, executable: false, reason: 'UNKNOWN_TRANSPORT' };
    if (!protocolAdapter.supportedTransports.includes(transport) ||
        !transportAdapter.compatibleProtocols.includes(protocol)) {
      return { compatible: false, executable: false, reason: 'PROTOCOL_TRANSPORT_MISMATCH' };
    }

    let statuses: AdapterImplementationStatus[] = [protocolAdapter.status, transportAdapter.status];
    if (encapsulation) {
      const encapsulationAdapter = this.encapsulations.get(encapsulation);
      if (!encapsulationAdapter) return { compatible: false, executable: false, reason: 'UNKNOWN_ENCAPSULATION' };
      if (!encapsulationAdapter.compatibleProtocols.includes(protocol) ||
          !encapsulationAdapter.underlyingTransports.includes(transport)) {
        return { compatible: false, executable: false, reason: 'ENCAPSULATION_MISMATCH' };
      }
      statuses = [...statuses, encapsulationAdapter.status];
    }

    const executable = statuses.every((status) => status === 'IMPLEMENTED_AND_TESTED');
    return executable
      ? { compatible: true, executable: true, reason: 'COMPATIBLE' }
      : { compatible: true, executable: false, reason: 'IMPLEMENTATION_NOT_VERIFIED' };
  }

  public list(): readonly AdapterDescriptor[] {
    return Object.freeze([
      ...this.protocols.values(),
      ...this.transports.values(),
      ...this.encapsulations.values(),
    ]);
  }
}
