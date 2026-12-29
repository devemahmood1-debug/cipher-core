/**
 * CYBER adapter catalog.
 *
 * This registry is metadata-only. It never loads, executes, authenticates,
 * or attests adapter code. Runtime trust is owned by the native backend
 * attestation boundary, not by third-party metadata.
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
  /** Informational declaration only; never proof of implementation or trust. */
  readonly status: AdapterImplementationStatus;
}

export interface ProtocolAdapterDescriptor extends AdapterDescriptorBase {
  readonly kind: 'PROTOCOL';
  readonly protocol: ProtocolId;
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
  | { readonly compatible: true; readonly executable: false; readonly reason: 'COMPATIBLE_BUT_NOT_ATTESTED' }
  | { readonly compatible: false; readonly executable: false; readonly reason: 'UNKNOWN_PROTOCOL' | 'UNKNOWN_TRANSPORT' | 'PROTOCOL_TRANSPORT_MISMATCH' | 'UNKNOWN_ENCAPSULATION' | 'ENCAPSULATION_MISMATCH' };

const ID_PATTERN = /^[a-z][a-z0-9-]{1,63}$/;
const SEMVER_PATTERN = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const PROTOCOLS: readonly string[] = ['WIREGUARD', 'OPENVPN', 'IKEV2_IPSEC'];
const TRANSPORTS: readonly string[] = ['UDP', 'TCP', 'WEBSOCKET', 'TLS', 'HTTP2'];
const ENCAPSULATIONS: readonly string[] = ['WSTUNNEL', 'WEBSOCKET_TLS', 'HTTP2_TUNNEL'];
const STATUSES: readonly string[] = [
  'IMPLEMENTED_AND_TESTED',
  'IMPLEMENTED_UNVERIFIED',
  'CONFIG_VALIDATION_ONLY',
  'ARCHITECTURE_ONLY',
  'UNAVAILABLE',
];

function assertUnique(values: readonly string[], label: string): void {
  if (new Set(values).size !== values.length) {
    throw new TypeError(`Duplicate entries in ${label}.`);
  }
}

function validateDescriptor(descriptor: AdapterDescriptor): void {
  if (!descriptor || typeof descriptor !== 'object') {
    throw new TypeError('Adapter descriptor must be an object.');
  }
  if (typeof descriptor.id !== 'string' || !ID_PATTERN.test(descriptor.id)) {
    throw new TypeError('Adapter id must be a lowercase stable identifier.');
  }
  if (typeof descriptor.version !== 'string' || !SEMVER_PATTERN.test(descriptor.version)) {
    throw new TypeError(`Adapter ${descriptor.id} must declare a semantic version.`);
  }
  if (!STATUSES.includes(descriptor.status)) {
    throw new TypeError(`Adapter ${descriptor.id} has an invalid implementation status.`);
  }

  if (descriptor.kind === 'PROTOCOL') {
    if (!PROTOCOLS.includes(descriptor.protocol)) {
      throw new TypeError('Unknown protocol identifier.');
    }
    if (!Array.isArray(descriptor.supportedTransports) ||
        descriptor.supportedTransports.length === 0 ||
        descriptor.supportedTransports.some((value) => !TRANSPORTS.includes(value))) {
      throw new TypeError('Protocol adapters must declare known compatible transports.');
    }
    assertUnique(descriptor.supportedTransports, 'supportedTransports');
  } else if (descriptor.kind === 'TRANSPORT') {
    if (!TRANSPORTS.includes(descriptor.transport)) {
      throw new TypeError('Unknown transport identifier.');
    }
    if (!Array.isArray(descriptor.compatibleProtocols) ||
        descriptor.compatibleProtocols.length === 0 ||
        descriptor.compatibleProtocols.some((value) => !PROTOCOLS.includes(value))) {
      throw new TypeError('Transport adapters must declare known compatible protocols.');
    }
    assertUnique(descriptor.compatibleProtocols, 'compatibleProtocols');
    if (descriptor.mode !== 'DATAGRAM' && descriptor.mode !== 'STREAM') {
      throw new TypeError('Transport mode must be DATAGRAM or STREAM.');
    }
  } else if (descriptor.kind === 'ENCAPSULATION') {
    if (!ENCAPSULATIONS.includes(descriptor.encapsulation)) {
      throw new TypeError('Unknown encapsulation identifier.');
    }
    if (!Array.isArray(descriptor.compatibleProtocols) ||
        descriptor.compatibleProtocols.length === 0 ||
        descriptor.compatibleProtocols.some((value) => !PROTOCOLS.includes(value)) ||
        !Array.isArray(descriptor.underlyingTransports) ||
        descriptor.underlyingTransports.length === 0 ||
        descriptor.underlyingTransports.some((value) => !TRANSPORTS.includes(value))) {
      throw new TypeError('Encapsulation adapters must declare known protocol and transport compatibility.');
    }
    assertUnique(descriptor.compatibleProtocols, 'compatibleProtocols');
    assertUnique(descriptor.underlyingTransports, 'underlyingTransports');
  } else {
    throw new TypeError('Unknown adapter kind.');
  }
}

/**
 * Metadata-only compatibility registry.
 *
 * Even a descriptor claiming IMPLEMENTED_AND_TESTED cannot make a component
 * executable. A separately verified native backend attestation mechanism
 * must establish the actual data-plane session before CONNECTED is possible.
 */
export class AdapterRegistry {
  private readonly protocols = new Map<ProtocolId, ProtocolAdapterDescriptor>();
  private readonly transports = new Map<TransportId, TransportAdapterDescriptor>();
  private readonly encapsulations = new Map<EncapsulationId, EncapsulationAdapterDescriptor>();

  public registerProtocol(descriptor: ProtocolAdapterDescriptor): void {
    validateDescriptor(descriptor);
    if (this.protocols.has(descriptor.protocol)) {
      throw new TypeError(`Protocol already registered: ${descriptor.protocol}`);
    }
    this.protocols.set(descriptor.protocol, Object.freeze({
      ...descriptor,
      supportedTransports: Object.freeze([...descriptor.supportedTransports]),
    }));
  }

  public registerTransport(descriptor: TransportAdapterDescriptor): void {
    validateDescriptor(descriptor);
    if (this.transports.has(descriptor.transport)) {
      throw new TypeError(`Transport already registered: ${descriptor.transport}`);
    }
    this.transports.set(descriptor.transport, Object.freeze({
      ...descriptor,
      compatibleProtocols: Object.freeze([...descriptor.compatibleProtocols]),
    }));
  }

  public registerEncapsulation(descriptor: EncapsulationAdapterDescriptor): void {
    validateDescriptor(descriptor);
    if (this.encapsulations.has(descriptor.encapsulation)) {
      throw new TypeError(`Encapsulation already registered: ${descriptor.encapsulation}`);
    }
    this.encapsulations.set(descriptor.encapsulation, Object.freeze({
      ...descriptor,
      compatibleProtocols: Object.freeze([...descriptor.compatibleProtocols]),
      underlyingTransports: Object.freeze([...descriptor.underlyingTransports]),
    }));
  }

  /**
   * protocolTransport is the protocol's native/inner transport. When an
   * encapsulation is selected, outerTransport is the separate transport
   * carrying the encapsulated traffic (e.g. WireGuard UDP inside WSTunnel/TCP).
   */
  public resolve(
    protocol: ProtocolId,
    protocolTransport: TransportId,
    encapsulation?: EncapsulationId,
    outerTransport?: TransportId
  ): CompatibilityResult {
    const protocolAdapter = this.protocols.get(protocol);
    if (!protocolAdapter) {
      return { compatible: false, executable: false, reason: 'UNKNOWN_PROTOCOL' };
    }

    const innerTransportAdapter = this.transports.get(protocolTransport);
    if (!innerTransportAdapter) {
      return { compatible: false, executable: false, reason: 'UNKNOWN_TRANSPORT' };
    }
    if (!protocolAdapter.supportedTransports.includes(protocolTransport) ||
        !innerTransportAdapter.compatibleProtocols.includes(protocol)) {
      return { compatible: false, executable: false, reason: 'PROTOCOL_TRANSPORT_MISMATCH' };
    }

    if (!encapsulation) {
      if (outerTransport !== undefined) {
        return { compatible: false, executable: false, reason: 'ENCAPSULATION_MISMATCH' };
      }
      return { compatible: true, executable: false, reason: 'COMPATIBLE_BUT_NOT_ATTESTED' };
    }

    const encapsulationAdapter = this.encapsulations.get(encapsulation);
    if (!encapsulationAdapter) {
      return { compatible: false, executable: false, reason: 'UNKNOWN_ENCAPSULATION' };
    }
    if (!outerTransport) {
      return { compatible: false, executable: false, reason: 'ENCAPSULATION_MISMATCH' };
    }

    const outerTransportAdapter = this.transports.get(outerTransport);
    if (!outerTransportAdapter) {
      return { compatible: false, executable: false, reason: 'UNKNOWN_TRANSPORT' };
    }
    if (!encapsulationAdapter.compatibleProtocols.includes(protocol) ||
        !encapsulationAdapter.underlyingTransports.includes(outerTransport) ||
        !outerTransportAdapter.compatibleProtocols.includes(protocol)) {
      return { compatible: false, executable: false, reason: 'ENCAPSULATION_MISMATCH' };
    }

    // protocolTransport is the protocol's native/inner transport (e.g. UDP
    // for WireGuard); outerTransport is the stream/datagram carrying the
    // encapsulated traffic (e.g. TCP for a WSTunnel adapter).
    return { compatible: true, executable: false, reason: 'COMPATIBLE_BUT_NOT_ATTESTED' };
  }

  public list(): readonly AdapterDescriptor[] {
    return Object.freeze([
      ...this.protocols.values(),
      ...this.transports.values(),
      ...this.encapsulations.values(),
    ]);
  }
}

export * from './contracts.js';
