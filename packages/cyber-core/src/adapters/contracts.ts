import type { Result } from '../errors.js';
import type { TunnelBackendDriver } from '../tunnel/index.js';
import type { EncapsulationId, ProtocolAdapterDescriptor, ProtocolId, TransportId } from './index.js';

export interface ProtocolAdapterContext {
  readonly protocol: ProtocolId;
  /** Native/inner transport used by the VPN protocol itself. */
  readonly protocolTransport: TransportId;
  /** Optional encapsulation around the protocol's native traffic. */
  readonly encapsulation?: EncapsulationId;
  /** Separate outer transport carrying encapsulated traffic. */
  readonly outerTransport?: TransportId;
}

/**
 * Trusted application-code extension point for a protocol implementation.
 *
 * Adapter code executes in the host application's process; it is not sandboxed.
 * Its descriptor and self-reported status are metadata, not proof of support.
 * A returned REAL driver is still rejected by TunnelEngine until a trusted
 * native attestation bridge is implemented.
 */
export interface ProtocolAdapterPlugin<TConfig = unknown> {
  readonly descriptor: ProtocolAdapterDescriptor;
  validateConfig(input: unknown): Result<TConfig>;
  createBackendDriver(
    config: TConfig,
    context: ProtocolAdapterContext
  ): Promise<Result<TunnelBackendDriver>> | Result<TunnelBackendDriver>;
}
