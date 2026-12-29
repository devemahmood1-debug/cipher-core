/**
 * AARAG VPN CORE — Server Configuration Engine
 *
 * Strictly manages offline, schema-validated server configuration records for
 * future use. Does NOT ship fake live servers or perform network reachability checks.
 */

import { CoreError, CoreErrorCode, Result, err, ok } from '../errors';
import { computeConfigFingerprint } from '../policy';
import { validatePublicKey } from '../keys';
import { parseIp } from '../routing';

export type ServerHealthState = 'UNVERIFIED_OFFLINE' | 'UNREACHABLE' | 'DEGRADED' | 'VERIFIED';

export interface ServerConfigRecord {
  readonly serverId: string;
  readonly country: string;
  readonly city: string;
  readonly endpoint: string;
  readonly publicKey: string;
  readonly protocol: 'WIREGUARD';
  readonly supportedIpVersions: readonly (4 | 6)[];
  readonly mtu: number;
  readonly healthState: ServerHealthState;
  readonly lastVerifiedTimestamp: number | null;
  readonly configurationVersion: number;
  readonly integrityFingerprint: string;
}

const SERVER_ID_REGEX = /^[a-z0-9][a-z0-9-]{2,48}$/;
const HOSTNAME_REGEX = /^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$/;

export function parseEndpoint(endpoint: string): Result<{ host: string; port: number }> {
  if (typeof endpoint !== 'string' || endpoint.trim() !== endpoint || endpoint.length === 0) {
    return err(new CoreError(CoreErrorCode.INVALID_ENDPOINT, 'Endpoint must be a non-empty trimmed string.'));
  }
  if (/\s/.test(endpoint)) {
    return err(new CoreError(CoreErrorCode.INVALID_ENDPOINT, 'Endpoint must not contain whitespace.'));
  }

  let host: string;
  let portStr: string;

  if (endpoint.startsWith('[')) {
    const closeIdx = endpoint.indexOf(']');
    if (closeIdx === -1 || endpoint[closeIdx + 1] !== ':') {
      return err(
        new CoreError(CoreErrorCode.INVALID_ENDPOINT, `Malformed bracketed IPv6 endpoint: "${endpoint}".`)
      );
    }
    host = endpoint.slice(1, closeIdx);
    portStr = endpoint.slice(closeIdx + 2);
    const v6 = parseIp(host);
    if (!v6.ok || v6.value.family !== 6) {
      return err(new CoreError(CoreErrorCode.INVALID_ENDPOINT, `Invalid IPv6 host in endpoint: "${endpoint}".`));
    }
  } else {
    const lastColon = endpoint.lastIndexOf(':');
    if (lastColon === -1 || endpoint.indexOf(':') !== lastColon) {
      return err(
        new CoreError(CoreErrorCode.INVALID_ENDPOINT, `Endpoint must use host:port format: "${endpoint}".`)
      );
    }
    host = endpoint.slice(0, lastColon);
    portStr = endpoint.slice(lastColon + 1);
    const v4 = parseIp(host);
    if (!(v4.ok && v4.value.family === 4) && !HOSTNAME_REGEX.test(host)) {
      return err(new CoreError(CoreErrorCode.INVALID_ENDPOINT, `Invalid host or IPv4 in endpoint: "${endpoint}".`));
    }
  }

  if (!/^[1-9][0-9]{0,4}$/.test(portStr)) {
    return err(new CoreError(CoreErrorCode.INVALID_ENDPOINT, `Invalid port "${portStr}" in endpoint.`));
  }
  const port = Number(portStr);
  if (port < 1 || port > 65535) {
    return err(new CoreError(CoreErrorCode.INVALID_ENDPOINT, `Port ${port} out of range (1..65535).`));
  }

  return ok({ host, port });
}

export function computeServerFingerprint(
  record: Omit<ServerConfigRecord, 'integrityFingerprint'>
): string {
  return computeConfigFingerprint({
    serverId: record.serverId,
    country: record.country,
    city: record.city,
    endpoint: record.endpoint,
    publicKey: record.publicKey,
    protocol: record.protocol,
    supportedIpVersions: record.supportedIpVersions,
    mtu: record.mtu,
    configurationVersion: record.configurationVersion,
  });
}

export function validateServerConfig(candidate: unknown): Result<ServerConfigRecord> {
  if (!candidate || typeof candidate !== 'object' || Array.isArray(candidate)) {
    return err(new CoreError(CoreErrorCode.SERVER_INVALID, 'Server config must be a JSON object.'));
  }

  const r = candidate as Record<string, unknown>;

  // Reject prototype pollution keys
  if (Object.prototype.hasOwnProperty.call(r, '__proto__') || Object.prototype.hasOwnProperty.call(r, 'constructor')) {
    return err(new CoreError(CoreErrorCode.TAMPER_DETECTED, 'Forbidden prototype key detected in server config.'));
  }

  if (typeof r.serverId !== 'string' || !SERVER_ID_REGEX.test(r.serverId)) {
    return err(new CoreError(CoreErrorCode.SERVER_INVALID, `Invalid serverId: "${String(r.serverId)}".`));
  }

  if (typeof r.country !== 'string' || r.country.trim().length < 2 || r.country.length > 64) {
    return err(new CoreError(CoreErrorCode.SERVER_INVALID, 'Invalid country field.'));
  }

  if (typeof r.city !== 'string' || r.city.trim().length < 2 || r.city.length > 64) {
    return err(new CoreError(CoreErrorCode.SERVER_INVALID, 'Invalid city field.'));
  }

  if (typeof r.endpoint !== 'string') {
    return err(new CoreError(CoreErrorCode.INVALID_ENDPOINT, 'Endpoint must be a string.'));
  }
  const ep = parseEndpoint(r.endpoint);
  if (!ep.ok) return ep;

  if (typeof r.publicKey !== 'string') {
    return err(new CoreError(CoreErrorCode.INVALID_KEY, 'Server publicKey must be a string.'));
  }
  const pk = validatePublicKey(r.publicKey);
  if (!pk.ok) return pk;

  if (r.protocol !== 'WIREGUARD') {
    return err(
      new CoreError(CoreErrorCode.INVALID_PROTOCOL, `Unsupported protocol "${String(r.protocol)}"; expected WIREGUARD.`)
    );
  }

  if (
    !Array.isArray(r.supportedIpVersions) ||
    r.supportedIpVersions.length === 0 ||
    !r.supportedIpVersions.every((v) => v === 4 || v === 6)
  ) {
    return err(
      new CoreError(CoreErrorCode.SERVER_INVALID, 'supportedIpVersions must be a non-empty array of 4 and/or 6.')
    );
  }

  if (typeof r.mtu !== 'number' || !Number.isInteger(r.mtu) || r.mtu < 1280 || r.mtu > 1500) {
    return err(new CoreError(CoreErrorCode.INVALID_MTU, 'Server MTU must be an integer between 1280 and 1500.'));
  }

  if (r.configurationVersion !== 1) {
    return err(
      new CoreError(
        CoreErrorCode.SERVER_INVALID,
        `Incompatible configurationVersion "${String(r.configurationVersion)}"; expected 1.`
      )
    );
  }

  const allowedHealth: readonly ServerHealthState[] = [
    'UNVERIFIED_OFFLINE',
    'UNREACHABLE',
    'DEGRADED',
    'VERIFIED',
  ];
  const healthState: ServerHealthState =
    typeof r.healthState === 'string' && allowedHealth.includes(r.healthState as ServerHealthState)
      ? (r.healthState as ServerHealthState)
      : 'UNVERIFIED_OFFLINE';

  const coreFields: Omit<ServerConfigRecord, 'integrityFingerprint'> = {
    serverId: r.serverId,
    country: r.country.trim(),
    city: r.city.trim(),
    endpoint: r.endpoint,
    publicKey: r.publicKey,
    protocol: 'WIREGUARD',
    supportedIpVersions: Object.freeze(Array.from(new Set(r.supportedIpVersions)) as (4 | 6)[]),
    mtu: r.mtu,
    healthState,
    lastVerifiedTimestamp:
      typeof r.lastVerifiedTimestamp === 'number' && Number.isFinite(r.lastVerifiedTimestamp)
        ? r.lastVerifiedTimestamp
        : null,
    configurationVersion: 1,
  };

  const expectedFingerprint = computeServerFingerprint(coreFields);
  if (typeof r.integrityFingerprint === 'string' && r.integrityFingerprint.length > 0) {
    if (r.integrityFingerprint !== expectedFingerprint) {
      return err(
        new CoreError(
          CoreErrorCode.TAMPER_DETECTED,
          `Integrity fingerprint mismatch for server "${r.serverId}".`
        )
      );
    }
  }

  return ok(
    Object.freeze({
      ...coreFields,
      integrityFingerprint: expectedFingerprint,
    })
  );
}

export class ServerConfigEngine {
  private readonly records = new Map<string, ServerConfigRecord>();

  public importJson(rawJson: string): Result<ServerConfigRecord> {
    if (typeof rawJson !== 'string' || rawJson.length === 0 || rawJson.length > 16_384) {
      return err(
        new CoreError(
          CoreErrorCode.SERVER_INVALID,
          'Server import JSON must be between 1 and 16384 characters.'
        )
      );
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(rawJson);
    } catch {
      return err(new CoreError(CoreErrorCode.SERVER_INVALID, 'Malformed JSON payload.'));
    }

    const validated = validateServerConfig(parsed);
    if (!validated.ok) return validated;

    const record = validated.value;
    if (this.records.has(record.serverId)) {
      return err(
        new CoreError(
          CoreErrorCode.SERVER_DUPLICATE,
          `Duplicate serverId "${record.serverId}" rejected.`
        )
      );
    }

    for (const existing of this.records.values()) {
      if (existing.endpoint === record.endpoint) {
        return err(
          new CoreError(
            CoreErrorCode.SERVER_DUPLICATE,
            `Duplicate server endpoint "${record.endpoint}" rejected.`
          )
        );
      }
      if (existing.publicKey === record.publicKey) {
        return err(
          new CoreError(
            CoreErrorCode.SERVER_DUPLICATE,
            `Duplicate server publicKey detected for "${record.serverId}".`
          )
        );
      }
    }

    this.records.set(record.serverId, record);
    return ok(record);
  }

  public list(): readonly ServerConfigRecord[] {
    return Array.from(this.records.values());
  }

  public remove(serverId: string): boolean {
    return this.records.delete(serverId);
  }

  public clear(): void {
    this.records.clear();
  }
}
