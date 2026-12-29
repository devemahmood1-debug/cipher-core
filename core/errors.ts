/**
 * AARAG VPN CORE — Error Model & Secret Redaction
 *
 * Non-negotiable invariant: sensitive material (private keys, preshared keys,
 * auth tokens, raw credentials) must NEVER appear in error messages,
 * serialized error objects, logs, or crash diagnostics.
 */

export enum CoreErrorCode {
  INVALID_STATE_TRANSITION = 'INVALID_STATE_TRANSITION',
  OPERATION_CANCELLED = 'OPERATION_CANCELLED',
  OPERATION_TIMEOUT = 'OPERATION_TIMEOUT',
  CONCURRENT_OPERATION = 'CONCURRENT_OPERATION',
  INVALID_CONFIG = 'INVALID_CONFIG',
  TAMPER_DETECTED = 'TAMPER_DETECTED',
  POLICY_VIOLATION = 'POLICY_VIOLATION',
  FAIL_CLOSED_BLOCK = 'FAIL_CLOSED_BLOCK',
  INVALID_CIDR = 'INVALID_CIDR',
  ROUTE_CONFLICT = 'ROUTE_CONFLICT',
  ROUTING_LOOP = 'ROUTING_LOOP',
  INVALID_DNS = 'INVALID_DNS',
  DNS_FAILURE = 'DNS_FAILURE',
  INVALID_KEY = 'INVALID_KEY',
  KEY_REVOKED = 'KEY_REVOKED',
  KEY_ACCESS_DENIED = 'KEY_ACCESS_DENIED',
  STORAGE_FAILURE = 'STORAGE_FAILURE',
  INVALID_PROTOCOL = 'INVALID_PROTOCOL',
  INVALID_ENDPOINT = 'INVALID_ENDPOINT',
  INVALID_MTU = 'INVALID_MTU',
  SERVER_INVALID = 'SERVER_INVALID',
  SERVER_DUPLICATE = 'SERVER_DUPLICATE',
  RETRY_EXHAUSTED = 'RETRY_EXHAUSTED',
  RESOURCE_LEAK = 'RESOURCE_LEAK',
  COMPONENT_CRASH = 'COMPONENT_CRASH',
}

const SENSITIVE_KEY_PATTERN =
  /(private[_-]?key|preshared[_-]?key|secret|password|token|authorization|credential|seed|mnemonic)/i;

// Base64 32-byte key pattern (43 chars + '=' padding) common to WireGuard keys.
// Must NOT use trailing \b because '=' is not a word character (\w).
const WIREGUARD_KEY_VALUE_PATTERN = /(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{43}=(?![A-Za-z0-9+/=])/g;

// Hex 32-byte key pattern (64 hex chars)
const HEX_SECRET_PATTERN = /\b[0-9a-fA-F]{64}\b/g;

// Key=Value assignments in text
const KV_SECRET_PATTERN =
  /((?:private[_-]?key|preshared[_-]?key|secret|password|token|authorization)\s*[:=]\s*)([^\s,;}"']+)/gi;

export const REDACTED = '[REDACTED]';

export function redactString(input: string, knownSecrets?: Iterable<string>): string {
  let out = input;

  if (knownSecrets) {
    for (const secret of knownSecrets) {
      if (secret && secret.length >= 8 && out.includes(secret)) {
        out = out.split(secret).join(REDACTED);
      }
    }
  }

  out = out.replace(KV_SECRET_PATTERN, `$1${REDACTED}`);
  out = out.replace(WIREGUARD_KEY_VALUE_PATTERN, REDACTED);
  out = out.replace(HEX_SECRET_PATTERN, REDACTED);
  return out;
}

export function redactValue(
  value: unknown,
  knownSecrets?: Iterable<string>,
  seen: WeakSet<object> = new WeakSet()
): unknown {
  if (typeof value === 'string') {
    return redactString(value, knownSecrets);
  }
  if (
    value === null ||
    value === undefined ||
    typeof value === 'number' ||
    typeof value === 'boolean'
  ) {
    return value;
  }
  if (typeof value === 'bigint') {
    return value.toString();
  }
  if (value instanceof Error) {
    return {
      name: value.name,
      message: redactString(value.message, knownSecrets),
    };
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactValue(item, knownSecrets, seen));
  }
  if (typeof value === 'object') {
    if (seen.has(value)) {
      return '[CIRCULAR]';
    }
    seen.add(value);
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (SENSITIVE_KEY_PATTERN.test(k)) {
        out[k] = REDACTED;
      } else {
        out[k] = redactValue(v, knownSecrets, seen);
      }
    }
    return out;
  }
  return '[UNSERIALIZABLE]';
}

export interface CoreErrorOptions {
  readonly details?: Record<string, unknown>;
  readonly cause?: unknown;
  readonly knownSecrets?: Iterable<string>;
}

export class CoreError extends Error {
  public readonly code: CoreErrorCode;
  public readonly timestampMs: number;
  public readonly details?: Record<string, unknown>;

  constructor(code: CoreErrorCode, message: string, options?: CoreErrorOptions) {
    const safeMessage = redactString(message, options?.knownSecrets);
    super(safeMessage);
    this.name = 'CoreError';
    this.code = code;
    this.timestampMs = Date.now();
    if (options?.details) {
      this.details = redactValue(
        options.details,
        options.knownSecrets
      ) as Record<string, unknown>;
    }
    // Intentionally do NOT attach raw `cause` message unredacted.
    if (options?.cause instanceof Error) {
      this.cause = new Error(redactString(options.cause.message, options.knownSecrets));
    }
  }

  public toSafeJSON(): Record<string, unknown> {
    return {
      name: this.name,
      code: this.code,
      message: this.message,
      timestampMs: this.timestampMs,
      details: this.details ?? {},
    };
  }

  public override toString(): string {
    return `[${this.code}] ${this.message}`;
  }
}

export type Result<T, E = CoreError> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly error: E };

export function ok<T>(value: T): Result<T, never> {
  return { ok: true, value };
}

export function err<E = CoreError>(error: E): Result<never, E> {
  return { ok: false, error };
}

export function assertNever(value: never, context = 'unexpected value'): never {
  throw new CoreError(CoreErrorCode.INVALID_CONFIG, `Exhaustiveness failure: ${context} (${String(value)})`);
}
