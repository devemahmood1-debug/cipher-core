/**
 * CIPHER-CORE — Typed Error Model & Best-Effort Secret Redaction
 *
 * Security invariants:
 * - Error messages, serialized objects, and diagnostic logs must scrub known
 *   secret formats and registered secrets before leaving the call boundary.
 * - Redaction is defense-in-depth, NOT a substitute for keeping secrets out of
 *   error construction paths in the first place.
 */

export enum CoreErrorCode {
  INVALID_STATE_TRANSITION = 'INVALID_STATE_TRANSITION',
  OPERATION_CANCELLED = 'OPERATION_CANCELLED',
  OPERATION_TIMEOUT = 'OPERATION_TIMEOUT',
  CONCURRENT_OPERATION = 'CONCURRENT_OPERATION',
  BACKEND_NOT_READY = 'BACKEND_NOT_READY',
  BACKEND_NOT_IMPLEMENTED = 'BACKEND_NOT_IMPLEMENTED',
  HANDSHAKE_UNVERIFIED = 'HANDSHAKE_UNVERIFIED',
  SIMULATION_REJECTED = 'SIMULATION_REJECTED',
  INVALID_CONFIG = 'INVALID_CONFIG',
  TAMPER_DETECTED = 'TAMPER_DETECTED',
  SIGNATURE_INVALID = 'SIGNATURE_INVALID',
  SIGNATURE_REQUIRED = 'SIGNATURE_REQUIRED',
  TRUST_ROOT_MISSING = 'TRUST_ROOT_MISSING',
  POLICY_VIOLATION = 'POLICY_VIOLATION',
  POLICY_DOWNGRADE_DENIED = 'POLICY_DOWNGRADE_DENIED',
  FAIL_CLOSED_BLOCK = 'FAIL_CLOSED_BLOCK',
  CONTROL_EXCEPTION_DENIED = 'CONTROL_EXCEPTION_DENIED',
  INVALID_CIDR = 'INVALID_CIDR',
  ROUTE_CONFLICT = 'ROUTE_CONFLICT',
  ROUTING_LOOP = 'ROUTING_LOOP',
  INVALID_DNS = 'INVALID_DNS',
  DNS_FAILURE = 'DNS_FAILURE',
  INVALID_KEY = 'INVALID_KEY',
  KEY_REVOKED = 'KEY_REVOKED',
  KEY_ACCESS_DENIED = 'KEY_ACCESS_DENIED',
  CRYPTO_UNAVAILABLE = 'CRYPTO_UNAVAILABLE',
  STORAGE_FAILURE = 'STORAGE_FAILURE',
  INVALID_PROTOCOL = 'INVALID_PROTOCOL',
  INVALID_ENDPOINT = 'INVALID_ENDPOINT',
  INVALID_MTU = 'INVALID_MTU',
  SERVER_INVALID = 'SERVER_INVALID',
  SERVER_DUPLICATE = 'SERVER_DUPLICATE',
  RETRY_EXHAUSTED = 'RETRY_EXHAUSTED',
  RESOURCE_LEAK = 'RESOURCE_LEAK',
  RESOURCE_DISPOSED = 'RESOURCE_DISPOSED',
  RESOURCE_CLEANUP_FAILED = 'RESOURCE_CLEANUP_FAILED',
  NETWORK_UNAVAILABLE = 'NETWORK_UNAVAILABLE',
  STALE_CALLBACK = 'STALE_CALLBACK',
  COMPONENT_CRASH = 'COMPONENT_CRASH',
}

const SENSITIVE_KEY_PATTERN =
  /(private[_-]?key|preshared[_-]?key|secret|password|passcode|token|authorization|credential|seed|mnemonic|api[_-]?key)/i;

// Base64 32-byte key pattern (43 chars + '=' padding) common to WireGuard keys.
// Uses lookbehind/lookahead rather than \b because '=' is not a word char.
const WIREGUARD_KEY_VALUE_PATTERN = /(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{43}=(?![A-Za-z0-9+/=])/g;

// Hex 32-byte key pattern (64 hex chars)
const HEX_SECRET_PATTERN = /\b[0-9a-fA-F]{64}\b/g;

// PEM private key blocks
const PEM_PRIVATE_KEY_PATTERN = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g;

// Bearer tokens
const BEARER_TOKEN_PATTERN = /\b(Bearer\s+)[A-Za-z0-9._~+/-]+=*/gi;

// Key=Value / Key: Value assignments in prose/JSON/query strings
const KV_SECRET_PATTERN =
  /((?:private[_-]?key|preshared[_-]?key|secret|password|passcode|token|authorization|api[_-]?key)\s*[:=]\s*)([^\s,;&}"']+)/gi;

export const REDACTED = '[REDACTED]';

const MAX_REDACT_INPUT_LENGTH = 64_000;

export function redactString(input: string, knownSecrets?: Iterable<string>): string {
  if (typeof input !== 'string') {
    return REDACTED;
  }
  let out = input.length > MAX_REDACT_INPUT_LENGTH ? input.slice(0, MAX_REDACT_INPUT_LENGTH) : input;

  if (knownSecrets) {
    for (const secret of knownSecrets) {
      if (secret && secret.length >= 8 && out.includes(secret)) {
        out = out.split(secret).join(REDACTED);
      }
    }
  }

  out = out.replace(PEM_PRIVATE_KEY_PATTERN, REDACTED);
  out = out.replace(BEARER_TOKEN_PATTERN, `$1${REDACTED}`);
  out = out.replace(KV_SECRET_PATTERN, `$1${REDACTED}`);
  out = out.replace(WIREGUARD_KEY_VALUE_PATTERN, REDACTED);
  out = out.replace(HEX_SECRET_PATTERN, REDACTED);
  return out;
}

export function redactValue(
  value: unknown,
  knownSecrets?: Iterable<string>,
  seen: WeakSet<object> = new WeakSet(),
  depth = 0
): unknown {
  if (depth > 12) {
    return '[MAX_DEPTH]';
  }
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
      name: redactString(value.name, knownSecrets),
      message: redactString(value.message, knownSecrets),
    };
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactValue(item, knownSecrets, seen, depth + 1));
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
        out[k] = redactValue(v, knownSecrets, seen, depth + 1);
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
  throw new CoreError(
    CoreErrorCode.INVALID_CONFIG,
    `Exhaustiveness failure: ${context} (${String(value)})`
  );
}
