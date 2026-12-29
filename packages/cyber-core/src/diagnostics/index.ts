/**
 * CIPHER-CORE — Diagnostics, Redacted Logging & Privacy Manifest
 *
 * Strictly zero external telemetry, zero packet payload logging, zero
 * browsing history, zero DNS query logging, bounded collections, and
 * defense-in-depth secret scrubbing.
 */

import { redactString, redactValue } from '../errors.js';

export type LogLevel = 'DEBUG' | 'INFO' | 'WARN' | 'ERROR' | 'SECURITY';

export interface LogEntry {
  readonly id: number;
  readonly timestampMs: number;
  readonly level: LogLevel;
  readonly component: string;
  readonly message: string;
  readonly context?: Record<string, unknown>;
}

export interface RetentionItem {
  readonly field: string;
  readonly category: 'configuration' | 'ephemeral_state' | 'cryptographic_handle' | 'diagnostics';
  readonly purpose: string;
  readonly retention: string;
  readonly transmittedExternally: false;
}

export const PRIVACY_RETENTION_MANIFEST: readonly RetentionItem[] = Object.freeze([
  {
    field: 'tunnelState',
    category: 'ephemeral_state',
    purpose: 'Drive formal tunnel lifecycle and fail-closed enforcement.',
    retention: 'In-memory only; cleared on process stop.',
    transmittedExternally: false,
  },
  {
    field: 'activePolicy',
    category: 'configuration',
    purpose: 'Enforce Kill Switch, Full Tunnel, DNS routing, and IPv6 policy rules.',
    retention: 'Local encrypted storage until changed by user (pending Android integration).',
    transmittedExternally: false,
  },
  {
    field: 'keyHandleMetadata',
    category: 'cryptographic_handle',
    purpose: 'Track key version, algorithm, purpose, rotation timestamp, and revocation state without exposing private key material.',
    retention: 'Local keystore/storage metadata until rotated or revoked.',
    transmittedExternally: false,
  },
  {
    field: 'redactedDiagnosticEvents',
    category: 'diagnostics',
    purpose: 'Local troubleshooting ring buffer with secret scrubbing.',
    retention: 'Bounded ring buffer in memory (max 500 entries); never uploaded.',
    transmittedExternally: false,
  },
  {
    field: 'serverConfigMetadata',
    category: 'configuration',
    purpose: 'Validate server schema, endpoint syntax, MTU, public key format, and signature status.',
    retention: 'Local user-imported configuration store only.',
    transmittedExternally: false,
  },
]);

export interface DiagnosticsOptions {
  readonly maxEntries?: number;
  readonly maxKnownSecrets?: number;
  readonly clock?: () => number;
}

export class DiagnosticsEngine {
  private readonly entries: LogEntry[] = [];
  private readonly maxEntries: number;
  private readonly maxKnownSecrets: number;
  private readonly clock: () => number;
  private readonly knownSecrets: string[] = [];
  private nextId = 1;

  constructor(options?: DiagnosticsOptions) {
    this.maxEntries = Math.max(10, Math.min(options?.maxEntries ?? 500, 5000));
    this.maxKnownSecrets = Math.max(16, Math.min(options?.maxKnownSecrets ?? 128, 1024));
    this.clock = options?.clock ?? (() => Date.now());
  }

  /**
   * Registers an ephemeral secret value in a BOUNDED FIFO buffer so accidental
   * occurrences in logs/diagnostics are scrubbed without unbounded memory growth.
   * Note: Prefer never passing raw secret strings into JS memory at all.
   */
  public registerSecretForRedaction(secret: string): void {
    if (!secret || secret.length < 8) return;
    const existingIdx = this.knownSecrets.indexOf(secret);
    if (existingIdx !== -1) {
      this.knownSecrets.splice(existingIdx, 1);
    }
    this.knownSecrets.push(secret);
    while (this.knownSecrets.length > this.maxKnownSecrets) {
      this.knownSecrets.shift();
    }
  }

  public unregisterSecret(secret: string): void {
    const idx = this.knownSecrets.indexOf(secret);
    if (idx !== -1) {
      this.knownSecrets.splice(idx, 1);
    }
  }

  public clearRegisteredSecrets(): void {
    this.knownSecrets.length = 0;
  }

  public log(
    level: LogLevel,
    component: string,
    message: string,
    context?: Record<string, unknown>
  ): LogEntry {
    const safeComponent = redactString(component, this.knownSecrets);
    const safeMessage = redactString(message, this.knownSecrets);
    const safeContext = context
      ? (redactValue(context, this.knownSecrets) as Record<string, unknown>)
      : undefined;

    const entry: LogEntry = Object.freeze({
      id: this.nextId++,
      timestampMs: this.clock(),
      level,
      component: safeComponent,
      message: safeMessage,
      context: safeContext,
    });

    if (this.entries.length >= this.maxEntries) {
      this.entries.shift();
    }
    this.entries.push(entry);
    return entry;
  }

  public getEntries(level?: LogLevel): readonly LogEntry[] {
    if (!level) {
      return [...this.entries];
    }
    return this.entries.filter((e) => e.level === level);
  }

  public getRedactedExport(): string {
    return JSON.stringify(
      {
        schemaVersion: '2.0.0',
        telemetryEnabled: false,
        browsingHistoryCollected: false,
        dnsQueriesLogged: false,
        packetContentsLogged: false,
        entries: this.entries,
      },
      null,
      2
    );
  }

  public clear(): void {
    this.entries.length = 0;
  }

  public hasLeak(candidateSecret: string): boolean {
    if (!candidateSecret || candidateSecret.length < 8) {
      return false;
    }
    return this.getRedactedExport().includes(candidateSecret);
  }
}
