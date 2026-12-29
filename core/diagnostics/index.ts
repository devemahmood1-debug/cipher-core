/**
 * AARAG VPN CORE — Diagnostics, Redacted Logging & Privacy Manifest
 *
 * Strictly zero external telemetry, zero packet payload logging, zero
 * browsing history, zero DNS query logging, and automatic secret scrubbing.
 */

import { redactString, redactValue } from '../errors';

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
    purpose: 'Enforce Kill Switch, Full Tunnel, DNS routing, and IPv6 protection.',
    retention: 'Local encrypted storage until changed by user.',
    transmittedExternally: false,
  },
  {
    field: 'keyHandleMetadata',
    category: 'cryptographic_handle',
    purpose: 'Track key version, rotation timestamp, and revocation state without exposing private key material.',
    retention: 'Local Android Keystore / encrypted storage until rotated or revoked.',
    transmittedExternally: false,
  },
  {
    field: 'redactedDiagnosticEvents',
    category: 'diagnostics',
    purpose: 'Local troubleshooting ring buffer with mandatory secret and PII redaction.',
    retention: 'Bounded ring buffer in memory (max 500 entries); never uploaded.',
    transmittedExternally: false,
  },
  {
    field: 'serverConfigMetadata',
    category: 'configuration',
    purpose: 'Validate server schema, endpoint syntax, MTU, and public key fingerprint.',
    retention: 'Local user-imported configuration store only.',
    transmittedExternally: false,
  },
]);

export interface DiagnosticsOptions {
  readonly maxEntries?: number;
  readonly clock?: () => number;
}

export class DiagnosticsEngine {
  private readonly entries: LogEntry[] = [];
  private readonly maxEntries: number;
  private readonly clock: () => number;
  private readonly knownSecrets = new Set<string>();
  private nextId = 1;

  constructor(options?: DiagnosticsOptions) {
    this.maxEntries = Math.max(10, Math.min(options?.maxEntries ?? 500, 5000));
    this.clock = options?.clock ?? (() => Date.now());
  }

  /**
   * Registers an ephemeral secret value so any accidental occurrence in logs
   * or diagnostics is deterministically scrubbed before storage.
   */
  public registerSecretForRedaction(secret: string): void {
    if (secret && secret.length >= 8) {
      this.knownSecrets.add(secret);
    }
  }

  public unregisterSecret(secret: string): void {
    this.knownSecrets.delete(secret);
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
        schemaVersion: '1.0.0',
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
