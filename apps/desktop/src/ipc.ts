// Thin wrapper over Tauri IPC. Inside Tauri every call goes to the real service through
// src-tauri; errors are normalized to the service's error codes. Outside Tauri (plain
// `pnpm dev` in a browser) a clearly separated demo backend (src/demo.ts) can be used for
// visual work — it is never loaded inside the Tauri app.

import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';

export const IPC_ERROR_CODES = [
  'service_unavailable',
  'invalid_domain',
  'invalid_argument',
  'binary_integrity_failed',
  'vpn_happ_encrypted',
  'vpn_parse_error',
  'vpn_protocol_blocked',
  'network_offline',
  'whitelist_mode',
  'conflict_detected',
  'game_paused',
  'catalog_signature_invalid',
  // Desktop-side (src-tauri) results of the elevated service repair.
  'repair_cancelled',
  'repair_failed',
  'service_binary_missing',
  // Desktop-side results of the app update (updates.rs).
  'update_check_failed',
  'update_download_failed',
  'update_install_failed',
  'update_install_cancelled',
  'internal',
] as const;

export type IpcErrorCode = (typeof IPC_ERROR_CODES)[number];

/** Plain-string rejections produced by src-tauri itself (not by the service). */
const PLAIN_REJECTIONS: Record<string, IpcErrorCode> = {
  SERVICE_UNAVAILABLE: 'service_unavailable',
  REPAIR_CANCELLED: 'repair_cancelled',
  REPAIR_FAILED: 'repair_failed',
  SERVICE_BINARY_MISSING: 'service_binary_missing',
  check_failed: 'update_check_failed',
  download_failed: 'update_download_failed',
  install_failed: 'update_install_failed',
  install_cancelled: 'update_install_cancelled',
};

export class IpcError extends Error {
  readonly code: IpcErrorCode;

  constructor(code: IpcErrorCode, detail?: string) {
    super(detail ? `${code}: ${detail}` : code);
    this.name = 'IpcError';
    this.code = code;
  }
}

function isKnownCode(code: unknown): code is IpcErrorCode {
  return typeof code === 'string' && (IPC_ERROR_CODES as readonly string[]).includes(code);
}

/**
 * Maps a rejected `invoke` value (`"SERVICE_UNAVAILABLE"`, `"REPAIR_CANCELLED"`… or
 * `{"code":"…"}` JSON) to a code.
 */
export function toIpcError(raw: unknown): IpcError {
  if (raw instanceof IpcError) return raw;
  if (raw && typeof raw === 'object' && 'code' in raw && isKnownCode((raw as { code: unknown }).code)) {
    return new IpcError((raw as { code: IpcErrorCode }).code);
  }
  const text = typeof raw === 'string' ? raw : raw instanceof Error ? raw.message : String(raw);
  const trimmed = text.trim();
  if (Object.prototype.hasOwnProperty.call(PLAIN_REJECTIONS, trimmed)) return new IpcError(PLAIN_REJECTIONS[trimmed]);
  try {
    const parsed: unknown = JSON.parse(trimmed);
    if (parsed && typeof parsed === 'object' && 'code' in parsed) {
      const code = (parsed as { code: unknown }).code;
      if (isKnownCode(code)) return new IpcError(code);
    }
  } catch {
    // not JSON
  }
  return new IpcError('internal', trimmed);
}

/** True only inside the Tauri webview. */
export function isTauri(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

/** Demo backend: dev server in a plain browser only (never in Tauri, tests or production). */
export function isDemoMode(): boolean {
  return import.meta.env.DEV && import.meta.env.MODE !== 'test' && !isTauri();
}

export async function ipc<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  if (isTauri()) {
    try {
      return await invoke<T>(cmd, args);
    } catch (err) {
      throw toIpcError(err);
    }
  }
  if (import.meta.env.DEV && isDemoMode()) {
    const demo = await import('./demo');
    try {
      return await demo.demoInvoke<T>(cmd, args);
    } catch (err) {
      throw toIpcError(err);
    }
  }
  throw new IpcError('service_unavailable');
}

export async function ipcListen<T>(event: string, handler: (payload: T) => void): Promise<() => void> {
  if (isTauri()) {
    return listen<T>(event, (e) => handler(e.payload));
  }
  if (import.meta.env.DEV && isDemoMode()) {
    const demo = await import('./demo');
    return demo.demoListen<T>(event, handler);
  }
  return () => {};
}
