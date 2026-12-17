import { z } from 'zod';
import { ApiError, ApiValidationError } from './errors';
import { toSearchParams } from '@/lib/utils';

export type HttpMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';

export interface ApiRequestOptions<T> {
  method?: HttpMethod;
  body?: unknown;
  schema: z.ZodType<T>;
  query?: Record<string, string | number | boolean | undefined | null>;
  signal?: AbortSignal;
  headers?: Record<string, string>;
}

const UNAUTHORIZED_EVENT = 'sentinelx:unauthorized';

export function notifyUnauthorized(): void {
  if (typeof window === 'undefined') return;
  window.dispatchEvent(new Event(UNAUTHORIZED_EVENT));
}

/** Backend responses are enveloped as `{ data: ... }`; mocks may be unwrapped. */
export function unwrapDataEnvelope(payload: unknown): unknown {
  let candidate = payload;
  for (let depth = 0; depth < 4; depth += 1) {
    if (typeof candidate !== 'object' || candidate === null || !('data' in candidate)) return candidate;
    candidate = (candidate as { data: unknown }).data;
  }
  return candidate;
}

function parseError(payload: unknown, status: number): ApiError {
  const candidate =
    typeof payload === 'object' && payload !== null && 'error' in payload
      ? (payload as { error: unknown }).error
      : payload;
  if (typeof candidate === 'object' && candidate !== null) {
    const record = candidate as Record<string, unknown>;
    return new ApiError(status, {
      code: typeof record.code === 'string' ? record.code : 'REQUEST_FAILED',
      message:
        typeof record.message === 'string'
          ? record.message
          : typeof record.detail === 'string'
            ? record.detail
            : 'Request failed. Please try again.',
      request_id: typeof record.request_id === 'string' ? record.request_id : undefined,
      details:
        typeof record.details === 'object' && record.details !== null
          ? (record.details as Record<string, unknown>)
          : {},
    });
  }
  return new ApiError(status, { code: 'REQUEST_FAILED', message: 'Request failed. Please try again.' });
}

/**
 * Browser-side API client. All calls go through the Next.js BFF; backend URLs
 * and credentials are never available in this runtime.
 */
export async function apiFetch<T>(
  path: string,
  options: ApiRequestOptions<T>,
  _retried = false,
): Promise<T> {
  const { method = 'GET', body, schema, query, signal, headers } = options;
  const url = `${path}${query ? toSearchParams(query) : ''}`;
  let response: Response;
  try {
    response = await fetch(url, {
      method,
      cache: 'no-store',
      credentials: 'same-origin',
      signal,
      headers: {
        ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
        ...headers,
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch (error) {
    if (error instanceof DOMException && error.name === 'AbortError') throw error;
    throw new ApiError(0, { code: 'NETWORK_ERROR', message: 'Cannot reach the service. Check your connection.' });
  }

  if (response.status === 401 && !_retried && !path.includes('/auth/')) {
    const refresh = await fetch('/api/v1/auth/refresh', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: '{}',
    });
    if (refresh.ok) return apiFetch(path, options, true);
    notifyUnauthorized();
  }

  const payload: unknown = await response.json().catch(() => null);
  if (!response.ok) throw parseError(payload, response.status);

  const parsed = schema.safeParse(unwrapDataEnvelope(payload));
  if (!parsed.success) {
    throw new ApiValidationError(parsed.error.issues.map((issue) => `${issue.path.join('.')}: ${issue.message}`));
  }
  return parsed.data;
}

/** Downloads are streamed through the BFF and never expose an internal URL. */
export async function apiDownload(path: string): Promise<{ blob: Blob; filename: string }> {
  const response = await fetch(path, { credentials: 'same-origin', cache: 'no-store' });
  if (!response.ok) {
    const payload: unknown = await response.json().catch(() => null);
    throw parseError(payload, response.status);
  }
  const blob = await response.blob();
  const disposition = response.headers.get('content-disposition') ?? '';
  const match = /filename\*?=(?:UTF-8'')?"?([^";]+)"?/i.exec(disposition);
  return { blob, filename: match?.[1] ? decodeURIComponent(match[1]) : 'sentinelx-report' };
}

export function triggerBrowserDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename.replace(/[^\w.\- ]/g, '_');
  document.body.append(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}
