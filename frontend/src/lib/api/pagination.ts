import type { z } from 'zod';
import { paginated, type PaginatedEnvelope } from './schemas';

/** Normalizes both `{items, meta}` and bare-array list responses. */
export function parsePage<T>(
  schema: z.ZodType<T>,
  raw: unknown,
  fallbackPageSize = 20,
): PaginatedEnvelope<T> {
  const parsed = paginated(schema).safeParse(raw);
  if (!parsed.success) {
    return { items: [], meta: { page: 1, page_size: fallbackPageSize, total: 0, has_next: false } };
  }
  if (Array.isArray(parsed.data)) {
    return {
      items: parsed.data,
      meta: { page: 1, page_size: fallbackPageSize, total: parsed.data.length, has_next: false },
    };
  }
  const meta = parsed.data.meta;
  return {
    items: parsed.data.items ?? [],
    meta: {
      page: meta?.page ?? 1,
      page_size: meta?.page_size ?? fallbackPageSize,
      total: meta?.total ?? parsed.data.items?.length ?? 0,
      has_next: meta?.has_next ?? false,
    },
  };
}
