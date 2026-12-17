'use client';

import {
  useMutation,
  useQuery,
  type QueryKey,
  type UseMutationOptions,
  type UseQueryOptions,
} from '@tanstack/react-query';
import type { z } from 'zod';
import { apiFetch, type HttpMethod } from './client';

type QueryParams = Record<string, string | number | boolean | undefined | null>;

export const queryKeys = {
  all: ['sentinelx'] as const,
  session: () => [...queryKeys.all, 'session'] as const,
  organizations: () => [...queryKeys.all, 'organizations'] as const,
  overview: () => [...queryKeys.all, 'dashboard', 'overview'] as const,
  trends: (days: number) => [...queryKeys.all, 'dashboard', 'trends', days] as const,
  assets: (params?: QueryParams) => [...queryKeys.all, 'assets', params ?? {}] as const,
  asset: (id: string) => [...queryKeys.all, 'assets', id] as const,
  verification: (id: string) => [...queryKeys.all, 'assets', id, 'verification'] as const,
  scans: (params?: QueryParams) => [...queryKeys.all, 'scans', params ?? {}] as const,
  scan: (id: string) => [...queryKeys.all, 'scans', id] as const,
  scanResults: (id: string) => [...queryKeys.all, 'scans', id, 'results'] as const,
  vulnerabilities: (params?: QueryParams) => [...queryKeys.all, 'vulnerabilities', params ?? {}] as const,
  vulnerability: (id: string) => [...queryKeys.all, 'vulnerabilities', id] as const,
  reports: (params?: QueryParams) => [...queryKeys.all, 'reports', params ?? {}] as const,
  report: (id: string) => [...queryKeys.all, 'reports', id] as const,
  rules: (params?: QueryParams) => [...queryKeys.all, 'monitoring', params ?? {}] as const,
  team: () => [...queryKeys.all, 'team'] as const,
  integrations: () => [...queryKeys.all, 'integrations'] as const,
  billing: () => [...queryKeys.all, 'billing'] as const,
  admin: (section: string, params?: QueryParams) => [...queryKeys.all, 'admin', section, params ?? {}] as const,
};

export function useApiQuery<T>(
  key: QueryKey,
  path: string,
  schema: z.ZodType<T>,
  options?: {
    query?: QueryParams;
    enabled?: boolean;
    refetchInterval?: number | false;
    staleTime?: number;
    select?: UseQueryOptions<T>['select'];
  },
) {
  return useQuery({
    queryKey: key,
    queryFn: ({ signal }) => apiFetch(path, { schema, query: options?.query, signal }),
    enabled: options?.enabled,
    refetchInterval: options?.refetchInterval,
    staleTime: options?.staleTime ?? 30_000,
    select: options?.select as never,
  });
}

interface MutationConfig<TResult, TVariables> {
  path: string | ((variables: TVariables) => string);
  method?: HttpMethod;
  schema: z.ZodType<TResult>;
  options?: Omit<UseMutationOptions<TResult, Error, TVariables>, 'mutationFn'>;
}

export function useApiMutation<TResult, TVariables = void>({
  path,
  method = 'POST',
  schema,
  options,
}: MutationConfig<TResult, TVariables>) {
  return useMutation({
    ...options,
    mutationFn: (variables: TVariables) =>
      apiFetch(typeof path === 'function' ? path(variables) : path, {
        method,
        schema,
        body: variables as unknown,
      }),
  });
}
