'use client';

import { useQuery } from '@tanstack/react-query';
import { z } from 'zod';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { PageHeader } from '@/components/ui/page-header';
import { StatusBadge } from '@/components/ui/status-badge';
import { EmptyState, ErrorState } from '@/components/ui/states';
import { SkeletonCards } from '@/components/ui/skeleton';
import { apiFetch } from '@/lib/api/client';
import { endpoints } from '@/lib/api/endpoints';
import { queryKeys } from '@/lib/api/hooks';
import { toErrorMessage } from '@/lib/api/errors';
import { normalizeSystemHealth } from '@/lib/api/normalize';
import { formatNumber } from '@/lib/utils';

export default function AdminSystemHealthPage() {
  const health = useQuery({
    queryKey: queryKeys.admin('system-health'),
    queryFn: async ({ signal }) => {
      const raw = await apiFetch<unknown>(endpoints.adminSystemHealth, { schema: z.unknown(), signal });
      return normalizeSystemHealth(raw);
    },
    refetchInterval: 30_000,
  });

  return (
    <>
      <PageHeader
        eyebrow="Platform"
        title="System health"
        description="Dependency flags reported by the platform admin system-health endpoint."
        actions={<Button variant="outline" size="sm" onClick={() => void health.refetch()} disabled={health.isFetching}>Refresh</Button>}
      />
      {health.isPending ? <SkeletonCards count={3} /> : null}
      {health.isError ? <ErrorState message={toErrorMessage(health.error)} onRetry={() => void health.refetch()} /> : null}
      {health.isSuccess && health.data.components.length === 0 ? <EmptyState title="No health checks" description="The backend did not report any component checks." /> : null}
      {health.isSuccess && health.data.components.length > 0 ? (
        <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
          {health.data.status ? <Card className="md:col-span-2 lg:col-span-3"><CardHeader><CardTitle>Overall status</CardTitle></CardHeader><CardContent><StatusBadge status={health.data.status.toUpperCase()} /></CardContent></Card> : null}
          {health.data.components.map((component) => {
            const isEnvironment = component.name === 'Environment';
            return (
              <Card key={component.name}>
                <CardHeader className="flex-row items-center justify-between gap-2">
                  <CardTitle>{component.name}</CardTitle>
                  {isEnvironment ? (
                    <span className="text-sm text-slate-100">{component.status}</span>
                  ) : (
                    <StatusBadge status={component.status === 'ok' ? 'HEALTHY' : component.status === 'error' ? 'ERROR' : component.status} />
                  )}
                </CardHeader>
                <CardContent className="space-y-1 text-sm text-muted-ink">
                  {isEnvironment ? <p>Deployment environment reported by the backend.</p> : null}
                  {component.detail ? <p>{component.detail}</p> : null}
                  {component.latencyMs !== null ? <p>Latency: {formatNumber(component.latencyMs)} ms</p> : null}
                </CardContent>
              </Card>
            );
          })}
        </div>
      ) : null}
    </>
  );
}
