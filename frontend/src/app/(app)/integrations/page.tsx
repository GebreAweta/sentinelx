'use client';

import { useQuery } from '@tanstack/react-query';
import { z } from 'zod';
import { PlugZap } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { PageHeader } from '@/components/ui/page-header';
import { ErrorState, EmptyState } from '@/components/ui/states';
import { SkeletonCards } from '@/components/ui/skeleton';
import { apiFetch } from '@/lib/api/client';
import { endpoints } from '@/lib/api/endpoints';
import { queryKeys } from '@/lib/api/hooks';
import { toErrorMessage } from '@/lib/api/errors';
import { normalizeIntegrations } from '@/lib/api/normalize';

export default function IntegrationsPage() {
  const integrations = useQuery({
    queryKey: queryKeys.integrations(),
    queryFn: async ({ signal }) => {
      const raw = await apiFetch<unknown>(endpoints.integrations, { schema: z.unknown(), signal });
      return normalizeIntegrations(raw);
    },
  });

  return (
    <>
      <PageHeader
        eyebrow="Connections"
        title="Integrations"
        description="Provider availability reported by the backend. Integrations are provider-neutral and explicitly report when unconfigured."
      />
      {integrations.isPending ? <SkeletonCards count={3} /> : null}
      {integrations.isError ? (
        <ErrorState
          title="Integration status unavailable"
          message={toErrorMessage(integrations.error)}
          onRetry={() => void integrations.refetch()}
        />
      ) : null}
      {integrations.isSuccess && integrations.data.length === 0 ? (
        <EmptyState
          title="No integrations configured"
          description="No integration providers have been registered for this deployment."
        />
      ) : null}
      {integrations.isSuccess && integrations.data.length > 0 ? (
        <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
          {integrations.data.map((integration, index) => (
            <Card key={integration.id ?? integration.name ?? index}>
              <CardHeader>
                <div className="flex items-center justify-between gap-3">
                  <CardTitle className="flex items-center gap-2">
                    <PlugZap className="size-4 text-cyan-300" aria-hidden="true" />
                    {integration.name ?? integration.provider ?? 'Integration'}
                  </CardTitle>
                  <Badge variant={integration.enabled === false || integration.configured === false ? 'neutral' : 'default'}>
                    {integration.status ?? (integration.enabled === false ? 'disabled' : 'active')}
                  </Badge>
                </div>
                {integration.description ? <CardDescription>{integration.description}</CardDescription> : null}
              </CardHeader>
              <CardContent className="text-sm text-muted-ink">
                {integration.provider ? `Provider: ${integration.provider}` : 'Provider details are managed by the platform.'}
              </CardContent>
            </Card>
          ))}
        </div>
      ) : null}
    </>
  );
}
