'use client';

import Link from 'next/link';
import { useQuery } from '@tanstack/react-query';
import { z } from 'zod';
import { ArrowRight, Check } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { SkeletonCards } from '@/components/ui/skeleton';
import { ErrorState, EmptyState } from '@/components/ui/states';
import { apiFetch } from '@/lib/api/client';
import { endpoints } from '@/lib/api/endpoints';
import { billingPlanSchema } from '@/lib/api/schemas';
import { toErrorMessage } from '@/lib/api/errors';
import { formatNumber, humanize } from '@/lib/utils';

export default function PricingPage() {
  const plans = useQuery({
    queryKey: ['sentinelx', 'public', 'plans'],
    queryFn: async ({ signal }) => apiFetch(endpoints.publicPlans, { schema: z.array(billingPlanSchema), signal }),
    staleTime: 5 * 60_000,
  });

  return (
    <div className="mx-auto max-w-7xl px-4 py-20 sm:px-6">
      <div className="max-w-2xl">
        <p className="text-xs font-semibold uppercase tracking-[0.18em] text-cyan-400">Pricing</p>
        <h1 className="mt-2 text-4xl font-semibold tracking-tight text-white">Published plans</h1>
        <p className="mt-4 text-muted-ink">
          Plan details come from the billing catalog. Payment checkout is only available when a provider is configured.
        </p>
      </div>

      <div className="mt-12">
        {plans.isPending ? <SkeletonCards count={3} /> : null}
        {plans.isError ? <ErrorState title="Plans unavailable" message={toErrorMessage(plans.error)} onRetry={() => void plans.refetch()} /> : null}
        {plans.isSuccess && plans.data.length === 0 ? (
          <EmptyState title="No plans published" description="Plan information has not been configured for this deployment." />
        ) : null}
        {plans.isSuccess && plans.data.length > 0 ? (
          <div className="grid gap-5 md:grid-cols-2 lg:grid-cols-3">
            {plans.data.map((plan) => (
              <Card key={plan.id ?? plan.code ?? plan.name ?? 'plan'} className="flex flex-col p-6">
                <CardHeader className="px-0 pb-2">
                  <CardTitle>{plan.name ?? humanize(plan.code ?? 'Plan')}</CardTitle>
                  <CardDescription>
                    {plan.price_monthly_usd === undefined || plan.price_monthly_usd === null
                      ? 'Contact your administrator'
                      : `$${formatNumber(plan.price_monthly_usd)} / month`}
                  </CardDescription>
                </CardHeader>
                <CardContent className="flex-1 px-0">
                  {plan.description ? <p className="mb-4 text-sm text-slate-300">{plan.description}</p> : null}
                  <ul className="space-y-2 text-sm text-slate-300">
                    {Object.entries(plan.limits ?? {}).map(([key, value]) => (
                      <li key={key} className="flex gap-2">
                        <Check className="mt-0.5 size-4 shrink-0 text-cyan-300" aria-hidden="true" />
                        <span>{humanize(key)}: {typeof value === 'object' ? JSON.stringify(value) : String(value)}</span>
                      </li>
                    ))}
                    {Object.keys(plan.limits ?? {}).length === 0 ? (
                      <li className="text-sm text-muted-ink">Plan limits are managed by your administrator.</li>
                    ) : null}
                  </ul>
                </CardContent>
                <Button asChild variant="outline" className="mt-4">
                  <Link href="/register">
                    Get started <ArrowRight className="size-4" aria-hidden="true" />
                  </Link>
                </Button>
              </Card>
            ))}
          </div>
        ) : null}
      </div>
    </div>
  );
}
