'use client';

import { useQuery } from '@tanstack/react-query';
import { z } from 'zod';
import { toast } from 'sonner';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { MetricCard } from '@/components/dashboard/metric-card';
import { PageHeader } from '@/components/ui/page-header';
import { ErrorState, EmptyState } from '@/components/ui/states';
import { SkeletonCards } from '@/components/ui/skeleton';
import { apiFetch } from '@/lib/api/client';
import { endpoints } from '@/lib/api/endpoints';
import { queryKeys } from '@/lib/api/hooks';
import { toErrorMessage } from '@/lib/api/errors';
import { parsePage } from '@/lib/api/pagination';
import { billingPlanSchema, billingSubscriptionSchema, billingUsageSchema } from '@/lib/api/schemas';
import { formatDate, formatNumber, humanize } from '@/lib/utils';

const checkoutSchema = z.looseObject({
  url: z.string().optional(),
  checkout_url: z.string().optional(),
  message: z.string().optional(),
});

function formatLimitValue(value: unknown): string {
  if (value === null || value === undefined) return '—';
  if (typeof value === 'object') return JSON.stringify(value);
  return String(value);
}

export default function BillingPage() {
  const subscription = useQuery({
    queryKey: queryKeys.billing(),
    queryFn: ({ signal }) => apiFetch(endpoints.billingSubscription, { schema: billingSubscriptionSchema, signal }),
  });
  const usage = useQuery({
    queryKey: [...queryKeys.billing(), 'usage'],
    queryFn: ({ signal }) => apiFetch(endpoints.billingUsage, { schema: billingUsageSchema, signal }),
  });
  const plans = useQuery({
    queryKey: [...queryKeys.billing(), 'plans'],
    queryFn: async ({ signal }) => {
      const raw = await apiFetch<unknown>(endpoints.billingPlans, { schema: z.unknown(), signal });
      return parsePage(billingPlanSchema, raw, 100).items;
    },
  });

  const startCheckout = async (planCode: string | undefined) => {
    if (!planCode) {
      toast.error('Select a published plan first.');
      return;
    }
    try {
      const result = await apiFetch(endpoints.billingCheckout, {
        method: 'POST',
        body: {
          plan_code: planCode,
          success_url: `${window.location.origin}/billing?checkout=returned`,
        },
        schema: checkoutSchema,
      });
      const url = result.url ?? result.checkout_url;
      if (url) {
        if (url.startsWith('https://')) {
          window.location.assign(url);
          return;
        }
        toast.error('Checkout returned a non-HTTPS URL. No redirect was made.');
        return;
      }
      if (result.message) {
        toast.message(result.message);
        return;
      }
      toast.error('Checkout did not return a secure redirect; no purchase was confirmed.');
    } catch (error) {
      toast.error(toErrorMessage(error));
    }
  };

  if (subscription.isError) {
    return <ErrorState message={toErrorMessage(subscription.error)} onRetry={() => void subscription.refetch()} />;
  }

  return (
    <>
      <PageHeader
        eyebrow="Account"
        title="Billing & usage"
        description="Plan and usage data reported by the billing service."
      />

      {subscription.isPending || usage.isPending ? <SkeletonCards count={4} /> : null}

      <div className="space-y-6">
        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
          <MetricCard
            label="Plan"
            value={subscription.data?.plan_code ? humanize(subscription.data.plan_code) : '—'}
            caption={subscription.data?.status ? humanize(subscription.data.status) : undefined}
          />
          {(usage.data?.items ?? []).map((item) => (
            <MetricCard
              key={item.metric}
              label={humanize(item.metric ?? 'Metric')}
              value={formatNumber(item.quantity)}
              caption={item.limit === null || item.limit === undefined ? undefined : `of ${formatNumber(item.limit)}`}
            />
          ))}
        </div>
        {usage.isError ? <ErrorState message={toErrorMessage(usage.error)} onRetry={() => void usage.refetch()} /> : null}
        {usage.isSuccess && (usage.data?.items?.length ?? 0) === 0 ? (
          <EmptyState title="No usage reported" description="Usage will appear here after the first billing period." />
        ) : null}

        <Card>
          <CardHeader><CardTitle>Subscription</CardTitle><CardDescription>Current plan and billing period from the billing service.</CardDescription></CardHeader>
          <CardContent className="space-y-2 text-sm">
            <div className="flex justify-between border-b border-line/60 pb-2"><span className="text-muted-ink">Plan code</span><span>{subscription.data?.plan_code ?? '—'}</span></div>
            <div className="flex justify-between border-b border-line/60 pb-2"><span className="text-muted-ink">Status</span><span>{subscription.data?.status ? humanize(subscription.data.status) : '—'}</span></div>
            <div className="flex justify-between border-b border-line/60 pb-2"><span className="text-muted-ink">Period starts</span><span>{formatDate(subscription.data?.period_start)}</span></div>
            <div className="flex justify-between"><span className="text-muted-ink">Period ends</span><span>{formatDate(subscription.data?.period_end)}</span></div>
            {Object.keys(subscription.data?.limits ?? {}).length > 0 ? (
              <div className="space-y-1 border-t border-line/60 pt-3">
                <p className="text-xs font-medium uppercase tracking-wider text-muted-ink">Plan limits</p>
                {Object.entries(subscription.data?.limits ?? {}).map(([key, value]) => (
                  <div key={key} className="flex justify-between gap-3">
                    <span className="text-muted-ink">{humanize(key)}</span>
                    <span className="text-right text-slate-200">{formatLimitValue(value)}</span>
                  </div>
                ))}
              </div>
            ) : null}
          </CardContent>
        </Card>

        <Card>
          <CardHeader><CardTitle>Available plans</CardTitle><CardDescription>Plans published by the platform.</CardDescription></CardHeader>
          <CardContent>
            {plans.isPending ? <div className="h-24 animate-pulse rounded-lg bg-white/5" /> : null}
            {plans.isError ? <ErrorState message={toErrorMessage(plans.error)} onRetry={() => void plans.refetch()} /> : null}
            {plans.isSuccess && plans.data.length === 0 ? <EmptyState title="No plans published" description="Plan catalog is not configured." /> : null}
            <div className="grid gap-3 md:grid-cols-3">
              {(plans.data ?? []).map((plan) => (
                <div key={plan.id ?? plan.code ?? plan.name ?? 'plan'} className="rounded-lg border border-line bg-white/[0.02] p-4">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-medium text-slate-100">{plan.name ?? (plan.code ? humanize(plan.code) : 'Plan')}</span>
                    <Badge variant={plan.is_active === false ? 'neutral' : 'default'}>
                      {plan.price_monthly_usd === undefined ? 'Custom' : `$${formatNumber(plan.price_monthly_usd)}/mo`}
                    </Badge>
                  </div>
                  {plan.description ? <p className="mt-2 text-xs text-muted-ink">{plan.description}</p> : null}
                  <div className="mt-3 space-y-1 text-xs text-muted-ink">
                    {plan.code ? <p>Code: {plan.code}</p> : null}
                    {Object.keys(plan.limits ?? {}).length > 0
                      ? Object.entries(plan.limits ?? {}).map(([key, value]) => (
                          <div key={key} className="flex justify-between gap-2">
                            <span>{humanize(key)}</span>
                            <span className="text-right text-slate-200">{formatLimitValue(value)}</span>
                          </div>
                        ))
                      : null}
                  </div>
                  <Button
                    className="mt-4 w-full"
                    variant="outline"
                    size="sm"
                    disabled={!plan.code || plan.is_active === false}
                    onClick={() => void startCheckout(plan.code ?? undefined)}
                  >
                    Checkout
                  </Button>
                </div>
              ))}
            </div>
          </CardContent>
        </Card>
      </div>
    </>
  );
}
