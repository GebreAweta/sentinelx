'use client';

import { useQuery } from '@tanstack/react-query';
import { Bug, RefreshCw, ScanLine, ServerCog } from 'lucide-react';
import { toast } from 'sonner';
import { MetricCard } from '@/components/dashboard/metric-card';
import { SeverityChart } from '@/components/charts/severity-chart';
import { TrendsChart } from '@/components/charts/trends-chart';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { PageHeader } from '@/components/ui/page-header';
import { ErrorState } from '@/components/ui/states';
import { SkeletonCards, Skeleton } from '@/components/ui/skeleton';
import { apiFetch } from '@/lib/api/client';
import { endpoints } from '@/lib/api/endpoints';
import { queryKeys } from '@/lib/api/hooks';
import { toErrorMessage } from '@/lib/api/errors';
import {
  dashboardOverviewSchema,
  dashboardTrendsSchema,
} from '@/lib/api/schemas';
import { normalizeOverview, normalizeTrends } from '@/lib/api/normalize';
import { formatNumber } from '@/lib/utils';

export default function DashboardPage() {
  const overview = useQuery({
    queryKey: queryKeys.overview(),
    queryFn: async ({ signal }) =>
      apiFetch(endpoints.dashboardOverview, { schema: dashboardOverviewSchema, signal }),
    select: normalizeOverview,
    refetchInterval: 60_000,
  });

  const trends = useQuery({
    queryKey: queryKeys.trends(30),
    queryFn: async ({ signal }) =>
      apiFetch(endpoints.dashboardTrends, { schema: dashboardTrendsSchema, query: { days: 30 }, signal }),
    select: normalizeTrends,
    refetchInterval: 60_000,
  });

  const data = overview.data;
  const criticalCount = data?.severityCounts.CRITICAL ?? null;

  const refreshAll = () => {
    void Promise.all([overview.refetch(), trends.refetch()]).then((results) => {
      if (results.some((result) => result.error)) toast.error('Could not refresh dashboard data');
      else toast.success('Dashboard updated');
    });
  };

  return (
    <>
      <PageHeader
        eyebrow="Workspace"
        title="Security overview"
        description="Live counts from your organization's assets, scans, and findings."
        actions={
          <Button variant="outline" size="sm" onClick={refreshAll} disabled={overview.isFetching}>
            <RefreshCw className={`size-4 ${overview.isFetching ? 'animate-spin' : ''}`} /> Refresh
          </Button>
        }
      />

      {overview.isPending ? <SkeletonCards /> : null}
      {overview.isError ? (
        <ErrorState message={toErrorMessage(overview.error)} onRetry={() => void overview.refetch()} />
      ) : null}

      {data ? (
        <div className="space-y-6">
          <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <MetricCard
              label="Verified assets"
              value={formatNumber(data.verifiedAssets)}
              caption={data.totalAssets !== null ? `of ${formatNumber(data.totalAssets)} registered` : undefined}
              icon={<ServerCog className="size-4" />}
            />
            <MetricCard
              label="Scans"
              value={formatNumber(data.totalScans)}
              caption={data.runningScans !== null ? `${formatNumber(data.runningScans)} running` : undefined}
              icon={<ScanLine className="size-4" />}
            />
            <MetricCard
              label="Completed scans (30d)"
              value={formatNumber(data.completedScans)}
              caption="Completed in the last 30 days"
              icon={<ScanLine className="size-4" />}
            />
            <MetricCard
              label="Open findings"
              value={formatNumber(data.totalFindings)}
              caption={criticalCount !== null ? `${formatNumber(criticalCount)} critical` : undefined}
              icon={<Bug className="size-4" />}
            />
          </div>

          <div className="grid gap-4 lg:grid-cols-2">
            <Card>
              <CardHeader>
                <CardTitle>Findings by severity</CardTitle>
                <CardDescription>Distribution of open findings reported by the overview endpoint.</CardDescription>
              </CardHeader>
              <CardContent>
                <SeverityChart counts={data.severityCounts} />
              </CardContent>
            </Card>
            <Card>
              <CardHeader>
                <CardTitle>Activity trends</CardTitle>
                <CardDescription>Scans and findings over the last 30 days.</CardDescription>
              </CardHeader>
              <CardContent>
                {trends.isPending ? <Skeleton className="h-64 w-full" /> : null}
                {trends.isError ? <ErrorState title="Trends unavailable" message={toErrorMessage(trends.error)} onRetry={() => void trends.refetch()} /> : null}
                {trends.data ? <TrendsChart points={trends.data} /> : null}
              </CardContent>
            </Card>
          </div>
        </div>
      ) : null}
    </>
  );
}
