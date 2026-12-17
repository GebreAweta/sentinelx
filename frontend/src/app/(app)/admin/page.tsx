'use client';

import Link from 'next/link';
import { useQuery } from '@tanstack/react-query';
import { z } from 'zod';
import { ArrowUpRight } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { MetricCard } from '@/components/dashboard/metric-card';
import { PageHeader } from '@/components/ui/page-header';
import { StatusBadge } from '@/components/ui/status-badge';
import { ErrorState } from '@/components/ui/states';
import { apiFetch } from '@/lib/api/client';
import { endpoints } from '@/lib/api/endpoints';
import { queryKeys } from '@/lib/api/hooks';
import { toErrorMessage } from '@/lib/api/errors';
import { parsePage } from '@/lib/api/pagination';
import { loose } from '@/lib/api/schemas';
import { formatNumber } from '@/lib/utils';

/** GET /api/v1/admin reports access metadata, not numeric platform metrics. */
const adminRootSchema = loose({
  scope: z.string().optional(),
  role: z.string().optional(),
  capabilities: z.array(z.string()).optional(),
});

function useAdminCount(section: string, endpoint: string) {
  return useQuery({
    queryKey: queryKeys.admin(`${section}-count`, { page: 1, page_size: 1 }),
    queryFn: async ({ signal }) => {
      const raw = await apiFetch<unknown>(endpoint, {
        schema: z.unknown(),
        signal,
        query: { page: 1, page_size: 1 },
      });
      return parsePage(loose({ id: z.string() }), raw, 1).meta.total;
    },
  });
}

export default function AdminOverviewPage() {
  const overview = useQuery({
    queryKey: queryKeys.admin('overview'),
    queryFn: async ({ signal }) => apiFetch(endpoints.admin, { schema: adminRootSchema, signal }),
  });

  const userCount = useAdminCount('users', endpoints.adminUsers);
  const organizationCount = useAdminCount('organizations', endpoints.adminOrganizations);
  const scanCount = useAdminCount('scans', endpoints.adminScans);
  const auditCount = useAdminCount('audit-logs', endpoints.adminAuditLogs);

  const counts = [
    { label: 'Users', query: userCount },
    { label: 'Organizations', query: organizationCount },
    { label: 'Scans', query: scanCount },
    { label: 'Audit events', query: auditCount },
  ];

  const capabilities = overview.data?.capabilities ?? [];

  const sections = [
    { href: '/admin/users', label: 'Users', description: 'Accounts, activation state, and admin flags across the platform.' },
    { href: '/admin/organizations', label: 'Organizations', description: 'Tenants, membership counts, and deletion status.' },
    { href: '/admin/scans', label: 'Scans', description: 'Assessment activity across all tenants.' },
    { href: '/admin/audit-logs', label: 'Audit logs', description: 'Append-only security event history.' },
    { href: '/admin/system-health', label: 'System health', description: 'Dependency status reported by the backend.' },
  ];

  return (
    <>
      <PageHeader
        eyebrow="Platform"
        title="Administration overview"
        description="Access scope and role from the admin endpoint, with totals from the real admin list endpoints."
      />

      {overview.isError ? <ErrorState message={toErrorMessage(overview.error)} onRetry={() => void overview.refetch()} /> : null}
      {overview.isPending ? <div className="h-48 animate-pulse rounded-xl bg-white/5" /> : null}
      {overview.data ? (
        <Card>
          <CardHeader>
            <CardTitle>Admin access</CardTitle>
            <CardDescription>Scope, role, and capabilities reported by the backend.</CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="grid gap-4 sm:grid-cols-2">
              <div>
                <p className="text-xs font-medium uppercase tracking-wider text-muted-ink">Scope</p>
                <p className="mt-1 text-lg font-semibold text-white">{overview.data.scope ?? '—'}</p>
              </div>
              <div>
                <p className="text-xs font-medium uppercase tracking-wider text-muted-ink">Role</p>
                <div className="mt-1"><StatusBadge status={overview.data.role ?? null} /></div>
              </div>
            </div>
            <div>
              <p className="text-xs font-medium uppercase tracking-wider text-muted-ink">Capabilities</p>
              {capabilities.length === 0 ? (
                <p className="mt-1 text-sm text-muted-ink">No capabilities reported.</p>
              ) : (
                <div className="mt-2 flex flex-wrap gap-2">
                  {capabilities.map((capability) => <StatusBadge key={capability} status={capability} />)}
                </div>
              )}
            </div>
          </CardContent>
        </Card>
      ) : null}

      <div className="mt-6">
        <h2 className="mb-3 text-sm font-semibold text-slate-200">Platform totals</h2>
        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
          {counts.map(({ label, query }) => (
            <MetricCard
              key={label}
              label={label}
              value={query.isPending ? '…' : query.isError ? '—' : formatNumber(query.data)}
              caption={query.isPending ? 'Loading…' : query.isError ? 'Unavailable' : 'Total records reported by the backend'}
            />
          ))}
        </div>
      </div>

      <div className="mt-6 grid gap-4 md:grid-cols-2 lg:grid-cols-3">
        {sections.map((section) => (
          <Card key={section.href}>
            <CardHeader>
              <CardTitle>{section.label}</CardTitle>
              <CardDescription>{section.description}</CardDescription>
            </CardHeader>
            <CardContent>
              <Button asChild variant="ghost" size="sm">
                <Link href={section.href}>Open <ArrowUpRight className="size-4" aria-hidden="true" /></Link>
              </Button>
            </CardContent>
          </Card>
        ))}
      </div>
    </>
  );
}
