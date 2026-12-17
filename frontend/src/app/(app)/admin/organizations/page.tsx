'use client';

import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { z } from 'zod';
import { DataTable, type DataTableColumn } from '@/components/ui/data-table';
import { PageHeader } from '@/components/ui/page-header';
import { ErrorState } from '@/components/ui/states';
import { StatusBadge } from '@/components/ui/status-badge';
import { apiFetch } from '@/lib/api/client';
import { endpoints } from '@/lib/api/endpoints';
import { queryKeys } from '@/lib/api/hooks';
import { toErrorMessage } from '@/lib/api/errors';
import { parsePage } from '@/lib/api/pagination';
import { organizationSchema, type Organization } from '@/lib/api/schemas';
import { formatDate, formatNumber } from '@/lib/utils';

export default function AdminOrganizationsPage() {
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const query = useQuery({
    queryKey: queryKeys.admin('organizations', { page, page_size: pageSize }),
    queryFn: async ({ signal }) => {
      const raw = await apiFetch<unknown>(endpoints.adminOrganizations, { schema: z.unknown(), signal, query: { page, page_size: pageSize } });
      return parsePage(organizationSchema, raw, pageSize);
    },
  });

  const columns: Array<DataTableColumn<Organization>> = [
    { key: 'name', header: 'Organization', cell: (org) => <div><p className="font-medium text-slate-100">{org.name ?? '—'}</p><p className="text-xs text-muted-ink">{org.slug ?? org.id.slice(0, 8)}</p></div> },
    { key: 'members', header: 'Members', cell: (org) => formatNumber(org.member_count) },
    { key: 'status', header: 'Status', cell: (org) => <StatusBadge status={org.deleted_at ? 'DELETED' : 'ACTIVE'} /> },
    { key: 'created', header: 'Created', cell: (org) => <span className="text-xs text-muted-ink">{formatDate(org.created_at)}</span> },
  ];

  return (
    <>
      <PageHeader eyebrow="Platform" title="Organizations" description="Tenants with their membership counts and deletion status." />
      <div className="glass-panel rounded-xl">
        {query.isError ? <ErrorState message={toErrorMessage(query.error)} onRetry={() => void query.refetch()} /> : (
          <DataTable
            columns={columns}
            data={query.data?.items ?? []}
            rowKey={(org) => org.id}
            isLoading={query.isPending}
            pagination={query.data ? { page: query.data.meta.page, pageSize: query.data.meta.page_size, total: query.data.meta.total, hasNext: query.data.meta.has_next } : undefined}
            onPageChange={setPage}
            onPageSizeChange={(size) => { setPageSize(size); setPage(1); }}
            emptyTitle="No organizations"
            emptyDescription="No organizations were returned by the admin endpoint."
          />
        )}
      </div>
    </>
  );
}
