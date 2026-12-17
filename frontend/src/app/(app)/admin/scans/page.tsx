'use client';

import Link from 'next/link';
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
import { scanSchema, type Scan } from '@/lib/api/schemas';
import { formatDate } from '@/lib/utils';

export default function AdminScansPage() {
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const query = useQuery({
    queryKey: queryKeys.admin('scans', { page, page_size: pageSize }),
    queryFn: async ({ signal }) => {
      const raw = await apiFetch<unknown>(endpoints.adminScans, { schema: z.unknown(), signal, query: { page, page_size: pageSize } });
      return parsePage(scanSchema, raw, pageSize);
    },
    refetchInterval: 30_000,
  });

  const columns: Array<DataTableColumn<Scan>> = [
    { key: 'id', header: 'Scan', cell: (scan) => <Link className="font-mono text-sm text-cyan-300 hover:underline" href={`/scans/${scan.id}`}>{scan.id.slice(0, 8)}</Link> },
    { key: 'organization', header: 'Organization', cell: (scan) => <span className="font-mono text-xs text-slate-300">{scan.organization_id?.slice(0, 8) ?? '—'}</span> },
    { key: 'asset', header: 'Asset', cell: (scan) => (scan.asset_id ? <Link className="font-mono text-xs text-slate-300 hover:text-cyan-300" href={`/assets/${scan.asset_id}`}>{scan.asset_value ?? scan.asset_id.slice(0, 8)}</Link> : '—') },
    { key: 'status', header: 'Status', cell: (scan) => <StatusBadge status={scan.status} /> },
    { key: 'created', header: 'Created', cell: (scan) => <span className="text-xs text-muted-ink">{formatDate(scan.created_at)}</span> },
  ];

  return (
    <>
      <PageHeader eyebrow="Platform" title="Scans" description="Assessment activity returned by the platform admin endpoint." />
      <div className="glass-panel rounded-xl">
        {query.isError ? <ErrorState message={toErrorMessage(query.error)} onRetry={() => void query.refetch()} /> : (
          <DataTable
            columns={columns}
            data={query.data?.items ?? []}
            rowKey={(scan) => scan.id}
            isLoading={query.isPending}
            pagination={query.data ? { page: query.data.meta.page, pageSize: query.data.meta.page_size, total: query.data.meta.total, hasNext: query.data.meta.has_next } : undefined}
            onPageChange={setPage}
            onPageSizeChange={(size) => { setPageSize(size); setPage(1); }}
            emptyTitle="No scans"
            emptyDescription="Platform scan activity will appear here."
          />
        )}
      </div>
    </>
  );
}
