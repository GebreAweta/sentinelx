'use client';

import { Suspense, useState } from 'react';
import Link from 'next/link';
import { useRouter, useSearchParams } from 'next/navigation';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { z } from 'zod';
import { toast } from 'sonner';
import { StartScanDialog } from '@/components/scans/start-scan-dialog';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { DataTable, type DataTableColumn, type DataTableSort } from '@/components/ui/data-table';
import { Button } from '@/components/ui/button';
import { PageHeader } from '@/components/ui/page-header';
import { StatusBadge } from '@/components/ui/status-badge';
import { ErrorState } from '@/components/ui/states';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { apiFetch } from '@/lib/api/client';
import { endpoints } from '@/lib/api/endpoints';
import { queryKeys, useApiMutation } from '@/lib/api/hooks';
import { toErrorMessage } from '@/lib/api/errors';
import { parsePage } from '@/lib/api/pagination';
import { scanSchema, type Scan } from '@/lib/api/schemas';
import { formatDate } from '@/lib/utils';

type ScanStatusFilter =
  | 'all'
  | 'pending'
  | 'dispatched'
  | 'running'
  | 'completed'
  | 'failed'
  | 'cancelled';

const CANCELLABLE_STATUSES = ['pending', 'dispatched', 'running'];

function ScansContent() {
  const searchParams = useSearchParams();
  const router = useRouter();
  const assetId = searchParams.get('asset_id') ?? '';
  const queryClient = useQueryClient();
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const [status, setStatus] = useState<ScanStatusFilter>('all');
  const [sort, setSort] = useState<DataTableSort>({ key: 'created_at', direction: 'desc' });
  const [cancelId, setCancelId] = useState<string | null>(null);

  const sortParam = `${sort.direction === 'desc' ? '-' : ''}${sort.key}`;

  const query = useQuery({
    queryKey: queryKeys.scans({ page, page_size: pageSize, status, asset_id: assetId, sort: sortParam }),
    queryFn: async ({ signal }) => {
      const raw = await apiFetch<unknown>(endpoints.scans, {
        schema: z.unknown(),
        signal,
        query: {
          page,
          page_size: pageSize,
          status: status === 'all' ? undefined : status,
          asset_id: assetId || undefined,
          sort: sortParam,
        },
      });
      return parsePage(scanSchema, raw, pageSize);
    },
    refetchInterval: 15_000,
  });

  const cancel = useApiMutation<unknown, string>({
    path: (id) => endpoints.scanCancel(id),
    method: 'POST',
    schema: z.unknown(),
    options: {
      onSuccess: async () => {
        toast.success('Cancel request submitted');
        await queryClient.invalidateQueries({ queryKey: queryKeys.scans() });
      },
      onError: (error) => toast.error(toErrorMessage(error)),
    },
  });

  const cancellable = (value: string | undefined): boolean =>
    CANCELLABLE_STATUSES.includes((value ?? '').toLowerCase());

  const columns: Array<DataTableColumn<Scan>> = [
    {
      key: 'id',
      header: 'Scan',
      cell: (scan) => (
        <Link className="font-mono text-sm text-cyan-300 hover:underline" href={`/scans/${scan.id}`}>
          {scan.id.slice(0, 8)}
        </Link>
      ),
    },
    {
      key: 'asset',
      header: 'Asset',
      cell: (scan) =>
        scan.asset_id ? (
          <Link className="text-cyan-300 hover:underline" href={`/assets/${scan.asset_id}`}>
            {scan.asset_id.slice(0, 8)}
          </Link>
        ) : (
          '—'
        ),
    },
    {
      key: 'status',
      header: 'Status',
      sortKey: 'status',
      cell: (scan) => <StatusBadge status={scan.status} />,
    },
    {
      key: 'modules',
      header: 'Modules',
      cell: (scan) => (scan.requested_modules ?? scan.modules ?? []).join(', ') || '—',
    },
    {
      key: 'created_at',
      header: 'Created',
      sortKey: 'created_at',
      cell: (scan) => <span className="text-xs text-muted-ink">{formatDate(scan.created_at)}</span>,
    },
    {
      key: 'actions',
      header: '',
      cell: (scan) =>
        cancellable(scan.status) ? (
          <Button variant="ghost" size="sm" onClick={() => setCancelId(scan.id)}>Cancel</Button>
        ) : null,
    },
  ];

  return (
    <>
      <PageHeader
        eyebrow="Assessments"
        title="Scans"
        description="Queue, monitor, and cancel safety-bounded assessments."
        actions={<StartScanDialog defaultAssetId={assetId || undefined} />}
      />

      <div className="mb-4 flex items-center gap-3">
        <Select value={status} onValueChange={(value) => { setStatus(value as ScanStatusFilter); setPage(1); }}>
          <SelectTrigger className="w-48" aria-label="Filter scans by status">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">All statuses</SelectItem>
            <SelectItem value="pending">Pending</SelectItem>
            <SelectItem value="dispatched">Dispatched</SelectItem>
            <SelectItem value="running">Running</SelectItem>
            <SelectItem value="completed">Completed</SelectItem>
            <SelectItem value="failed">Failed</SelectItem>
            <SelectItem value="cancelled">Cancelled</SelectItem>
          </SelectContent>
        </Select>
        {assetId ? (
          <Button variant="ghost" size="sm" onClick={() => router.replace('/scans')}>
            Clear asset filter
          </Button>
        ) : null}
      </div>

      <div className="glass-panel rounded-xl">
        {query.isError ? (
          <ErrorState message={toErrorMessage(query.error)} onRetry={() => void query.refetch()} />
        ) : (
          <DataTable
            columns={columns}
            data={query.data?.items ?? []}
            rowKey={(scan) => scan.id}
            isLoading={query.isPending}
            pagination={
              query.data
                ? {
                    page: query.data.meta.page,
                    pageSize: query.data.meta.page_size,
                    total: query.data.meta.total,
                    hasNext: query.data.meta.has_next,
                  }
                : undefined
            }
            onPageChange={setPage}
            onPageSizeChange={(size) => { setPageSize(size); setPage(1); }}
            sort={sort}
            onSortChange={(key) => {
              if (key !== 'created_at' && key !== 'status') return;
              setSort((current) =>
                current.key === key
                  ? { key, direction: current.direction === 'asc' ? 'desc' : 'asc' }
                  : { key, direction: 'asc' },
              );
              setPage(1);
            }}
            emptyTitle="No scans found"
            emptyDescription="Start a scan to see assessment activity here."
          />
        )}
      </div>

      <ConfirmDialog
        open={cancelId !== null}
        onOpenChange={(open) => { if (!open) setCancelId(null); }}
        title="Cancel scan"
        description="The scan will be stopped at the next authorization checkpoint."
        confirmLabel="Cancel scan"
        pending={cancel.isPending}
        onConfirm={() => {
          if (!cancelId) return;
          const id = cancelId;
          setCancelId(null);
          cancel.mutate(id);
        }}
      />
    </>
  );
}

export default function ScansPage() {
  return (
    <Suspense fallback={<div className="h-96 animate-pulse rounded-xl bg-white/5" />}>
      <ScansContent />
    </Suspense>
  );
}
