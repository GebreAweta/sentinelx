'use client';

import { useState } from 'react';
import Link from 'next/link';
import { useQuery } from '@tanstack/react-query';
import { z } from 'zod';
import { RegisterAssetDialog } from '@/components/assets/register-asset-dialog';
import { DataTable, type DataTableColumn } from '@/components/ui/data-table';
import { PageHeader } from '@/components/ui/page-header';
import { StatusBadge } from '@/components/ui/status-badge';
import { ErrorState } from '@/components/ui/states';
import { Button } from '@/components/ui/button';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { apiFetch } from '@/lib/api/client';
import { endpoints } from '@/lib/api/endpoints';
import { queryKeys } from '@/lib/api/hooks';
import { toErrorMessage } from '@/lib/api/errors';
import { assetSchema, type Asset } from '@/lib/api/schemas';
import { parsePage } from '@/lib/api/pagination';
import { formatDate } from '@/lib/utils';

type AssetTypeFilter = 'all' | 'domain' | 'ip';

/** Backend labels are a dictionary; accept arrays only for older cached responses. */
function labelEntries(labels: Asset['labels']): string[] {
  if (!labels) return [];
  if (Array.isArray(labels)) return labels;
  return Object.entries(labels).map(([key, value]) => (value ? `${key}=${String(value)}` : key));
}

export default function AssetsPage() {
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const [assetType, setAssetType] = useState<AssetTypeFilter>('all');

  const query = useQuery({
    queryKey: queryKeys.assets({ page, page_size: pageSize, type: assetType }),
    queryFn: async ({ signal }) => {
      const raw = await apiFetch<unknown>(endpoints.assets, {
        schema: z.unknown(),
        signal,
        query: {
          page,
          page_size: pageSize,
          type: assetType === 'all' ? undefined : assetType,
        },
      });
      return parsePage(assetSchema, raw, pageSize);
    },
  });

  const columns: Array<DataTableColumn<Asset>> = [
    {
      key: 'value',
      header: 'Asset',
      cell: (asset) => (
        <div>
          <Link className="font-medium text-slate-100 hover:text-cyan-300" href={`/assets/${asset.id}`}>
            {asset.display_value ?? asset.value ?? 'Unnamed asset'}
          </Link>
          <p className="text-xs text-muted-ink">{asset.type ?? '—'}</p>
        </div>
      ),
    },
    {
      key: 'status',
      header: 'Verification',
      cell: (asset) => (
        <StatusBadge status={asset.verification_status ?? asset.status ?? (asset.verified === true ? 'VERIFIED' : 'PENDING')} />
      ),
    },
    {
      key: 'labels',
      header: 'Labels',
      cell: (asset) => {
        const labels = labelEntries(asset.labels);
        return (
          <div className="flex flex-wrap gap-1">
            {labels.slice(0, 3).map((label) => (
              <span key={label} className="rounded border border-line bg-white/5 px-1.5 py-0.5 text-[11px] text-slate-300">
                {label}
              </span>
            ))}
            {labels.length === 0 ? <span className="text-muted-ink">—</span> : null}
          </div>
        );
      },
    },
    {
      key: 'created_at',
      header: 'Registered',
      cell: (asset) => <span className="text-xs text-muted-ink">{formatDate(asset.created_at)}</span>,
    },
    {
      key: 'actions',
      header: '',
      cell: (asset) => (
        <Button asChild variant="ghost" size="sm">
          <Link href={`/assets/${asset.id}`}>Open</Link>
        </Button>
      ),
    },
  ];

  return (
    <>
      <PageHeader
        eyebrow="Inventory"
        title="Assets"
        description="Register and verify every external target before authorizing an assessment."
        actions={<RegisterAssetDialog />}
      />

      <div className="mb-4 flex items-center gap-3">
        <Select value={assetType} onValueChange={(value) => { setAssetType(value as AssetTypeFilter); setPage(1); }}>
          <SelectTrigger className="w-48" aria-label="Filter by asset type">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">All types</SelectItem>
            <SelectItem value="domain">Domains</SelectItem>
            <SelectItem value="ip">IP addresses</SelectItem>
          </SelectContent>
        </Select>
      </div>

      <div className="glass-panel rounded-xl">
        {query.isError ? (
          <ErrorState message={toErrorMessage(query.error)} onRetry={() => void query.refetch()} />
        ) : (
          <DataTable
            columns={columns}
            data={query.data?.items ?? []}
            rowKey={(asset) => asset.id}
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
            emptyTitle="No assets registered"
            emptyDescription="Register an asset to begin building your inventory."
          />
        )}
      </div>
    </>
  );
}
