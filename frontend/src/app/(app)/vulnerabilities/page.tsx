'use client';

import { Suspense, useState } from 'react';
import Link from 'next/link';
import { useRouter, useSearchParams } from 'next/navigation';
import { useQuery } from '@tanstack/react-query';
import { z } from 'zod';
import { DataTable, type DataTableColumn } from '@/components/ui/data-table';
import { PageHeader } from '@/components/ui/page-header';
import { SeverityBadge, StatusBadge } from '@/components/ui/status-badge';
import { ErrorState } from '@/components/ui/states';
import { Button } from '@/components/ui/button';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { apiFetch } from '@/lib/api/client';
import { endpoints } from '@/lib/api/endpoints';
import { queryKeys } from '@/lib/api/hooks';
import { toErrorMessage } from '@/lib/api/errors';
import { parsePage } from '@/lib/api/pagination';
import { vulnerabilitySchema, type Vulnerability } from '@/lib/api/schemas';
import { SEVERITIES, VULNERABILITY_STATUSES } from '@/lib/constants';
import { formatDate, humanize } from '@/lib/utils';

function VulnerabilitiesContent() {
  const searchParams = useSearchParams();
  const router = useRouter();
  const assetId = searchParams.get('asset_id') ?? '';
  const scanId = searchParams.get('scan_id') ?? '';
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const [severity, setSeverity] = useState('all');
  const [status, setStatus] = useState('all');

  const query = useQuery({
    queryKey: queryKeys.vulnerabilities({
      page,
      page_size: pageSize,
      severity,
      status,
      asset_id: assetId,
      scan_id: scanId,
    }),
    queryFn: async ({ signal }) => {
      const raw = await apiFetch<unknown>(endpoints.vulnerabilities, {
        schema: z.unknown(),
        signal,
        query: {
          page,
          page_size: pageSize,
          severity: severity === 'all' ? undefined : severity,
          status: status === 'all' ? undefined : status,
          asset_id: assetId || undefined,
          scan_id: scanId || undefined,
        },
      });
      return parsePage(vulnerabilitySchema, raw, pageSize);
    },
  });

  const columns: Array<DataTableColumn<Vulnerability>> = [
    {
      key: 'title',
      header: 'Finding',
      cell: (finding) => (
        <div className="max-w-sm">
          <Link className="font-medium text-slate-100 hover:text-cyan-300" href={`/vulnerabilities/${finding.id}`}>
            {finding.title ?? finding.rule_id ?? 'Finding'}
          </Link>
          <p className="truncate text-xs text-muted-ink">{finding.description ?? ''}</p>
        </div>
      ),
    },
    { key: 'severity', header: 'Severity', cell: (finding) => <SeverityBadge severity={finding.severity} /> },
    { key: 'status', header: 'Status', cell: (finding) => <StatusBadge status={finding.status} /> },
    {
      key: 'asset',
      header: 'Asset',
      cell: (finding) =>
        finding.asset_id ? (
          <Link className="text-cyan-300 hover:underline" href={`/assets/${finding.asset_id}`}>
            {finding.asset_id.slice(0, 8)}
          </Link>
        ) : (
          '—'
        ),
    },
    { key: 'cvss', header: 'CVSS', cell: (finding) => (finding.cvss === null || finding.cvss === undefined ? '—' : finding.cvss.toFixed(1)) },
    {
      key: 'created',
      header: 'Detected',
      cell: (finding) => <span className="text-xs text-muted-ink">{formatDate(finding.first_seen ?? finding.created_at)}</span>,
    },
    {
      key: 'action',
      header: '',
      cell: (finding) => <Button asChild variant="ghost" size="sm"><Link href={`/vulnerabilities/${finding.id}`}>Open</Link></Button>,
    },
  ];

  return (
    <>
      <PageHeader
        eyebrow="Findings"
        title="Vulnerabilities"
        description="Triage findings by severity, status, and affected asset."
      />

      {(assetId || scanId) ? (
        <div className="mb-4 flex flex-wrap items-center gap-2 text-xs text-muted-ink">
          {assetId ? <span className="rounded border border-line bg-white/5 px-2 py-1">Asset {assetId.slice(0, 8)}</span> : null}
          {scanId ? <span className="rounded border border-line bg-white/5 px-2 py-1">Scan {scanId.slice(0, 8)}</span> : null}
          <Button variant="ghost" size="sm" onClick={() => { setPage(1); router.replace('/vulnerabilities'); }}>
            Clear filters
          </Button>
        </div>
      ) : null}

      <div className="mb-4 flex flex-col gap-3 md:flex-row">
        <Select value={severity} onValueChange={(value) => { setSeverity(value); setPage(1); }}>
          <SelectTrigger className="w-full md:w-48" aria-label="Filter by severity"><SelectValue /></SelectTrigger>
          <SelectContent>
            <SelectItem value="all">All severities</SelectItem>
            {SEVERITIES.map((value) => <SelectItem key={value} value={value}>{humanize(value)}</SelectItem>)}
          </SelectContent>
        </Select>
        <Select value={status} onValueChange={(value) => { setStatus(value); setPage(1); }}>
          <SelectTrigger className="w-full md:w-48" aria-label="Filter by status"><SelectValue /></SelectTrigger>
          <SelectContent>
            <SelectItem value="all">All statuses</SelectItem>
            {VULNERABILITY_STATUSES.map((value) => <SelectItem key={value} value={value}>{humanize(value)}</SelectItem>)}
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
            rowKey={(finding) => finding.id}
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
            emptyTitle={assetId || scanId ? 'No findings match these filters' : 'No findings'}
            emptyDescription="Findings from completed assessments will appear here."
          />
        )}
      </div>
    </>
  );
}

export default function VulnerabilitiesPage() {
  return (
    <Suspense fallback={<div className="h-96 animate-pulse rounded-xl bg-white/5" />}>
      <VulnerabilitiesContent />
    </Suspense>
  );
}
