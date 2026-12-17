'use client';

import { useState } from 'react';
import Link from 'next/link';
import { useQuery } from '@tanstack/react-query';
import { z } from 'zod';
import { toast } from 'sonner';
import { Download } from 'lucide-react';
import { GenerateReportDialog } from '@/components/reports/generate-report-dialog';
import { DataTable, type DataTableColumn } from '@/components/ui/data-table';
import { Badge, type BadgeProps } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { PageHeader } from '@/components/ui/page-header';
import { ErrorState } from '@/components/ui/states';
import { apiDownload, apiFetch, triggerBrowserDownload } from '@/lib/api/client';
import { endpoints } from '@/lib/api/endpoints';
import { queryKeys } from '@/lib/api/hooks';
import { toErrorMessage } from '@/lib/api/errors';
import { parsePage } from '@/lib/api/pagination';
import { reportSchema, type Report } from '@/lib/api/schemas';
import { formatDate, humanize } from '@/lib/utils';

const reportTones: Record<string, BadgeProps['variant']> = {
  PENDING: 'warning',
  GENERATING: 'info',
  READY: 'success',
  FAILED: 'danger',
};

function ReportStatusBadge({ status }: { status: string | null | undefined }) {
  const value = status?.toUpperCase() ?? 'UNKNOWN';
  return <Badge variant={reportTones[value] ?? 'neutral'}>{humanize(value)}</Badge>;
}

export default function ReportsPage() {
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);

  const query = useQuery({
    queryKey: queryKeys.reports({ page, page_size: pageSize }),
    queryFn: async ({ signal }) => {
      const raw = await apiFetch<unknown>(endpoints.reports, {
        schema: z.unknown(),
        signal,
        query: { page, page_size: pageSize },
      });
      return parsePage(reportSchema, raw, pageSize);
    },
    refetchInterval: 15_000,
  });

  const download = async (id: string) => {
    try {
      const { blob, filename } = await apiDownload(endpoints.reportDownload(id));
      triggerBrowserDownload(blob, filename);
      toast.success('Download started');
    } catch (error) {
      toast.error(toErrorMessage(error));
    }
  };

  const columns: Array<DataTableColumn<Report>> = [
    {
      key: 'file_name',
      header: 'Report',
      cell: (report) => (
        <Link className="font-medium text-slate-100 hover:text-cyan-300" href={`/reports/${report.id}`}>
          {report.file_name ?? `Report ${report.id.slice(0, 8)}`}
        </Link>
      ),
    },
    { key: 'report_type', header: 'Type', cell: (report) => humanize(report.report_type ?? '—') },
    {
      key: 'status',
      header: 'Status',
      cell: (report) => (
        <div className="space-y-1">
          <ReportStatusBadge status={report.status} />
          {report.error ? <p className="max-w-xs text-xs text-rose-300">{report.error}</p> : null}
        </div>
      ),
    },
    {
      key: 'scan_id',
      header: 'Scan',
      cell: (report) =>
        report.scan_id ? (
          <Link className="text-cyan-300 hover:underline" href={`/scans/${report.scan_id}`}>
            {report.scan_id.slice(0, 8)}
          </Link>
        ) : (
          '—'
        ),
    },
    { key: 'created_at', header: 'Created', cell: (report) => <span className="text-xs text-muted-ink">{formatDate(report.created_at)}</span> },
    { key: 'expires_at', header: 'Expires', cell: (report) => <span className="text-xs text-muted-ink">{formatDate(report.expires_at)}</span> },
    {
      key: 'action',
      header: '',
      cell: (report) => (
        <Button
          variant="ghost"
          size="sm"
          disabled={report.status !== 'ready'}
          onClick={() => void download(report.id)}
        >
          <Download className="size-4" /> Download
        </Button>
      ),
    },
  ];

  return (
    <>
      <PageHeader
        eyebrow="Deliverables"
        title="Reports"
        description="Generate and download assessment reports from backend artifacts."
        actions={<GenerateReportDialog />}
      />

      <div className="glass-panel rounded-xl">
        {query.isError ? (
          <ErrorState message={toErrorMessage(query.error)} onRetry={() => void query.refetch()} />
        ) : (
          <DataTable
            columns={columns}
            data={query.data?.items ?? []}
            rowKey={(report) => report.id}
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
            emptyTitle="No reports"
            emptyDescription="Generate a report to see it here."
          />
        )}
      </div>
    </>
  );
}
