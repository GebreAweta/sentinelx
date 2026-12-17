'use client';

import Link from 'next/link';
import { useParams } from 'next/navigation';
import { useQuery } from '@tanstack/react-query';
import { toast } from 'sonner';
import { Download } from 'lucide-react';
import { apiDownload, apiFetch, triggerBrowserDownload } from '@/lib/api/client';
import { endpoints } from '@/lib/api/endpoints';
import { queryKeys } from '@/lib/api/hooks';
import { toErrorMessage } from '@/lib/api/errors';
import { reportSchema } from '@/lib/api/schemas';
import { Badge, type BadgeProps } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { PageHeader } from '@/components/ui/page-header';
import { ErrorState, EmptyState } from '@/components/ui/states';
import { Skeleton } from '@/components/ui/skeleton';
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

export default function ReportDetailPage() {
  const params = useParams<{ id: string }>();
  const id = params.id;

  const report = useQuery({
    queryKey: queryKeys.report(id),
    queryFn: async ({ signal }) => apiFetch(endpoints.report(id), { schema: reportSchema, signal }),
    refetchInterval: 15_000,
  });

  const download = async () => {
    try {
      const { blob, filename } = await apiDownload(endpoints.reportDownload(id));
      triggerBrowserDownload(blob, filename);
      toast.success('Download started');
    } catch (error) {
      toast.error(toErrorMessage(error));
    }
  };

  if (report.isPending) return <Skeleton className="h-96 w-full" />;
  if (report.isError) return <ErrorState message={toErrorMessage(report.error)} onRetry={() => void report.refetch()} />;
  if (!report.data) return <EmptyState title="Report not found" />;

  const current = report.data;
  const ready = current.status === 'ready';

  return (
    <>
      <PageHeader
        eyebrow="Report"
        title={current.file_name ?? `Report ${current.id.slice(0, 8)}`}
        description={`Created ${formatDate(current.created_at)}`}
        actions={<><ReportStatusBadge status={current.status} /><Button disabled={!ready} onClick={() => void download()}><Download className="size-4" /> Download</Button></>}
      />
      <Card className="max-w-2xl">
        <CardHeader><CardTitle>Report details</CardTitle></CardHeader>
        <CardContent className="space-y-2 text-sm">
          <div className="flex justify-between border-b border-line/60 pb-2"><span className="text-muted-ink">Type</span><span>{humanize(current.report_type ?? '—')}</span></div>
          <div className="flex justify-between border-b border-line/60 pb-2"><span className="text-muted-ink">Status</span><ReportStatusBadge status={current.status} /></div>
          <div className="flex justify-between border-b border-line/60 pb-2"><span className="text-muted-ink">Scan</span><span>{current.scan_id ? <Link className="text-cyan-300 hover:underline" href={`/scans/${current.scan_id}`}>{current.scan_id.slice(0, 8)}</Link> : '—'}</span></div>
          <div className="flex justify-between border-b border-line/60 pb-2"><span className="text-muted-ink">File</span><span className="text-right">{current.file_name ?? '—'}</span></div>
          <div className="flex justify-between border-b border-line/60 pb-2"><span className="text-muted-ink">Expires</span><span>{formatDate(current.expires_at)}</span></div>
          <div className="flex justify-between"><span className="text-muted-ink">Created</span><span>{formatDate(current.created_at)}</span></div>
          {current.error ? <p className="pt-2 text-xs text-rose-300">{current.error}</p> : null}
        </CardContent>
      </Card>
    </>
  );
}
