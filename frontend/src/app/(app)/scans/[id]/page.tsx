'use client';

import Link from 'next/link';
import { useState } from 'react';
import { useParams } from 'next/navigation';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { z } from 'zod';
import { toast } from 'sonner';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { PageHeader } from '@/components/ui/page-header';
import { SeverityBadge, StatusBadge } from '@/components/ui/status-badge';
import { EmptyState, ErrorState } from '@/components/ui/states';
import { Skeleton } from '@/components/ui/skeleton';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { apiFetch } from '@/lib/api/client';
import { endpoints } from '@/lib/api/endpoints';
import { queryKeys, useApiMutation } from '@/lib/api/hooks';
import { toErrorMessage } from '@/lib/api/errors';
import { parsePage } from '@/lib/api/pagination';
import { scanResultSchema, scanSchema, vulnerabilitySchema } from '@/lib/api/schemas';
import { formatDate, formatNumber, humanize } from '@/lib/utils';

const ACTIVE_STATUSES = ['pending', 'dispatched', 'running'];

export default function ScanDetailPage() {
  const params = useParams<{ id: string }>();
  const id = params.id;
  const queryClient = useQueryClient();
  const [cancelOpen, setCancelOpen] = useState(false);

  const scan = useQuery({
    queryKey: queryKeys.scan(id),
    queryFn: async ({ signal }) => apiFetch(endpoints.scan(id), { schema: scanSchema, signal }),
    refetchInterval: 10_000,
  });

  const results = useQuery({
    queryKey: queryKeys.scanResults(id),
    queryFn: async ({ signal }) => {
      const raw = await apiFetch<unknown>(endpoints.scanResults(id), { schema: z.unknown(), signal });
      const parsed = scanResultSchema.safeParse(raw);
      return parsed.success ? parsed.data : null;
    },
  });

  const findings = useQuery({
    queryKey: queryKeys.vulnerabilities({ scan_id: id }),
    queryFn: async ({ signal }) => {
      const raw = await apiFetch<unknown>(endpoints.vulnerabilities, {
        schema: z.unknown(),
        signal,
        query: { scan_id: id, page_size: 50 },
      });
      return parsePage(vulnerabilitySchema, raw, 50);
    },
  });

  const cancel = useApiMutation<unknown, void>({
    path: endpoints.scanCancel(id),
    method: 'POST',
    schema: z.unknown(),
    options: {
      onSuccess: async () => {
        toast.success('Cancel request submitted');
        await Promise.all([
          queryClient.invalidateQueries({ queryKey: queryKeys.scan(id) }),
          queryClient.invalidateQueries({ queryKey: queryKeys.scans() }),
        ]);
      },
      onError: (error) => toast.error(toErrorMessage(error)),
    },
  });

  if (scan.isPending) return <Skeleton className="h-96 w-full" />;
  if (scan.isError) return <ErrorState message={toErrorMessage(scan.error)} onRetry={() => void scan.refetch()} />;
  if (!scan.data) return <EmptyState title="Scan not found" />;

  const current = scan.data;
  const active = ACTIVE_STATUSES.includes((current.status ?? '').toLowerCase());
  const requestedModules = current.requested_modules ?? current.modules ?? [];
  const resultRows = results.data?.results ?? [];
  const latestResult = resultRows[resultRows.length - 1];

  return (
    <>
      <PageHeader
        eyebrow="Scan"
        title={`Scan ${current.id.slice(0, 8)}`}
        description={`Asset ${current.asset_id?.slice(0, 8) ?? '—'} · created ${formatDate(current.created_at)}`}
        actions={
          <>
            <StatusBadge status={current.status} />
            {active ? (
              <ConfirmDialog
                open={cancelOpen}
                onOpenChange={setCancelOpen}
                title="Cancel scan"
                description="The scan will stop at the next authorization checkpoint."
                confirmLabel="Cancel scan"
                pending={cancel.isPending}
                onConfirm={() => { setCancelOpen(false); cancel.mutate(); }}
                trigger={<Button variant="outline" size="sm">Cancel scan</Button>}
              />
            ) : null}
          </>
        }
      />

      <div className="grid gap-4 md:grid-cols-3">
        <Card>
          <CardHeader><CardTitle>Timeline</CardTitle></CardHeader>
          <CardContent className="space-y-2 text-sm">
            <div className="flex justify-between"><span className="text-muted-ink">Queued</span><span>{formatDate(current.created_at)}</span></div>
            <div className="flex justify-between"><span className="text-muted-ink">Started</span><span>{formatDate(current.started_at)}</span></div>
            <div className="flex justify-between"><span className="text-muted-ink">Finished</span><span>{formatDate(current.finished_at)}</span></div>
            {current.cancelled_at ? (
              <div className="flex justify-between"><span className="text-muted-ink">Cancelled</span><span>{formatDate(current.cancelled_at)}</span></div>
            ) : null}
          </CardContent>
        </Card>
        <Card>
          <CardHeader><CardTitle>Configuration</CardTitle></CardHeader>
          <CardContent className="space-y-2 text-sm">
            <div className="flex justify-between"><span className="text-muted-ink">Modules</span><span>{requestedModules.map(humanize).join(', ') || '—'}</span></div>
            <div className="flex justify-between"><span className="text-muted-ink">Scheduled</span><span>{formatDate(current.scheduled_for)}</span></div>
            <div className="flex justify-between"><span className="text-muted-ink">Findings</span><span>{formatNumber(findings.data?.meta.total)}</span></div>
            {current.asset_id ? (
              <div className="flex justify-between">
                <span className="text-muted-ink">Asset</span>
                <Link className="font-mono text-xs text-cyan-300 hover:underline" href={`/assets/${current.asset_id}`}>
                  {current.asset_id.slice(0, 8)}
                </Link>
              </div>
            ) : null}
          </CardContent>
        </Card>
        <Card>
          <CardHeader><CardTitle>Result status</CardTitle></CardHeader>
          <CardContent className="space-y-2 text-sm">
            <div className="flex justify-between"><span className="text-muted-ink">Report</span><StatusBadge status={results.data?.status ?? current.status} /></div>
            <div className="flex justify-between"><span className="text-muted-ink">Modules recorded</span><span>{formatNumber(resultRows.length)}</span></div>
            <div className="flex justify-between"><span className="text-muted-ink">Last result</span><span>{formatDate(latestResult?.created_at)}</span></div>
          </CardContent>
        </Card>
      </div>

      <div className="mt-6 grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Module output</CardTitle>
            <CardDescription>Results recorded by the assessment modules.</CardDescription>
          </CardHeader>
          <CardContent>
            {results.isError ? <ErrorState message={toErrorMessage(results.error)} onRetry={() => void results.refetch()} /> : null}
            {results.isPending ? <Skeleton className="h-40" /> : null}
            {results.data && resultRows.length === 0 ? <EmptyState title="No module output" description="Results appear when the scan finishes." /> : null}
            <div className="space-y-2">
              {resultRows.map((record, index) => {
                const output = record.result && typeof record.result === 'object'
                  ? (record.result as Record<string, unknown>)
                  : {};
                const outputStatus = typeof output.status === 'string' ? output.status : null;
                const errorCount = Array.isArray(output.errors) ? output.errors.length : 0;
                return (
                  <div key={record.id ?? `${record.module ?? 'module'}-${index}`} className="rounded-lg border border-line/60 bg-white/[0.02] px-3 py-2 text-sm">
                    <div className="flex items-center justify-between gap-2">
                      <span>{humanize(record.module ?? 'module')}</span>
                      <div className="flex items-center gap-2">
                        {outputStatus ? <StatusBadge status={outputStatus} /> : null}
                        <span className="text-xs text-muted-ink">{formatDate(record.created_at)}</span>
                      </div>
                    </div>
                    {errorCount > 0 ? <p className="mt-2 text-xs text-rose-300">{formatNumber(errorCount)} module error(s) reported</p> : null}
                    <details className="mt-2 text-xs text-muted-ink">
                      <summary className="cursor-pointer">Module output</summary>
                      <pre className="scrollbar-thin mt-2 max-h-64 overflow-auto rounded bg-ink-950/80 p-3 font-mono text-[11px] text-slate-300">
                        {JSON.stringify(record.result ?? {}, null, 2)}
                      </pre>
                    </details>
                  </div>
                );
              })}
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex-row items-center justify-between">
            <div>
              <CardTitle>Findings</CardTitle>
              <CardDescription>Vulnerabilities associated with this scan.</CardDescription>
            </div>
            <Button asChild variant="ghost" size="sm">
              <Link href={`/vulnerabilities?scan_id=${encodeURIComponent(id)}`}>View all</Link>
            </Button>
          </CardHeader>
          <CardContent>
            {findings.isError ? <ErrorState message={toErrorMessage(findings.error)} onRetry={() => void findings.refetch()} /> : null}
            {findings.isPending ? <Skeleton className="h-24" /> : null}
            {findings.data?.items.length === 0 ? <EmptyState title="No findings" description="No findings were recorded for this scan." /> : null}
            {findings.data && findings.data.items.length > 0 ? (
              <Table>
                <TableHeader><TableRow><TableHead>Finding</TableHead><TableHead>Severity</TableHead><TableHead>Status</TableHead></TableRow></TableHeader>
                <TableBody>
                  {findings.data.items.map((finding) => (
                    <TableRow key={finding.id}>
                      <TableCell><Link className="text-slate-100 hover:text-cyan-300" href={`/vulnerabilities/${finding.id}`}>{finding.title ?? finding.rule_id ?? 'Finding'}</Link></TableCell>
                      <TableCell><SeverityBadge severity={finding.severity} /></TableCell>
                      <TableCell><StatusBadge status={finding.status} /></TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            ) : null}
          </CardContent>
        </Card>
      </div>
    </>
  );
}
