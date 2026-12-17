'use client';

import Link from 'next/link';
import { useParams } from 'next/navigation';
import { useEffect, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { zodResolver } from '@hookform/resolvers/zod';
import { useForm, useWatch } from 'react-hook-form';
import { z } from 'zod';
import { toast } from 'sonner';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { FormField } from '@/components/ui/form-field';
import { PageHeader } from '@/components/ui/page-header';
import { SeverityBadge, StatusBadge } from '@/components/ui/status-badge';
import { EmptyState, ErrorState } from '@/components/ui/states';
import { Skeleton } from '@/components/ui/skeleton';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Textarea } from '@/components/ui/textarea';
import { apiFetch } from '@/lib/api/client';
import { endpoints } from '@/lib/api/endpoints';
import { queryKeys, useApiMutation } from '@/lib/api/hooks';
import { toErrorMessage } from '@/lib/api/errors';
import { loose, vulnerabilitySchema } from '@/lib/api/schemas';
import { VULNERABILITY_STATUSES } from '@/lib/constants';
import { vulnerabilityUpdateSchema, type VulnerabilityUpdateValues } from '@/lib/forms';
import { formatDate, humanize } from '@/lib/utils';

/** Mirrors `AIAdviceOut` from backend/app/schemas/ai.py. */
const aiAdviceSchema = loose({
  analysis_id: z.string().optional(),
  finding: z.string().optional(),
  risk: z.string().optional(),
  recommendation: z.string().optional(),
  implementation: z.array(z.string()).optional(),
  confidence: z.string().optional(),
  confirmed: z.boolean().optional(),
  usage: z.record(z.string(), z.unknown()).optional(),
  provider: z.string().optional(),
});
type AiAdvice = z.infer<typeof aiAdviceSchema>;

export default function VulnerabilityDetailPage() {
  const params = useParams<{ id: string }>();
  const id = params.id;
  const queryClient = useQueryClient();
  const [advice, setAdvice] = useState<AiAdvice | null>(null);

  const finding = useQuery({
    queryKey: queryKeys.vulnerability(id),
    queryFn: async ({ signal }) => apiFetch(endpoints.vulnerability(id), { schema: vulnerabilitySchema, signal }),
  });

  const {
    register,
    handleSubmit,
    setValue,
    reset,
    control,
    formState: { errors },
  } = useForm<VulnerabilityUpdateValues>({
    resolver: zodResolver(vulnerabilityUpdateSchema),
    defaultValues: { status: 'NEW', note: '' },
  });
  const status = useWatch({ control, name: 'status' }) ?? 'NEW';

  useEffect(() => {
    const current = finding.data?.status;
    if (current && VULNERABILITY_STATUSES.includes(current as (typeof VULNERABILITY_STATUSES)[number])) {
      reset({ status: current as VulnerabilityUpdateValues['status'], note: '' });
    }
  }, [finding.data?.status, reset]);

  const update = useApiMutation<unknown, VulnerabilityUpdateValues>({
    path: endpoints.vulnerability(id),
    method: 'PATCH',
    schema: z.unknown(),
    options: {
      onSuccess: async (_data, variables) => {
        toast.success('Finding status updated');
        reset({ status: variables.status, note: '' });
        await Promise.all([
          queryClient.invalidateQueries({ queryKey: queryKeys.vulnerability(id) }),
          queryClient.invalidateQueries({ queryKey: queryKeys.vulnerabilities() }),
          queryClient.invalidateQueries({ queryKey: queryKeys.overview() }),
        ]);
      },
      onError: (error) => toast.error(toErrorMessage(error)),
    },
  });

  const analyze = useApiMutation<AiAdvice, { finding_id: string; mode: 'analysis' | 'summary' }>({
    path: endpoints.aiAnalyze,
    method: 'POST',
    schema: aiAdviceSchema,
    options: {
      onSuccess: (data) => {
        setAdvice(data);
        toast.success('Analysis received');
      },
      onError: (error) => toast.error(toErrorMessage(error)),
    },
  });

  const remediation = useApiMutation<AiAdvice, { finding_id: string }>({
    path: endpoints.aiRemediation,
    method: 'POST',
    schema: aiAdviceSchema,
    options: {
      onSuccess: (data) => {
        setAdvice(data);
        toast.success('Advisory guidance received');
      },
      onError: (error) => toast.error(toErrorMessage(error)),
    },
  });

  if (finding.isPending) return <Skeleton className="h-96 w-full" />;
  if (finding.isError) return <ErrorState message={toErrorMessage(finding.error)} onRetry={() => void finding.refetch()} />;
  if (!finding.data) return <EmptyState title="Finding not found" />;

  const current = finding.data;
  const evidence = current.evidence;
  const evidenceText =
    typeof evidence === 'string' ? evidence : evidence !== undefined ? JSON.stringify(evidence, null, 2) : null;

  return (
    <>
      <PageHeader
        eyebrow="Finding"
        title={current.title ?? current.rule_id ?? 'Finding'}
        description={`Detected ${formatDate(current.first_seen ?? current.created_at)}${current.scan_id ? ` · scan ${current.scan_id.slice(0, 8)}` : ''}`}
        actions={<><SeverityBadge severity={current.severity} /><StatusBadge status={current.status} /></>}
      />

      <div className="grid gap-4 lg:grid-cols-3">
        <div className="space-y-4 lg:col-span-2">
          <Card>
            <CardHeader><CardTitle>Description</CardTitle></CardHeader>
            <CardContent className="text-sm leading-relaxed text-slate-300">
              {current.description ?? 'No description was provided for this finding.'}
            </CardContent>
          </Card>

          {current.recommendation ? (
            <Card>
              <CardHeader><CardTitle>Recommendation</CardTitle></CardHeader>
              <CardContent className="text-sm leading-relaxed text-slate-300">{current.recommendation}</CardContent>
            </Card>
          ) : null}

          {evidenceText ? (
            <Card>
              <CardHeader><CardTitle>Evidence</CardTitle><CardDescription>Recorded by the assessment module.</CardDescription></CardHeader>
              <CardContent>
                <pre className="scrollbar-thin max-h-80 overflow-auto rounded-lg border border-line bg-ink-950/80 p-4 font-mono text-xs leading-relaxed text-slate-300">
                  {evidenceText}
                </pre>
              </CardContent>
            </Card>
          ) : null}
        </div>

        <div className="space-y-4">
          <Card>
            <CardHeader><CardTitle>Update status</CardTitle><CardDescription>Record triage decisions with an optional note.</CardDescription></CardHeader>
            <CardContent>
              <form
                className="space-y-4"
                noValidate
                onSubmit={handleSubmit((values) => {
                  update.mutate({ ...values, note: values.note || undefined });
                })}
              >
                <FormField label="Status" htmlFor="status" error={errors.status?.message}>
                  <Select value={status} onValueChange={(value) => setValue('status', value as VulnerabilityUpdateValues['status'], { shouldValidate: true })}>
                    <SelectTrigger id="status"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      {VULNERABILITY_STATUSES.map((value) => <SelectItem key={value} value={value}>{humanize(value)}</SelectItem>)}
                    </SelectContent>
                  </Select>
                  <input type="hidden" {...register('status')} />
                </FormField>
                <FormField label="Note" htmlFor="note" error={errors.note?.message}>
                  <Textarea id="note" placeholder="Context for the status change" {...register('note')} />
                </FormField>
                <Button type="submit" className="w-full" disabled={update.isPending}>Save status</Button>
              </form>
            </CardContent>
          </Card>

          <Card>
            <CardHeader><CardTitle>Details</CardTitle></CardHeader>
            <CardContent className="space-y-2 text-sm">
              <div className="flex justify-between"><span className="text-muted-ink">CVSS</span><span>{current.cvss === null || current.cvss === undefined ? '—' : current.cvss.toFixed(1)}</span></div>
              <div className="flex justify-between"><span className="text-muted-ink">Rule</span><span className="font-mono text-xs">{current.rule_id ?? '—'}</span></div>
              <div className="flex justify-between"><span className="text-muted-ink">CWE</span><span>{current.cwe ?? '—'}</span></div>
              <div className="flex justify-between"><span className="text-muted-ink">Confidence</span><span>{humanize(current.confidence ?? '—')}</span></div>
              <div className="flex justify-between"><span className="text-muted-ink">Asset</span>{current.asset_id ? <Link className="text-cyan-300 hover:underline" href={`/assets/${current.asset_id}`}>{current.asset_id.slice(0, 8)}</Link> : <span>—</span>}</div>
              <div className="flex justify-between"><span className="text-muted-ink">First seen</span><span>{formatDate(current.first_seen ?? current.created_at)}</span></div>
              <div className="flex justify-between"><span className="text-muted-ink">Last seen</span><span>{formatDate(current.last_seen)}</span></div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader><CardTitle>Advisory guidance</CardTitle><CardDescription>Optional AI guidance; unavailable without a configured provider.</CardDescription></CardHeader>
            <CardContent className="space-y-3">
              <div className="flex flex-wrap gap-2">
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => analyze.mutate({ finding_id: id, mode: 'analysis' })}
                  disabled={analyze.isPending || remediation.isPending}
                >
                  Analyze finding
                </Button>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => remediation.mutate({ finding_id: id })}
                  disabled={analyze.isPending || remediation.isPending}
                >
                  Request remediation guidance
                </Button>
              </div>
              {advice ? <AdviceView advice={advice} /> : null}
            </CardContent>
          </Card>
        </div>
      </div>
    </>
  );
}

function AdviceView({ advice }: { advice: AiAdvice }) {
  return (
    <div className="space-y-3 rounded-lg border border-line/60 bg-white/[0.02] p-3 text-sm text-slate-300">
      {advice.finding ? <p><span className="text-muted-ink">Finding: </span>{advice.finding}</p> : null}
      {advice.risk ? <p><span className="text-muted-ink">Risk: </span>{advice.risk}</p> : null}
      {advice.recommendation ? <p><span className="text-muted-ink">Recommendation: </span>{advice.recommendation}</p> : null}
      {advice.implementation && advice.implementation.length > 0 ? (
        <div>
          <p className="text-muted-ink">Implementation</p>
          <ol className="mt-1 list-decimal space-y-1 pl-5">
            {advice.implementation.map((step, index) => <li key={index}>{step}</li>)}
          </ol>
        </div>
      ) : null}
      <div className="flex flex-wrap gap-x-4 gap-y-1 border-t border-line/60 pt-2 text-xs text-muted-ink">
        <span>Confidence: {humanize(advice.confidence ?? '—')}</span>
        <span>Confirmed: {advice.confirmed ? 'Yes' : 'No'}</span>
        {advice.provider ? <span>Provider: {advice.provider}</span> : null}
      </div>
    </div>
  );
}
