'use client';

import Link from 'next/link';
import { useEffect, useState } from 'react';
import { useParams, useRouter } from 'next/navigation';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { zodResolver } from '@hookform/resolvers/zod';
import { useForm, useWatch } from 'react-hook-form';
import { Clipboard, LoaderCircle, ShieldOff, Trash2 } from 'lucide-react';
import { toast } from 'sonner';
import { z } from 'zod';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { FormField } from '@/components/ui/form-field';
import { Input } from '@/components/ui/input';
import { PageHeader } from '@/components/ui/page-header';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { SeverityBadge, StatusBadge } from '@/components/ui/status-badge';
import { EmptyState, ErrorState } from '@/components/ui/states';
import { Skeleton } from '@/components/ui/skeleton';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { apiFetch } from '@/lib/api/client';
import { endpoints } from '@/lib/api/endpoints';
import { queryKeys, useApiMutation } from '@/lib/api/hooks';
import { toErrorMessage } from '@/lib/api/errors';
import {
  assetSchema,
  scanSchema,
  verificationAttemptSchema,
  verificationIssueSchema,
  verificationSchema,
  vulnerabilitySchema,
  type Asset,
  type Verification,
  type VerificationIssue,
} from '@/lib/api/schemas';
import { parsePage } from '@/lib/api/pagination';
import { verifyAssetSchema, type VerifyAssetValues } from '@/lib/forms';
import { formatDate, humanize } from '@/lib/utils';

function labelEntries(labels: Asset['labels']): Array<[string, string]> {
  if (Array.isArray(labels)) return labels.map((label) => [label, '']);
  if (labels && typeof labels === 'object') {
    return Object.entries(labels).map(([key, value]) => [
      key,
      typeof value === 'string' ? value : value === null || value === undefined ? '' : JSON.stringify(value),
    ]);
  }
  return [];
}

interface IssuedChallenge {
  token: string;
  method: string;
  target: string;
}

export default function AssetDetailPage() {
  const params = useParams<{ id: string }>();
  const router = useRouter();
  const id = params.id;
  const queryClient = useQueryClient();
  const [tab, setTab] = useState('overview');
  const [revokeOpen, setRevokeOpen] = useState(false);
  const [removeOpen, setRemoveOpen] = useState(false);
  const [issuedChallenge, setIssuedChallenge] = useState<IssuedChallenge | null>(null);

  // Radix Tabs are controlled here; a `#verification` URL must select that tab.
  useEffect(() => {
    const syncHash = () => {
      if (window.location.hash === '#verification') setTab('verification');
    };
    syncHash();
    window.addEventListener('hashchange', syncHash);
    return () => window.removeEventListener('hashchange', syncHash);
  }, []);

  const asset = useQuery({
    queryKey: queryKeys.asset(id),
    queryFn: async ({ signal }) => apiFetch(endpoints.asset(id), { schema: assetSchema, signal }),
  });
  const assetType = asset.data?.type;

  const verification = useQuery({
    queryKey: queryKeys.verification(id),
    queryFn: async ({ signal }) => {
      const raw = await apiFetch<unknown>(endpoints.assetVerification(id), { schema: z.unknown(), signal });
      const parsed = verificationSchema.safeParse(raw);
      return parsed.success ? parsed.data : null;
    },
    refetchInterval: (query) => (query.state.data?.status === 'verified' ? false : 10_000),
  });

  const attempts = useQuery({
    queryKey: [...queryKeys.verification(id), 'attempts'],
    queryFn: async ({ signal }) =>
      apiFetch(`${endpoints.asset(id)}/verifications`, {
        schema: z.array(verificationAttemptSchema),
        signal,
      }),
  });

  const scans = useQuery({
    queryKey: queryKeys.scans({ asset_id: id }),
    queryFn: async ({ signal }) => {
      const raw = await apiFetch<unknown>(endpoints.scans, {
        schema: z.unknown(),
        signal,
        query: { asset_id: id, page_size: 10 },
      });
      return parsePage(scanSchema, raw, 10);
    },
  });

  const findings = useQuery({
    queryKey: queryKeys.vulnerabilities({ asset_id: id }),
    queryFn: async ({ signal }) => {
      const raw = await apiFetch<unknown>(endpoints.vulnerabilities, {
        schema: z.unknown(),
        signal,
        query: { asset_id: id, page_size: 20 },
      });
      return parsePage(vulnerabilitySchema, raw, 20);
    },
  });

  const {
    register,
    handleSubmit,
    setValue,
    control,
    formState: { errors },
  } = useForm<VerifyAssetValues>({
    resolver: zodResolver(verifyAssetSchema),
    defaultValues: { method: 'dns_txt', target: '' },
  });
  const method = useWatch({ control, name: 'method' }) ?? 'dns_txt';

  useEffect(() => {
    setValue('method', assetType === 'ip' ? 'manual_ip' : 'dns_txt');
  }, [assetType, setValue]);

  const invalidate = async () => {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: queryKeys.asset(id) }),
      queryClient.invalidateQueries({ queryKey: queryKeys.verification(id) }),
      queryClient.invalidateQueries({ queryKey: queryKeys.assets() }),
      queryClient.invalidateQueries({ queryKey: queryKeys.scans() }),
      queryClient.invalidateQueries({ queryKey: queryKeys.overview() }),
    ]);
  };

  const verify = useApiMutation<VerificationIssue, VerifyAssetValues>({
    path: endpoints.assetVerify(id),
    method: 'POST',
    schema: verificationIssueSchema,
    options: {
      onSuccess: async (result, variables) => {
        const hasToken = Boolean(result.challenge_token) && variables.method !== 'manual_ip';
        setIssuedChallenge(
          hasToken
            ? {
                token: result.challenge_token as string,
                method: variables.method,
                target: result.challenge_target ?? '',
              }
            : null,
        );
        toast.success(hasToken ? 'Challenge issued — copy the value below' : 'Verification check complete');
        await invalidate();
      },
      onError: (error) => toast.error(toErrorMessage(error)),
    },
  });

  const revoke = useApiMutation<unknown, void>({
    path: endpoints.assetRevoke(id),
    method: 'POST',
    schema: z.unknown(),
    options: {
      onSuccess: async () => {
        toast.success('Authorization revoked');
        await invalidate();
      },
      onError: (error) => toast.error(toErrorMessage(error)),
    },
  });

  const remove = useApiMutation<unknown, void>({
    path: () => endpoints.asset(id),
    method: 'DELETE',
    schema: z.unknown(),
    options: {
      onSuccess: async () => {
        toast.success('Asset removed');
        await queryClient.invalidateQueries({ queryKey: queryKeys.assets() });
        router.push('/assets');
      },
      onError: (error) => toast.error(toErrorMessage(error)),
    },
  });

  const copy = async (value: string | undefined) => {
    if (!value) return;
    await navigator.clipboard.writeText(value).catch(() => undefined);
    toast.success('Copied to clipboard');
  };

  if (asset.isPending) return <Skeleton className="h-96 w-full" />;
  if (asset.isError) return <ErrorState message={toErrorMessage(asset.error)} onRetry={() => void asset.refetch()} />;
  if (!asset.data) return <EmptyState title="Asset not found" description="This asset may have been removed." />;

  const current = asset.data;
  const status =
    verification.data?.status ?? current.verification_status ?? (current.verified === true ? 'verified' : current.status) ?? 'pending';
  const grant = verification.data?.authorization_grant;
  const hasGrant = grant === undefined || grant !== null;
  const verified = status === 'verified' && hasGrant;
  const labels = labelEntries(current.labels);
  const evidenceStatus =
    verification.data?.latest_verification?.evidence && typeof verification.data.latest_verification.evidence === 'object'
      ? (verification.data.latest_verification.evidence as Record<string, unknown>).status
      : undefined;

  const authorizationMessage = verified
    ? 'Ownership verified and an active authorization grant is available.'
    : evidenceStatus === 'pending_admin_review'
      ? 'Manual IP review is pending administrator approval.'
      : status === 'revoked'
        ? 'Authorization was revoked. Verify ownership again before scanning.'
        : status === 'expired'
          ? 'The verification challenge or authorization grant has expired.'
          : 'Ownership has not been verified for this asset.';

  return (
    <>
      <PageHeader
        eyebrow="Asset"
        title={current.display_value ?? current.value ?? 'Asset'}
        description={`${humanize(current.type ?? 'asset')} · registered ${formatDate(current.created_at)}`}
        actions={
          <>
            <StatusBadge status={verified ? 'VERIFIED' : status} />
            <Button asChild variant="outline" size="sm">
              <Link href={`/scans?asset_id=${encodeURIComponent(id)}`}>Start scan</Link>
            </Button>
            <ConfirmDialog
              open={revokeOpen}
              onOpenChange={setRevokeOpen}
              title="Revoke authorization"
              description="This blocks future scans until ownership is verified again."
              confirmLabel="Revoke"
              destructive
              pending={revoke.isPending}
              onConfirm={() => {
                setRevokeOpen(false);
                revoke.mutate();
              }}
              trigger={
                <Button variant="outline" size="sm" disabled={!verified}>
                  <ShieldOff className="size-4" /> Revoke
                </Button>
              }
            />
            <ConfirmDialog
              open={removeOpen}
              onOpenChange={setRemoveOpen}
              title="Delete asset"
              description="This permanently removes the asset from your inventory."
              confirmLabel="Delete"
              destructive
              pending={remove.isPending}
              onConfirm={() => {
                setRemoveOpen(false);
                remove.mutate();
              }}
              trigger={
                <Button variant="danger" size="sm">
                  <Trash2 className="size-4" /> Delete
                </Button>
              }
            />
          </>
        }
      />

      <Tabs value={tab} onValueChange={setTab}>
        <TabsList>
          <TabsTrigger value="overview">Overview</TabsTrigger>
          <TabsTrigger value="verification">Verification</TabsTrigger>
          <TabsTrigger value="scans">Scans</TabsTrigger>
          <TabsTrigger value="findings">Findings</TabsTrigger>
        </TabsList>

        <TabsContent value="overview">
          <div className="grid gap-4 md:grid-cols-2">
            <Card>
              <CardHeader><CardTitle>Asset details</CardTitle></CardHeader>
              <CardContent className="space-y-3 text-sm">
                <div className="flex justify-between border-b border-line/60 pb-2"><span className="text-muted-ink">Type</span><span>{humanize(current.type ?? '—')}</span></div>
                <div className="flex justify-between border-b border-line/60 pb-2"><span className="text-muted-ink">Value</span><span className="font-mono">{current.value ?? '—'}</span></div>
                <div className="flex justify-between border-b border-line/60 pb-2"><span className="text-muted-ink">Registered</span><span>{formatDate(current.created_at)}</span></div>
                <div className="flex justify-between gap-4">
                  <span className="text-muted-ink">Labels</span>
                  <span className="text-right">
                    {labels.length === 0
                      ? '—'
                      : labels.slice(0, 5).map(([key, value]) => (value ? `${key}: ${value}` : key)).join(', ')}
                  </span>
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardHeader>
                <CardTitle>Authorization status</CardTitle>
                <CardDescription>Scans require active, verified authorization.</CardDescription>
              </CardHeader>
              <CardContent>
                <p className="text-sm text-slate-200">{authorizationMessage}</p>
                {!verified ? (
                  <Link
                    href="#verification"
                    className="mt-4 inline-block text-sm text-cyan-300 hover:text-cyan-200"
                    onClick={(event) => {
                      event.preventDefault();
                      setTab('verification');
                    }}
                  >
                    Verify ownership
                  </Link>
                ) : null}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        <TabsContent value="verification">
          <div className="grid gap-4 lg:grid-cols-2">
            <Card>
              <CardHeader>
                <CardTitle>Verify ownership</CardTitle>
                <CardDescription>
                  Domain assets use a DNS TXT record or an HTTPS well-known file; IP assets require manual review.
                </CardDescription>
              </CardHeader>
              <CardContent>
                {verification.isError ? <ErrorState message={toErrorMessage(verification.error)} onRetry={() => void verification.refetch()} /> : null}
                <form
                  className="space-y-4"
                  noValidate
                  onSubmit={handleSubmit((values) => {
                    setIssuedChallenge(null);
                    verify.mutate({
                      method: values.method,
                      target: values.method === 'manual_ip' ? values.target || undefined : undefined,
                    });
                  })}
                >
                  <FormField label="Method" htmlFor="method" error={errors.method?.message}>
                    <Select
                      value={method}
                      onValueChange={(value) => {
                        setIssuedChallenge(null);
                        setValue('method', value as VerifyAssetValues['method'], { shouldValidate: true });
                      }}
                    >
                      <SelectTrigger id="method"><SelectValue /></SelectTrigger>
                      <SelectContent>
                        {current.type === 'ip' ? (
                          <SelectItem value="manual_ip">Manual IP review</SelectItem>
                        ) : (
                          <>
                            <SelectItem value="dns_txt">DNS TXT record</SelectItem>
                            <SelectItem value="http_well_known">HTTP well-known file</SelectItem>
                          </>
                        )}
                      </SelectContent>
                    </Select>
                  </FormField>
                  {method === 'manual_ip' ? (
                    <FormField label="IP address" htmlFor="target" error={errors.target?.message}>
                      <Input id="target" placeholder={current.value ?? '192.0.2.10'} {...register('target')} />
                    </FormField>
                  ) : null}
                  <Button type="submit" disabled={verify.isPending}>
                    {verify.isPending ? <LoaderCircle className="size-4 animate-spin" /> : null}
                    Run verification check
                  </Button>
                </form>
                {issuedChallenge ? (
                  <div className="mt-4 rounded-lg border border-cyan-500/40 bg-cyan-500/5 p-3">
                    <p className="text-sm font-medium text-cyan-200">Publish this challenge value</p>
                    <p className="mt-1 text-xs text-muted-ink">
                      {issuedChallenge.method === 'dns_txt'
                        ? `Create a TXT record at ${issuedChallenge.target || 'the challenge target'} with the value below.`
                        : `Serve the value below at ${issuedChallenge.target || 'the challenge URL'}.`}
                    </p>
                    <div className="mt-2 flex items-center gap-2">
                      <code className="min-w-0 flex-1 truncate rounded bg-ink-950 p-2 font-mono text-xs">
                        {issuedChallenge.token}
                      </code>
                      <Button
                        variant="ghost"
                        size="icon"
                        onClick={() => void copy(issuedChallenge.token)}
                        aria-label="Copy challenge value"
                      >
                        <Clipboard className="size-4" />
                      </Button>
                    </div>
                    <p className="mt-2 text-xs text-muted-ink">
                      Shown once. Publish it, then run the check again to confirm.
                    </p>
                  </div>
                ) : null}
              </CardContent>
            </Card>

            <Card>
              <CardHeader><CardTitle>Latest verification</CardTitle></CardHeader>
              <CardContent>
                {verification.isPending ? <Skeleton className="h-40" /> : null}
                {verification.isSuccess && verification.data ? (
                  <VerificationDetails data={verification.data} onCopy={(value) => void copy(value)} />
                ) : verification.isSuccess ? (
                  <EmptyState title="No verification record" description="Run a verification check to begin." />
                ) : null}
              </CardContent>
            </Card>
          </div>

          <Card className="mt-4">
            <CardHeader>
              <CardTitle>Verification history</CardTitle>
              <CardDescription>Challenges issued for this asset, newest first.</CardDescription>
            </CardHeader>
            <CardContent>
              {attempts.isError ? <ErrorState message={toErrorMessage(attempts.error)} onRetry={() => void attempts.refetch()} /> : null}
              {attempts.isPending ? <Skeleton className="h-24" /> : null}
              {attempts.data?.length === 0 ? <EmptyState title="No attempts yet" description="Verification attempts will appear here." /> : null}
              {attempts.data && attempts.data.length > 0 ? (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Method</TableHead><TableHead>Status</TableHead><TableHead>Challenge target</TableHead><TableHead>Created</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {attempts.data.map((attempt, index) => (
                      <TableRow key={attempt.id ?? `${attempt.method ?? 'attempt'}-${index}`}>
                        <TableCell>{humanize(attempt.method ?? '—')}</TableCell>
                        <TableCell><StatusBadge status={attempt.status} /></TableCell>
                        <TableCell className="max-w-xs truncate font-mono text-xs text-slate-300">{attempt.challenge_target ?? '—'}</TableCell>
                        <TableCell className="text-xs text-muted-ink">{formatDate(attempt.created_at)}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              ) : null}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="scans">
          <Card>
            <CardHeader className="flex-row items-center justify-between">
              <CardTitle>Scans for this asset</CardTitle>
              <Button asChild variant="ghost" size="sm">
                <Link href={`/scans?asset_id=${encodeURIComponent(id)}`}>View all</Link>
              </Button>
            </CardHeader>
            <CardContent>
              {scans.isError ? <ErrorState message={toErrorMessage(scans.error)} onRetry={() => void scans.refetch()} /> : null}
              {scans.data?.items.length === 0 ? <EmptyState title="No scans yet" description="Start a scan after verification." /> : null}
              {scans.data && scans.data.items.length > 0 ? (
                <Table>
                  <TableHeader>
                    <TableRow><TableHead>Scan</TableHead><TableHead>Status</TableHead><TableHead>Modules</TableHead><TableHead>Created</TableHead></TableRow>
                  </TableHeader>
                  <TableBody>
                    {scans.data.items.map((scan) => (
                      <TableRow key={scan.id}>
                        <TableCell><Link className="text-cyan-300 hover:underline" href={`/scans/${scan.id}`}>{scan.id.slice(0, 8)}</Link></TableCell>
                        <TableCell><StatusBadge status={scan.status} /></TableCell>
                        <TableCell className="text-xs text-slate-300">{(scan.requested_modules ?? scan.modules ?? []).join(', ') || '—'}</TableCell>
                        <TableCell className="text-xs text-muted-ink">{formatDate(scan.created_at)}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              ) : null}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="findings">
          <Card>
            <CardHeader className="flex-row items-center justify-between">
              <CardTitle>Findings for this asset</CardTitle>
              <Button asChild variant="ghost" size="sm">
                <Link href={`/vulnerabilities?asset_id=${encodeURIComponent(id)}`}>View all</Link>
              </Button>
            </CardHeader>
            <CardContent>
              {findings.isError ? <ErrorState message={toErrorMessage(findings.error)} onRetry={() => void findings.refetch()} /> : null}
              {findings.data?.items.length === 0 ? <EmptyState title="No findings" description="Findings appear after a completed scan." /> : null}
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
        </TabsContent>
      </Tabs>
    </>
  );
}

function VerificationDetails({ data, onCopy }: { data: Verification; onCopy: (value: string | undefined) => void }) {
  const latest = data.latest_verification;
  const grant = data.authorization_grant;
  const evidenceText = latest?.evidence ? JSON.stringify(latest.evidence, null, 2) : null;

  return (
    <div className="space-y-3 text-sm">
      <div className="flex items-center justify-between">
        <span className="text-muted-ink">Status</span>
        <StatusBadge status={data.status ?? 'pending'} />
      </div>
      {latest ? (
        <>
          <div className="flex items-center justify-between border-b border-line/60 pb-2">
            <span className="text-muted-ink">Last check</span>
            <StatusBadge status={latest.status ?? 'pending'} />
          </div>
          <div className="flex items-center justify-between border-b border-line/60 pb-2">
            <span className="text-muted-ink">Method</span>
            <span>{humanize(latest.method ?? '—')}</span>
          </div>
          <div>
            <p className="text-muted-ink">Challenge target</p>
            <div className="mt-1 flex items-center gap-2">
              <code className="flex-1 truncate rounded bg-ink-950 p-2 font-mono text-xs">{latest.challenge_target ?? '—'}</code>
              <Button
                variant="ghost"
                size="icon"
                onClick={() => onCopy(latest.challenge_target ?? undefined)}
                aria-label="Copy challenge target"
              >
                <Clipboard className="size-4" />
              </Button>
            </div>
          </div>
          {evidenceText ? (
            <details className="text-xs text-muted-ink">
              <summary className="cursor-pointer">Evidence</summary>
              <pre className="scrollbar-thin mt-2 max-h-56 overflow-auto rounded bg-ink-950/80 p-3 font-mono text-[11px] text-slate-300">
                {evidenceText}
              </pre>
            </details>
          ) : null}
          <div className="flex justify-between"><span className="text-muted-ink">Expires</span><span>{formatDate(latest.expires_at)}</span></div>
          {latest.verified_at ? (
            <div className="flex justify-between"><span className="text-muted-ink">Verified</span><span>{formatDate(latest.verified_at)}</span></div>
          ) : null}
          {latest.revoked_at ? (
            <div className="flex justify-between"><span className="text-muted-ink">Revoked</span><span>{formatDate(latest.revoked_at)}</span></div>
          ) : null}
        </>
      ) : (
        <p className="text-muted-ink">No verification attempt has been recorded.</p>
      )}
      {grant ? (
        <div className="rounded-lg border border-line/60 bg-white/[0.02] p-3 text-xs">
          <p className="text-muted-ink">Authorization grant</p>
          <p className="mt-1 text-slate-300">
            Scope: {grant.scope?.join(', ') || '—'} · expires {formatDate(grant.expires_at)}
            {grant.revoked_at ? ` · revoked ${formatDate(grant.revoked_at)}` : ''}
          </p>
        </div>
      ) : null}
    </div>
  );
}
