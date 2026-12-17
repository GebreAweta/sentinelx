'use client';

import { useEffect } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { zodResolver } from '@hookform/resolvers/zod';
import { useForm } from 'react-hook-form';
import { z } from 'zod';
import { toast } from 'sonner';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { FormField } from '@/components/ui/form-field';
import { Input } from '@/components/ui/input';
import { PageHeader } from '@/components/ui/page-header';
import { EmptyState, ErrorState } from '@/components/ui/states';
import { Skeleton } from '@/components/ui/skeleton';
import { apiFetch } from '@/lib/api/client';
import { endpoints } from '@/lib/api/endpoints';
import { queryKeys, useApiMutation } from '@/lib/api/hooks';
import { toErrorMessage } from '@/lib/api/errors';
import { parsePage } from '@/lib/api/pagination';
import { organizationSchema as organizationResponseSchema, scanPolicySchema as scanPolicyResponseSchema } from '@/lib/api/schemas';
import { organizationSchema as orgFormSchema, scanPolicySchema as policyFormSchema, type OrganizationValues, type ScanPolicyValues } from '@/lib/forms';
import { humanize } from '@/lib/utils';

const scanPolicyKey = (organizationId: string) => [...queryKeys.organizations(), organizationId, 'scan-policy'] as const;

function formatLimitValue(value: unknown): string {
  if (value === null || value === undefined) return '—';
  if (typeof value === 'object') return JSON.stringify(value);
  return String(value);
}

export default function SettingsPage() {
  const queryClient = useQueryClient();
  const organizations = useQuery({
    queryKey: queryKeys.organizations(),
    queryFn: async ({ signal }) => {
      const raw = await apiFetch<unknown>(endpoints.organizations, { schema: z.unknown(), signal });
      return parsePage(organizationResponseSchema, raw, 100).items;
    },
  });
  const organizationId = organizations.data?.[0]?.id ?? '';

  const organization = useQuery({
    queryKey: [...queryKeys.organizations(), 'detail', organizationId],
    queryFn: ({ signal }) => apiFetch(endpoints.organization(organizationId), { schema: organizationResponseSchema, signal }),
    enabled: Boolean(organizationId),
  });

  const policy = useQuery({
    queryKey: scanPolicyKey(organizationId),
    queryFn: ({ signal }) => apiFetch(endpoints.scanPolicy(organizationId), { schema: scanPolicyResponseSchema, signal }),
    enabled: Boolean(organizationId),
  });

  const orgForm = useForm<OrganizationValues>({
    resolver: zodResolver(orgFormSchema),
    defaultValues: { name: '' },
  });
  useEffect(() => {
    if (organization.data?.name) orgForm.reset({ name: organization.data.name });
  }, [organization.data?.name, orgForm]);

  const policyForm = useForm<ScanPolicyValues>({
    resolver: zodResolver(policyFormSchema),
    defaultValues: {
      max_scans_per_day: 1,
      max_concurrent_scans: 1,
      max_duration_seconds: 60,
    },
  });
  useEffect(() => {
    const data = policy.data;
    if (!data) return;
    const { max_scans_per_day, max_concurrent_scans, max_duration_seconds } = data;
    if (max_scans_per_day === undefined || max_concurrent_scans === undefined || max_duration_seconds === undefined) return;
    policyForm.reset({ max_scans_per_day, max_concurrent_scans, max_duration_seconds });
  }, [policy.data, policyForm]);

  const saveOrg = useApiMutation<unknown, OrganizationValues>({
    path: endpoints.organization(organizationId),
    method: 'PATCH',
    schema: z.unknown(),
    options: {
      onSuccess: async () => {
        toast.success('Organization updated');
        await queryClient.invalidateQueries({ queryKey: queryKeys.organizations() });
      },
      onError: (error) => toast.error(toErrorMessage(error)),
    },
  });

  const savePolicy = useApiMutation<unknown, ScanPolicyValues>({
    path: endpoints.scanPolicy(organizationId),
    method: 'PATCH',
    schema: z.unknown(),
    options: {
      onSuccess: async () => {
        toast.success('Scan policy updated');
        await queryClient.invalidateQueries({ queryKey: scanPolicyKey(organizationId) });
      },
      onError: (error) => toast.error(toErrorMessage(error)),
    },
  });

  if (organizations.isError) return <ErrorState message={toErrorMessage(organizations.error)} onRetry={() => void organizations.refetch()} />;

  return (
    <>
      <PageHeader eyebrow="Preferences" title="Settings" description="Organization profile and assessment policy limits." />
      {organizations.isSuccess && organizations.data.length === 0 ? (
        <EmptyState title="No organization" description="Register an account to create an organization." />
      ) : null}

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader><CardTitle>Organization profile</CardTitle><CardDescription>Visible to members of this workspace.</CardDescription></CardHeader>
          <CardContent>
            {organization.isError ? <ErrorState message={toErrorMessage(organization.error)} onRetry={() => void organization.refetch()} /> : null}
            {organization.isPending && organizationId ? <Skeleton className="h-24 w-full" /> : null}
            {organization.data ? (
              <form className="space-y-4" noValidate onSubmit={orgForm.handleSubmit((values) => saveOrg.mutate(values))}>
                <FormField label="Organization name" htmlFor="org-name" error={orgForm.formState.errors.name?.message}>
                  <Input id="org-name" {...orgForm.register('name')} />
                </FormField>
                <Button type="submit" disabled={saveOrg.isPending || !organizationId}>Save changes</Button>
              </form>
            ) : null}
          </CardContent>
        </Card>

        <Card>
          <CardHeader><CardTitle>Scan policy</CardTitle><CardDescription>Limits enforced before any scan is queued.</CardDescription></CardHeader>
          <CardContent className="space-y-4">
            {policy.isError ? <ErrorState message={toErrorMessage(policy.error)} onRetry={() => void policy.refetch()} /> : null}
            {policy.isPending && organizationId ? <Skeleton className="h-48 w-full" /> : null}
            {policy.data ? (
              <>
                <form className="grid gap-4 sm:grid-cols-2" noValidate onSubmit={policyForm.handleSubmit((values) => savePolicy.mutate(values))}>
                  {([
                    ['max_scans_per_day', 'Max scans / day', 1, 1000],
                    ['max_concurrent_scans', 'Max concurrent scans', 1, 100],
                    ['max_duration_seconds', 'Max duration (s)', 60, 86400],
                  ] as const).map(([name, label, min, max]) => (
                    <FormField key={name} label={label} htmlFor={name} error={policyForm.formState.errors[name]?.message}>
                      <Input id={name} type="number" min={min} max={max} {...policyForm.register(name, { valueAsNumber: true })} />
                    </FormField>
                  ))}
                  <div className="sm:col-span-2">
                    <Button type="submit" disabled={savePolicy.isPending || !organizationId}>Save policy</Button>
                  </div>
                </form>
                <div className="space-y-2 border-t border-line/60 pt-4 text-sm">
                  <p className="text-xs font-medium uppercase tracking-wider text-muted-ink">Allowed modules</p>
                  {policy.data.allowed_modules?.length ? (
                    <div className="flex flex-wrap gap-1">{policy.data.allowed_modules.map((module) => <Badge key={module} variant="neutral">{humanize(module)}</Badge>)}</div>
                  ) : (
                    <p className="text-muted-ink">No modules reported.</p>
                  )}
                  <p className="pt-2 text-xs font-medium uppercase tracking-wider text-muted-ink">Reported limits</p>
                  {Object.keys(policy.data.limits ?? {}).length > 0 ? (
                    <div className="space-y-1">
                      {Object.entries(policy.data.limits ?? {}).map(([key, value]) => (
                        <div key={key} className="flex justify-between gap-3">
                          <span className="text-muted-ink">{humanize(key)}</span>
                          <span className="text-right text-slate-200">{formatLimitValue(value)}</span>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <p className="text-muted-ink">No additional limits reported.</p>
                  )}
                </div>
              </>
            ) : null}
          </CardContent>
        </Card>
      </div>
    </>
  );
}
