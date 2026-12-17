'use client';

import { useState } from 'react';
import Link from 'next/link';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { zodResolver } from '@hookform/resolvers/zod';
import { useForm, useWatch } from 'react-hook-form';
import { z } from 'zod';
import { toast } from 'sonner';
import { BellPlus } from 'lucide-react';
import { Button } from '@/components/ui/button';

import { Badge } from '@/components/ui/badge';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { DataTable, type DataTableColumn } from '@/components/ui/data-table';
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle, DialogTrigger } from '@/components/ui/dialog';
import { FormField } from '@/components/ui/form-field';
import { Input } from '@/components/ui/input';
import { PageHeader } from '@/components/ui/page-header';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { ErrorState } from '@/components/ui/states';
import { Switch } from '@/components/ui/switch';
import { apiFetch } from '@/lib/api/client';
import { endpoints } from '@/lib/api/endpoints';
import { queryKeys, useApiMutation } from '@/lib/api/hooks';
import { toErrorMessage } from '@/lib/api/errors';
import { parsePage } from '@/lib/api/pagination';
import { assetSchema, monitoringRuleSchema, type MonitoringRule } from '@/lib/api/schemas';
import { SCAN_MODULES } from '@/lib/constants';
import { monitoringRuleSchema as ruleFormSchema, type MonitoringRuleValues } from '@/lib/forms';
import { formatDate, humanize } from '@/lib/utils';

export default function MonitoringPage() {
  const queryClient = useQueryClient();
  const [deleteId, setDeleteId] = useState<string | null>(null);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);

  const rules = useQuery({
    queryKey: queryKeys.rules({ page, page_size: pageSize }),
    queryFn: async ({ signal }) => {
      const raw = await apiFetch<unknown>(endpoints.monitoringRules, { schema: z.unknown(), signal, query: { page, page_size: pageSize } });
      return parsePage(monitoringRuleSchema, raw, pageSize);
    },
  });
  const assets = useQuery({
    queryKey: queryKeys.assets({ page_size: 100 }),
    queryFn: async ({ signal }) => {
      const raw = await apiFetch<unknown>(endpoints.assets, { schema: z.unknown(), signal, query: { page_size: 100 } });
      return parsePage(assetSchema, raw, 100).items;
    },
  });

  const invalidate = async () => {
    await queryClient.invalidateQueries({ queryKey: queryKeys.rules() });
  };

  const toggle = useApiMutation<unknown, { id: string; enabled: boolean }>({
    path: ({ id }) => endpoints.monitoringRule(id),
    method: 'PATCH',
    schema: z.unknown(),
    options: {
      onSuccess: async () => { toast.success('Rule updated'); await invalidate(); },
      onError: (error) => toast.error(toErrorMessage(error)),
    },
  });
  const remove = useApiMutation<unknown, string>({
    path: (id) => endpoints.monitoringRule(id),
    method: 'DELETE',
    schema: z.unknown(),
    options: {
      onSuccess: async () => { toast.success('Rule deleted'); await invalidate(); },
      onError: (error) => toast.error(toErrorMessage(error)),
    },
  });

  const columns: Array<DataTableColumn<MonitoringRule>> = [
    { key: 'name', header: 'Rule', cell: (rule) => <span className="font-medium text-slate-100">{rule.name ?? 'Rule'}</span> },
    {
      key: 'asset',
      header: 'Asset',
      cell: (rule) => (rule.asset_id ? <Link className="text-cyan-300 hover:underline" href={`/assets/${rule.asset_id}`}>{rule.asset_id.slice(0, 8)}</Link> : '—'),
    },
    { key: 'cron', header: 'Schedule', cell: (rule) => <code className="text-xs text-slate-200">{rule.cron ?? '—'}</code> },
    {
      key: 'modules',
      header: 'Modules',
      cell: (rule) =>
        rule.modules?.length ? (
          <div className="flex flex-wrap gap-1">{rule.modules.map((module) => <Badge key={module} variant="neutral">{humanize(module)}</Badge>)}</div>
        ) : (
          '—'
        ),
    },
    {
      key: 'enabled',
      header: 'Enabled',
      cell: (rule) => (
        <Switch
          checked={rule.enabled === true}
          onCheckedChange={(enabled) => toggle.mutate({ id: rule.id, enabled })}
          aria-label={`Toggle ${rule.name ?? 'rule'}`}
        />
      ),
    },
    { key: 'next_run_at', header: 'Next run', cell: (rule) => <span className="text-xs text-muted-ink">{formatDate(rule.next_run_at)}</span> },
    { key: 'created_at', header: 'Created', cell: (rule) => <span className="text-xs text-muted-ink">{formatDate(rule.created_at)}</span> },
    { key: 'action', header: '', cell: (rule) => <Button variant="ghost" size="sm" onClick={() => setDeleteId(rule.id)}>Delete</Button> },
  ];

  return (
    <>
      <PageHeader
        eyebrow="Observability"
        title="Monitoring"
        description="Configure recurring rules that watch your external assets."
        actions={
          <CreateRuleDialog
            assets={assets.data ?? []}
            assetsLoading={assets.isPending}
            assetsError={assets.isError ? toErrorMessage(assets.error) : null}
          />
        }
      />
      {rules.isError ? <ErrorState message={toErrorMessage(rules.error)} onRetry={() => void rules.refetch()} /> : null}
      <div className="glass-panel rounded-xl">
        <DataTable
          columns={columns}
          data={rules.data?.items ?? []}
          rowKey={(rule) => rule.id}
          isLoading={rules.isPending}
          pagination={
            rules.data
              ? {
                  page: rules.data.meta.page,
                  pageSize: rules.data.meta.page_size,
                  total: rules.data.meta.total,
                  hasNext: rules.data.meta.has_next,
                }
              : undefined
          }
          onPageChange={setPage}
          onPageSizeChange={(size) => { setPageSize(size); setPage(1); }}
          emptyTitle="No monitoring rules"
          emptyDescription="Create a rule to start watching an asset."
        />
      </div>
      <ConfirmDialog
        open={deleteId !== null}
        onOpenChange={(open) => { if (!open) setDeleteId(null); }}
        title="Delete monitoring rule"
        description="This rule will stop monitoring the selected asset."
        confirmLabel="Delete"
        destructive
        pending={remove.isPending}
        onConfirm={() => { if (deleteId) remove.mutate(deleteId); setDeleteId(null); }}
      />
    </>
  );
}

function CreateRuleDialog({
  assets,
  assetsLoading,
  assetsError,
}: {
  assets: Array<{ id: string; value?: string }>;
  assetsLoading?: boolean;
  assetsError?: string | null;
}) {
  const [open, setOpen] = useState(false);
  const queryClient = useQueryClient();
  const {
    register,
    handleSubmit,
    setValue,
    reset,
    control,
    formState: { errors },
  } = useForm<MonitoringRuleValues>({
    resolver: zodResolver(ruleFormSchema),
    defaultValues: { name: '', asset_id: '', cron: '0 * * * *', modules: ['dns'], enabled: true },
  });
  const assetId = useWatch({ control, name: 'asset_id' }) ?? '';
  const modules = useWatch({ control, name: 'modules' }) ?? [];
  const enabled = useWatch({ control, name: 'enabled' }) ?? true;

  const mutation = useApiMutation<unknown, MonitoringRuleValues>({
    path: endpoints.monitoringRules,
    method: 'POST',
    schema: z.unknown(),
    options: {
      onSuccess: async () => {
        toast.success('Monitoring rule created');
        await queryClient.invalidateQueries({ queryKey: queryKeys.rules() });
        setOpen(false);
        reset();
      },
      onError: (error) => toast.error(toErrorMessage(error)),
    },
  });

  const toggleModule = (module: MonitoringRuleValues['modules'][number]) => {
    setValue(
      'modules',
      modules.includes(module) ? modules.filter((item) => item !== module) : [...modules, module],
      { shouldValidate: true },
    );
  };

  const submit = (values: MonitoringRuleValues) => {
    if (values.cron.trim().split(/\s+/).length !== 5) {
      toast.error('Cron must contain exactly five fields');
      return;
    }
    mutation.mutate(values);
  };

  return (
    <Dialog open={open} onOpenChange={(next) => { setOpen(next); if (!next) reset(); }}>
      <DialogTrigger asChild><Button><BellPlus className="size-4" /> New rule</Button></DialogTrigger>
      <DialogContent>
        <DialogHeader><DialogTitle>Create monitoring rule</DialogTitle><DialogDescription>Select an asset, a schedule and the modules to run.</DialogDescription></DialogHeader>
        <form className="space-y-4" noValidate onSubmit={handleSubmit(submit)}>
          <FormField label="Name" htmlFor="name" error={errors.name?.message}>
            <Input id="name" placeholder="Certificate expiry watch" {...register('name')} />
          </FormField>
          <FormField label="Asset" htmlFor="asset_id" error={errors.asset_id?.message}>
            <Select value={assetId ?? ''} onValueChange={(value) => setValue('asset_id', value, { shouldValidate: true })}>
              <SelectTrigger id="asset_id"><SelectValue placeholder="Select asset" /></SelectTrigger>
              <SelectContent>
                {assets.map((asset) => <SelectItem key={asset.id} value={asset.id}>{asset.value ?? asset.id}</SelectItem>)}
              </SelectContent>
            </Select>
            {assetsLoading ? <p className="mt-1 text-xs text-muted-ink">Loading assets…</p> : null}
            {assetsError ? <p className="mt-1 text-xs text-rose-300">Assets unavailable: {assetsError}</p> : null}
            {!assetsLoading && !assetsError && assets.length === 0 ? <p className="mt-1 text-xs text-muted-ink">No assets are registered yet.</p> : null}
          </FormField>
          <FormField label="Cron schedule" htmlFor="cron" error={errors.cron?.message}>
            <Input id="cron" placeholder="0 * * * *" {...register('cron')} />
            <p className="mt-1 text-xs text-muted-ink">Five fields: minute, hour, day, month, weekday.</p>
          </FormField>
          <FormField label="Modules" htmlFor="modules" error={errors.modules?.message}>
            <div id="modules" className="flex flex-wrap gap-2">
              {SCAN_MODULES.map((module) => (
                <Button
                  key={module}
                  type="button"
                  size="sm"
                  variant={modules.includes(module) ? 'default' : 'outline'}
                  aria-pressed={modules.includes(module)}
                  onClick={() => toggleModule(module)}
                >
                  {humanize(module)}
                </Button>
              ))}
            </div>
          </FormField>
          <div className="flex items-center justify-between rounded-lg border border-line px-3 py-2">
            <span className="text-sm text-slate-200">Enabled</span>
            <Switch checked={enabled} onCheckedChange={(value) => setValue('enabled', value)} aria-label="Rule enabled" />
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <Button type="button" variant="outline" onClick={() => setOpen(false)}>Cancel</Button>
            <Button type="submit" disabled={mutation.isPending}>Create rule</Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  );
}
