'use client';

import { useEffect, useState } from 'react';
import Link from 'next/link';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { zodResolver } from '@hookform/resolvers/zod';
import { useForm, useWatch } from 'react-hook-form';
import { LoaderCircle, Play } from 'lucide-react';
import { toast } from 'sonner';
import { z } from 'zod';
import { Button } from '@/components/ui/button';
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle, DialogTrigger } from '@/components/ui/dialog';
import { FormField } from '@/components/ui/form-field';
import { Input } from '@/components/ui/input';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { apiFetch } from '@/lib/api/client';
import { endpoints } from '@/lib/api/endpoints';
import { queryKeys, useApiMutation } from '@/lib/api/hooks';
import { toErrorMessage } from '@/lib/api/errors';
import { assetSchema, type Asset } from '@/lib/api/schemas';
import { parsePage } from '@/lib/api/pagination';
import { SCAN_MODULES } from '@/lib/constants';
import { scanSchema, type ScanValues } from '@/lib/forms';
import { cn, humanize } from '@/lib/utils';

interface ScanPayload {
  asset_id: string;
  modules: string[];
  scheduled_for?: string;
}

/** Scans require an asset whose verification status is `verified`. */
function isVerified(asset: Asset): boolean {
  if (asset.verification_status) return asset.verification_status === 'verified';
  return asset.verified === true || asset.status?.toUpperCase() === 'VERIFIED';
}

export function StartScanDialog({ defaultAssetId }: { defaultAssetId?: string }) {
  const [open, setOpen] = useState(false);
  const queryClient = useQueryClient();
  const {
    register,
    handleSubmit,
    setValue,
    reset,
    control,
    formState: { errors },
  } = useForm<ScanValues>({
    resolver: zodResolver(scanSchema),
    defaultValues: { asset_id: defaultAssetId ?? '', modules: ['dns', 'tls', 'http'], scheduled_for: '' },
  });
  const selected = useWatch({ control, name: 'modules' }) ?? [];
  const assetId = useWatch({ control, name: 'asset_id' }) ?? '';

  const assets = useQuery({
    queryKey: queryKeys.assets(),
    queryFn: async ({ signal }) => {
      const raw = await apiFetch<unknown>(endpoints.assets, {
        schema: z.unknown(),
        signal,
        query: { page_size: 100 },
      });
      return parsePage(assetSchema, raw, 100).items;
    },
    enabled: open,
  });

  const mutation = useApiMutation<unknown, ScanPayload>({
    path: endpoints.scans,
    method: 'POST',
    schema: z.unknown(),
    options: {
      onSuccess: async () => {
        toast.success('Scan queued');
        await Promise.all([
          queryClient.invalidateQueries({ queryKey: queryKeys.scans() }),
          queryClient.invalidateQueries({ queryKey: queryKeys.overview() }),
        ]);
        setOpen(false);
        reset();
      },
      onError: (error) => toast.error(toErrorMessage(error)),
    },
  });

  const toggle = (module: (typeof SCAN_MODULES)[number]) => {
    const next = selected.includes(module) ? selected.filter((value) => value !== module) : [...selected, module];
    setValue('modules', next, { shouldValidate: true });
  };

  const availableAssets = (assets.data ?? []).filter(isVerified);

  // A deep link may point at an asset that is not verified; don't submit it.
  useEffect(() => {
    if (!assets.isSuccess || !assetId) return;
    if (!availableAssets.some((asset) => asset.id === assetId)) {
      setValue('asset_id', '', { shouldValidate: true });
    }
  }, [assets.isSuccess, assetId, availableAssets, setValue]);

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        setOpen(next);
        if (!next) reset();
      }}
    >
      <DialogTrigger asChild>
        <Button>
          <Play className="size-4" aria-hidden="true" /> Start scan
        </Button>
      </DialogTrigger>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Start an authorized scan</DialogTitle>
          <DialogDescription>
            Scans are queued only when ownership verification, active authorization, and policy limits pass.
          </DialogDescription>
        </DialogHeader>
        <form
          className="space-y-4"
          noValidate
          onSubmit={handleSubmit((values) => {
            let scheduled_for: string | undefined;
            if (values.scheduled_for) {
              const scheduled = new Date(values.scheduled_for);
              if (Number.isNaN(scheduled.getTime())) {
                toast.error('Enter a valid schedule time');
                return;
              }
              scheduled_for = scheduled.toISOString();
            }
            mutation.mutate({
              asset_id: values.asset_id,
              modules: values.modules,
              scheduled_for,
            });
          })}
        >
          <FormField label="Asset" htmlFor="asset_id" error={errors.asset_id?.message}>
            <Select value={assetId || ''} onValueChange={(value) => setValue('asset_id', value, { shouldValidate: true })}>
              <SelectTrigger id="asset_id"><SelectValue placeholder="Select a verified asset" /></SelectTrigger>
              <SelectContent>
                {availableAssets.map((asset) => (
                  <SelectItem key={asset.id} value={asset.id}>
                    {asset.display_value ?? asset.value ?? asset.id}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <input type="hidden" {...register('asset_id')} />
          </FormField>
          {assets.isError ? (
            <p className="text-sm text-rose-300">
              Could not load assets: {toErrorMessage(assets.error)}{' '}
              <button type="button" className="underline" onClick={() => void assets.refetch()}>Try again</button>
            </p>
          ) : null}
          {assets.isSuccess && availableAssets.length === 0 ? (
            <p className="text-sm text-amber-300">
              No verified assets available. <Link className="underline" href="/assets">Verify an asset</Link> first.
            </p>
          ) : null}
          <FormField label="Modules" error={errors.modules?.message}>
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
              {SCAN_MODULES.map((module) => (
                <label
                  key={module}
                  className={cn(
                    'flex cursor-pointer items-center gap-2 rounded-lg border px-3 py-2 text-sm text-slate-200',
                    selected.includes(module) ? 'border-cyan-500/50 bg-cyan-500/10' : 'border-line bg-white/[0.02]',
                  )}
                >
                  <input
                    type="checkbox"
                    className="size-4 accent-cyan-400"
                    checked={selected.includes(module)}
                    onChange={() => toggle(module)}
                  />
                  {humanize(module)}
                </label>
              ))}
            </div>
          </FormField>
          <FormField label="Schedule for" htmlFor="scheduled_for" error={errors.scheduled_for?.message} hint="Optional. Leave blank to queue immediately.">
            <Input id="scheduled_for" type="datetime-local" {...register('scheduled_for')} />
          </FormField>
          <div className="flex justify-end gap-2 pt-2">
            <Button type="button" variant="outline" onClick={() => setOpen(false)}>Cancel</Button>
            <Button type="submit" disabled={mutation.isPending || availableAssets.length === 0}>
              {mutation.isPending ? <LoaderCircle className="size-4 animate-spin" /> : null}
              Queue scan
            </Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  );
}
