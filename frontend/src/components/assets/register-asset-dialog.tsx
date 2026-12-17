'use client';

import { useState } from 'react';
import Link from 'next/link';
import { useQueryClient } from '@tanstack/react-query';
import { zodResolver } from '@hookform/resolvers/zod';
import { useForm, useWatch } from 'react-hook-form';
import { LoaderCircle, Plus } from 'lucide-react';
import { toast } from 'sonner';
import { Button } from '@/components/ui/button';
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle, DialogTrigger } from '@/components/ui/dialog';
import { FormField } from '@/components/ui/form-field';
import { Input } from '@/components/ui/input';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { endpoints } from '@/lib/api/endpoints';
import { queryKeys, useApiMutation } from '@/lib/api/hooks';
import { toErrorMessage } from '@/lib/api/errors';
import { assetSchema } from '@/lib/api/schemas';
import { assetSchema as assetFormSchema, parseLabels, type AssetValues } from '@/lib/forms';

interface RegisterPayload {
  type: AssetValues['type'];
  value: string;
  labels: Record<string, string>;
}

export function RegisterAssetDialog() {
  const [open, setOpen] = useState(false);
  const queryClient = useQueryClient();
  const {
    register,
    handleSubmit,
    setValue,
    reset,
    control,
    formState: { errors },
  } = useForm<AssetValues>({
    resolver: zodResolver(assetFormSchema),
    defaultValues: { type: 'domain', value: '', labels: '' },
  });
  const type = useWatch({ control, name: 'type' }) ?? 'domain';

  const mutation = useApiMutation<unknown, RegisterPayload>({
    path: endpoints.assets,
    method: 'POST',
    schema: assetSchema,
    options: {
      onSuccess: async () => {
        toast.success('Asset registered. Verify ownership before scanning.');
        await Promise.all([
          queryClient.invalidateQueries({ queryKey: queryKeys.assets() }),
          queryClient.invalidateQueries({ queryKey: queryKeys.overview() }),
        ]);
        setOpen(false);
        reset();
      },
      onError: (error) => toast.error(toErrorMessage(error)),
    },
  });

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
          <Plus className="size-4" aria-hidden="true" /> Register asset
        </Button>
      </DialogTrigger>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Register an external asset</DialogTitle>
          <DialogDescription>
            Ownership must be verified before a scan can be authorized. See the{' '}
            <Link className="text-cyan-400 hover:underline" href="/features">verification workflow</Link>.
          </DialogDescription>
        </DialogHeader>
        <form
          className="space-y-4"
          noValidate
          onSubmit={handleSubmit((values) =>
            mutation.mutate({ type: values.type, value: values.value, labels: parseLabels(values.labels) }),
          )}
        >
          <FormField label="Asset type" htmlFor="type" error={errors.type?.message}>
            <Select value={type} onValueChange={(value) => setValue('type', value as AssetValues['type'])}>
              <SelectTrigger id="type"><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="domain">Domain</SelectItem>
                <SelectItem value="ip">IP address</SelectItem>
              </SelectContent>
            </Select>
          </FormField>
          <FormField label="Target value" htmlFor="value" error={errors.value?.message} hint="Only assets you own or are authorized to assess.">
            <Input id="value" placeholder="example.com" {...register('value')} />
          </FormField>
          <FormField
            label="Labels"
            htmlFor="labels"
            error={errors.labels?.message}
            hint="Optional, comma-separated key=value pairs"
          >
            <Input id="labels" placeholder="team=platform, env=production" {...register('labels')} />
          </FormField>
          <div className="flex justify-end gap-2 pt-2">
            <Button type="button" variant="outline" onClick={() => setOpen(false)}>Cancel</Button>
            <Button type="submit" disabled={mutation.isPending}>
              {mutation.isPending ? <LoaderCircle className="size-4 animate-spin" /> : null}
              Register
            </Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  );
}
