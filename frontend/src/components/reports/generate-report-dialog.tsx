'use client';

import { useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { zodResolver } from '@hookform/resolvers/zod';
import { useForm, useWatch } from 'react-hook-form';
import { FilePlus2, LoaderCircle } from 'lucide-react';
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
import { parsePage } from '@/lib/api/pagination';
import { scanSchema } from '@/lib/api/schemas';
import { humanize } from '@/lib/utils';
import { reportSchema, type ReportValues } from '@/lib/forms';

type ReportPayload = {
  report_type: ReportValues['format'];
  title?: string;
  scan_id?: string;
};

export function GenerateReportDialog() {
  const [open, setOpen] = useState(false);
  const queryClient = useQueryClient();
  const {
    register,
    handleSubmit,
    setValue,
    reset,
    control,
    formState: { errors },
  } = useForm<ReportValues>({
    resolver: zodResolver(reportSchema),
    defaultValues: { title: '', format: 'pdf', scan_id: '' },
  });
  const format = useWatch({ control, name: 'format' }) ?? 'pdf';
  const scanId = useWatch({ control, name: 'scan_id' }) ?? '';

  const scans = useQuery({
    queryKey: queryKeys.scans({ page_size: 100 }),
    enabled: open,
    queryFn: async ({ signal }) => {
      const raw = await apiFetch<unknown>(endpoints.scans, { schema: z.unknown(), signal, query: { page_size: 100 } });
      return parsePage(scanSchema, raw, 100).items;
    },
  });

  const mutation = useApiMutation<unknown, ReportPayload>({
    path: endpoints.reports,
    method: 'POST',
    schema: z.unknown(),
    options: {
      onSuccess: async () => {
        toast.success('Report generation started');
        await queryClient.invalidateQueries({ queryKey: queryKeys.reports() });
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
        <Button><FilePlus2 className="size-4" aria-hidden="true" /> Generate report</Button>
      </DialogTrigger>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Generate a report</DialogTitle>
          <DialogDescription>Reports are produced by the backend from completed assessment data.</DialogDescription>
        </DialogHeader>
        <form
          className="space-y-4"
          noValidate
          onSubmit={handleSubmit((values) =>
            mutation.mutate({
              report_type: values.format,
              title: values.title,
              ...(values.scan_id ? { scan_id: values.scan_id } : {}),
            }),
          )}
        >
          <FormField label="Title" htmlFor="title" error={errors.title?.message}>
            <Input id="title" placeholder="Quarterly exposure review" {...register('title')} />
          </FormField>
          <FormField label="Format" htmlFor="format" error={errors.format?.message}>
            <Select value={format} onValueChange={(value) => setValue('format', value as ReportValues['format'])}>
              <SelectTrigger id="format"><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="pdf">PDF</SelectItem>
                <SelectItem value="json">JSON</SelectItem>
                <SelectItem value="csv">CSV</SelectItem>
              </SelectContent>
            </Select>
          </FormField>
          <FormField label="Scan (optional)" htmlFor="scan_id">
            <Select value={scanId || '__all__'} onValueChange={(value) => setValue('scan_id', value === '__all__' ? '' : value)}>
              <SelectTrigger id="scan_id"><SelectValue placeholder="All scans" /></SelectTrigger>
              <SelectContent>
                <SelectItem value="__all__">All scans</SelectItem>
                {(scans.data ?? []).map((scan) => (
                  <SelectItem key={scan.id} value={scan.id}>
                    {scan.id.slice(0, 8)}{scan.status ? ` · ${humanize(scan.status)}` : ''}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            {scans.isPending ? <p className="mt-1 text-xs text-muted-ink">Loading scans…</p> : null}
            {scans.isError ? <p className="mt-1 text-xs text-rose-300">Scans unavailable: {toErrorMessage(scans.error)}</p> : null}
          </FormField>
          <div className="flex justify-end gap-2 pt-2">
            <Button type="button" variant="outline" onClick={() => setOpen(false)}>Cancel</Button>
            <Button type="submit" disabled={mutation.isPending}>
              {mutation.isPending ? <LoaderCircle className="size-4 animate-spin" /> : null}
              Generate
            </Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  );
}
