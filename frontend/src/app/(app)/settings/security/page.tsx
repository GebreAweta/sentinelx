'use client';

import { useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { zodResolver } from '@hookform/resolvers/zod';
import { useForm } from 'react-hook-form';
import { z } from 'zod';
import { toast } from 'sonner';
import { KeyRound, ShieldCheck } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { FormField } from '@/components/ui/form-field';
import { Input } from '@/components/ui/input';
import { PageHeader } from '@/components/ui/page-header';
import { Separator } from '@/components/ui/separator';
import { useApiMutation } from '@/lib/api/hooks';
import { endpoints } from '@/lib/api/endpoints';
import { toErrorMessage } from '@/lib/api/errors';
import { readString } from '@/lib/api/normalize';
import { mfaActivateSchema, mfaDisableSchema, type MfaActivateValues, type MfaDisableValues } from '@/lib/forms';

const setupSchema = z.object({
  secret: z.string().nullable().optional(),
  otpauth_uri: z.string().nullable().optional(),
  provisioning_uri: z.string().nullable().optional(),
});
type SetupData = z.infer<typeof setupSchema> | null;

export default function SecuritySettingsPage() {
  const queryClient = useQueryClient();
  const [setup, setSetup] = useState<SetupData>(null);

  const setupMutation = useApiMutation<SetupData, void>({
    path: endpoints.mfaSetup,
    method: 'POST',
    schema: setupSchema,
    options: {
      onSuccess: (data) => {
        setSetup(data);
        toast.success('Scan the QR URI with your authenticator app, then confirm the code.');
      },
      onError: (error) => toast.error(toErrorMessage(error)),
    },
  });

  const activateForm = useForm<MfaActivateValues>({
    resolver: zodResolver(mfaActivateSchema),
    defaultValues: { code: '' },
  });
  const activate = useApiMutation<unknown, MfaActivateValues>({
    path: endpoints.mfaActivate,
    method: 'POST',
    schema: z.unknown(),
    options: {
      onSuccess: async (payload) => {
        const record = payload && typeof payload === 'object' ? (payload as Record<string, unknown>) : {};
        const codes = Array.isArray(record.recovery_codes) ? record.recovery_codes : [];
        toast.success(
          codes.length > 0
            ? `MFA enabled. Save your recovery codes: ${codes.map(String).join(', ')}`
            : 'MFA enabled',
          { duration: 20_000 },
        );
        setSetup(null);
        activateForm.reset();
        await queryClient.invalidateQueries({ queryKey: ['sentinelx', 'session'] });
      },
      onError: (error) => toast.error(toErrorMessage(error)),
    },
  });

  const disableForm = useForm<MfaDisableValues>({
    resolver: zodResolver(mfaDisableSchema),
    defaultValues: { password: '', code: '' },
  });
  const disable = useApiMutation<unknown, MfaDisableValues>({
    path: endpoints.mfaDisable,
    method: 'POST',
    schema: z.unknown(),
    options: {
      onSuccess: async () => {
        toast.success('MFA disabled');
        disableForm.reset();
        await queryClient.invalidateQueries({ queryKey: ['sentinelx', 'session'] });
      },
      onError: (error) => toast.error(toErrorMessage(error)),
    },
  });

  return (
    <>
      <PageHeader eyebrow="Preferences" title="Security" description="Protect access to your account with multi-factor authentication." />

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2"><ShieldCheck className="size-4 text-cyan-300" /> Enable authenticator MFA</CardTitle>
            <CardDescription>The backend issues a TOTP secret and provisioning URI encrypted at rest.</CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <Button variant="outline" onClick={() => setupMutation.mutate()} disabled={setupMutation.isPending}>
              {setup ? 'Regenerate setup details' : 'Start MFA setup'}
            </Button>
            {setup ? (
              <div className="space-y-3 rounded-lg border border-line bg-ink-950/70 p-4 text-sm">
                <div>
                  <p className="text-xs uppercase tracking-wider text-muted-ink">Secret</p>
                  <code className="mt-1 block break-all font-mono text-xs text-cyan-200">{readString(setup, ['secret']) ?? 'Not provided'}</code>
                </div>
                <div>
                  <p className="text-xs uppercase tracking-wider text-muted-ink">Provisioning URI</p>
                  <code className="mt-1 block break-all font-mono text-xs text-slate-300">
                    {readString(setup, ['otpauth_uri', 'provisioning_uri']) ?? 'Not provided'}
                  </code>
                </div>
              </div>
            ) : null}
            <form className="space-y-3" noValidate onSubmit={activateForm.handleSubmit((values) => activate.mutate(values))}>
              <FormField label="Confirmation code" htmlFor="activate-code" error={activateForm.formState.errors.code?.message}>
                <Input id="activate-code" inputMode="numeric" autoComplete="one-time-code" placeholder="000000" {...activateForm.register('code')} />
              </FormField>
              <Button type="submit" disabled={activate.isPending || !setup}>Activate MFA</Button>
            </form>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2"><KeyRound className="size-4 text-cyan-300" /> Disable MFA</CardTitle>
            <CardDescription>Requires your password and a current authenticator code.</CardDescription>
          </CardHeader>
          <CardContent>
            <form className="space-y-4" noValidate onSubmit={disableForm.handleSubmit((values) => disable.mutate(values))}>
              <FormField label="Password" htmlFor="disable-password" error={disableForm.formState.errors.password?.message}>
                <Input id="disable-password" type="password" autoComplete="current-password" {...disableForm.register('password')} />
              </FormField>
              <FormField label="Authenticator code" htmlFor="disable-code" error={disableForm.formState.errors.code?.message}>
                <Input id="disable-code" inputMode="numeric" autoComplete="one-time-code" placeholder="000000" {...disableForm.register('code')} />
              </FormField>
              <Button type="submit" variant="danger" disabled={disable.isPending}>Disable MFA</Button>
            </form>
          </CardContent>
        </Card>
      </div>

      <Separator className="my-8" />
      <p className="text-xs text-muted-ink">
        Sessions are stored in HttpOnly cookies. State-changing requests require a CSRF token; tokens are never stored in localStorage.
      </p>
    </>
  );
}
