'use client';

import { Suspense, useState } from 'react';
import Link from 'next/link';
import { useRouter, useSearchParams } from 'next/navigation';
import { useQueryClient } from '@tanstack/react-query';
import { zodResolver } from '@hookform/resolvers/zod';
import { useForm } from 'react-hook-form';
import { LoaderCircle } from 'lucide-react';
import { toast } from 'sonner';
import { AuthShell } from '@/components/layout/auth-shell';
import { Button } from '@/components/ui/button';
import { FormField } from '@/components/ui/form-field';
import { Input } from '@/components/ui/input';
import { apiFetch } from '@/lib/api/client';
import { endpoints } from '@/lib/api/endpoints';
import { queryKeys, useApiMutation } from '@/lib/api/hooks';
import { fieldErrors, toErrorMessage } from '@/lib/api/errors';
import { messageSchema, userSchema } from '@/lib/api/schemas';
import { safeNextPath } from '@/lib/auth/session';
import { loginSchema, type LoginValues } from '@/lib/forms';

function LoginForm() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const queryClient = useQueryClient();
  const [showMfa, setShowMfa] = useState(false);
  const {
    register,
    handleSubmit,
    setError,
    formState: { errors },
  } = useForm<LoginValues>({ resolver: zodResolver(loginSchema), defaultValues: { email: '', password: '' } });

  const mutation = useApiMutation<unknown, LoginValues>({
    path: endpoints.login,
    method: 'POST',
    schema: messageSchema,
    options: {
      onSuccess: async () => {
        const user = await apiFetch(endpoints.me, { schema: userSchema });
        queryClient.setQueryData(queryKeys.session(), user);
        toast.success('Signed in successfully');
        router.replace(safeNextPath(searchParams.get('next'), user));
        router.refresh();
      },
      onError: (error) => {
        const fields = fieldErrors(error);
        for (const [name, message] of Object.entries(fields)) {
          if (name === 'email' || name === 'password' || name === 'mfa_code') setError(name, { message });
        }
        if (error instanceof Error && /mfa|verification code/i.test(error.message)) setShowMfa(true);
        toast.error(toErrorMessage(error));
      },
    },
  });

  return (
    <form
      onSubmit={handleSubmit((values) =>
        mutation.mutate({ ...values, mfa_code: values.mfa_code || undefined }),
      )}
      className="space-y-4"
      noValidate
    >
      <FormField label="Work email" htmlFor="email" error={errors.email?.message}>
        <Input id="email" type="email" autoComplete="email" placeholder="you@company.com" {...register('email')} />
      </FormField>
      <FormField label="Password" htmlFor="password" error={errors.password?.message}>
        <Input id="password" type="password" autoComplete="current-password" placeholder="Your password" {...register('password')} />
      </FormField>

      {showMfa ? (
        <FormField label="Authenticator code" htmlFor="mfa_code" error={errors.mfa_code?.message} hint="Enter the 6-digit code from your authenticator app.">
          <Input id="mfa_code" inputMode="numeric" autoComplete="one-time-code" placeholder="000000" {...register('mfa_code')} />
        </FormField>
      ) : (
        <button type="button" className="text-xs text-cyan-400 hover:underline" onClick={() => setShowMfa(true)}>
          Use an authenticator code
        </button>
      )}

      <Button type="submit" className="w-full" disabled={mutation.isPending}>
        {mutation.isPending ? <LoaderCircle className="size-4 animate-spin" /> : null}
        Sign in
      </Button>
      <div className="flex justify-between text-xs">
        <Link className="text-muted-ink hover:text-cyan-300" href="/forgot-password">Forgot password?</Link>
        <Link className="text-muted-ink hover:text-cyan-300" href="/register">Create an account</Link>
      </div>
    </form>
  );
}

export default function LoginPage() {
  return (
    <AuthShell
      title="Welcome back"
      description="Sign in to your SentinelX workspace."
      footer={<>New to SentinelX? <Link className="text-cyan-400 hover:underline" href="/register">Create a workspace</Link></>}
    >
      <Suspense fallback={<div className="h-64 animate-pulse rounded-lg bg-white/5" />}>
        <LoginForm />
      </Suspense>
    </AuthShell>
  );
}
