'use client';

import { Suspense } from 'react';
import Link from 'next/link';
import { useRouter, useSearchParams } from 'next/navigation';
import { zodResolver } from '@hookform/resolvers/zod';
import { useForm } from 'react-hook-form';
import { LoaderCircle } from 'lucide-react';
import { toast } from 'sonner';
import { AuthShell } from '@/components/layout/auth-shell';
import { Button } from '@/components/ui/button';
import { FormField } from '@/components/ui/form-field';
import { Input } from '@/components/ui/input';
import { endpoints } from '@/lib/api/endpoints';
import { useApiMutation } from '@/lib/api/hooks';
import { toErrorMessage } from '@/lib/api/errors';
import { messageSchema } from '@/lib/api/schemas';
import { resetPasswordSchema, type ResetPasswordValues } from '@/lib/forms';

function ResetForm() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const {
    register,
    handleSubmit,
    formState: { errors },
  } = useForm<ResetPasswordValues>({
    resolver: zodResolver(resetPasswordSchema),
    defaultValues: { token: searchParams.get('token') ?? '', password: '', confirmPassword: '' },
  });

  const mutation = useApiMutation<unknown, Pick<ResetPasswordValues, 'token' | 'password'>>({
    path: endpoints.resetPassword,
    method: 'POST',
    schema: messageSchema,
    options: {
      onSuccess: () => {
        toast.success('Password updated. Sign in with your new password.');
        router.replace('/login');
      },
      onError: (error) => toast.error(toErrorMessage(error)),
    },
  });

  return (
    <form
      className="space-y-4"
      noValidate
      onSubmit={handleSubmit((values) => mutation.mutate({ token: values.token, password: values.password }))}
    >
      <FormField label="Reset token" htmlFor="token" error={errors.token?.message}>
        <Input id="token" placeholder="Token from your email" {...register('token')} />
      </FormField>
      <div className="grid gap-4 sm:grid-cols-2">
        <FormField label="New password" htmlFor="password" error={errors.password?.message}>
          <Input id="password" type="password" autoComplete="new-password" {...register('password')} />
        </FormField>
        <FormField label="Confirm password" htmlFor="confirmPassword" error={errors.confirmPassword?.message}>
          <Input id="confirmPassword" type="password" autoComplete="new-password" {...register('confirmPassword')} />
        </FormField>
      </div>
      <Button type="submit" className="w-full" disabled={mutation.isPending}>
        {mutation.isPending ? <LoaderCircle className="size-4 animate-spin" /> : null}
        Update password
      </Button>
    </form>
  );
}

export default function ResetPasswordPage() {
  return (
    <AuthShell title="Choose a new password" description="Use the token from your reset email." footer={<Link className="text-cyan-400 hover:underline" href="/login">Back to sign in</Link>}>
      <Suspense fallback={<div className="h-64 animate-pulse rounded-lg bg-white/5" />}>
        <ResetForm />
      </Suspense>
    </AuthShell>
  );
}
