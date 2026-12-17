'use client';

import Link from 'next/link';
import { zodResolver } from '@hookform/resolvers/zod';
import { useForm } from 'react-hook-form';
import { CheckCircle2, LoaderCircle } from 'lucide-react';
import { toast } from 'sonner';
import { AuthShell } from '@/components/layout/auth-shell';
import { Button } from '@/components/ui/button';
import { FormField } from '@/components/ui/form-field';
import { Input } from '@/components/ui/input';
import { endpoints } from '@/lib/api/endpoints';
import { useApiMutation } from '@/lib/api/hooks';
import { toErrorMessage } from '@/lib/api/errors';
import { messageSchema } from '@/lib/api/schemas';
import { forgotPasswordSchema, type ForgotPasswordValues } from '@/lib/forms';

export default function ForgotPasswordPage() {
  const {
    register,
    handleSubmit,
    formState: { errors },
  } = useForm<ForgotPasswordValues>({
    resolver: zodResolver(forgotPasswordSchema),
    defaultValues: { email: '' },
  });

  const mutation = useApiMutation<unknown, ForgotPasswordValues>({
    path: endpoints.forgotPassword,
    method: 'POST',
    schema: messageSchema,
    options: {
      onSuccess: () => toast.success('If the account exists, a reset link has been sent.'),
      onError: (error) => toast.error(toErrorMessage(error)),
    },
  });

  return (
    <AuthShell
      title="Reset your password"
      description="Enter your work email and we will send a reset link if the account exists."
      footer={<Link className="text-cyan-400 hover:underline" href="/login">Back to sign in</Link>}
    >
      {mutation.isSuccess ? (
        <div className="flex items-start gap-3 rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-4 text-sm text-emerald-200">
          <CheckCircle2 className="mt-0.5 size-5 shrink-0" aria-hidden="true" />
          <p>If an account exists for that address, password reset instructions are on their way.</p>
        </div>
      ) : (
        <form className="space-y-4" noValidate onSubmit={handleSubmit((values) => mutation.mutate(values))}>
          <FormField label="Work email" htmlFor="email" error={errors.email?.message}>
            <Input id="email" type="email" autoComplete="email" placeholder="you@company.com" {...register('email')} />
          </FormField>
          <Button type="submit" className="w-full" disabled={mutation.isPending}>
            {mutation.isPending ? <LoaderCircle className="size-4 animate-spin" /> : null}
            Send reset link
          </Button>
        </form>
      )}
    </AuthShell>
  );
}
