'use client';

import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useQueryClient } from '@tanstack/react-query';
import { zodResolver } from '@hookform/resolvers/zod';
import { useForm } from 'react-hook-form';
import { LoaderCircle } from 'lucide-react';
import { toast } from 'sonner';
import { AuthShell } from '@/components/layout/auth-shell';
import { Button } from '@/components/ui/button';
import { FormField } from '@/components/ui/form-field';
import { Input } from '@/components/ui/input';
import { endpoints } from '@/lib/api/endpoints';
import { queryKeys, useApiMutation } from '@/lib/api/hooks';
import { fieldErrors, toErrorMessage } from '@/lib/api/errors';
import { messageSchema } from '@/lib/api/schemas';
import { registerSchema, type RegisterValues } from '@/lib/forms';

export default function RegisterPage() {
  const router = useRouter();
  const queryClient = useQueryClient();
  const {
    register,
    handleSubmit,
    setError,
    formState: { errors },
  } = useForm<RegisterValues>({
    resolver: zodResolver(registerSchema),
    defaultValues: { email: '', password: '', confirmPassword: '', full_name: '', organization_name: '' },
  });

  const mutation = useApiMutation<unknown, Omit<RegisterValues, 'confirmPassword'>>({
    path: endpoints.register,
    method: 'POST',
    schema: messageSchema,
    options: {
      onSuccess: async () => {
        await queryClient.invalidateQueries({ queryKey: queryKeys.session() });
        toast.success('Workspace created');
        router.replace('/dashboard');
        router.refresh();
      },
      onError: (error) => {
        const fields = fieldErrors(error);
        for (const [name, message] of Object.entries(fields)) {
          if (['email', 'password', 'full_name', 'organization_name'].includes(name)) {
            setError(name as keyof RegisterValues, { message });
          }
        }
        toast.error(toErrorMessage(error));
      },
    },
  });

  return (
    <AuthShell
      title="Create your workspace"
      description="The first account becomes the organization owner."
      footer={<>Already have an account? <Link className="text-cyan-400 hover:underline" href="/login">Sign in</Link></>}
    >
      <form
        className="space-y-4"
        noValidate
        onSubmit={handleSubmit((values) =>
          mutation.mutate({
            email: values.email,
            password: values.password,
            full_name: values.full_name,
            organization_name: values.organization_name,
          }),
        )}
      >
        <FormField label="Full name" htmlFor="full_name" error={errors.full_name?.message}>
          <Input id="full_name" autoComplete="name" placeholder="Alex Morgan" {...register('full_name')} />
        </FormField>
        <FormField label="Work email" htmlFor="email" error={errors.email?.message}>
          <Input id="email" type="email" autoComplete="email" placeholder="you@company.com" {...register('email')} />
        </FormField>
        <FormField label="Organization" htmlFor="organization_name" error={errors.organization_name?.message}>
          <Input id="organization_name" autoComplete="organization" placeholder="Acme Security" {...register('organization_name')} />
        </FormField>
        <div className="grid gap-4 sm:grid-cols-2">
          <FormField label="Password" htmlFor="password" error={errors.password?.message} hint="12+ characters with upper, lower, and a number">
            <Input id="password" type="password" autoComplete="new-password" {...register('password')} />
          </FormField>
          <FormField label="Confirm password" htmlFor="confirmPassword" error={errors.confirmPassword?.message}>
            <Input id="confirmPassword" type="password" autoComplete="new-password" {...register('confirmPassword')} />
          </FormField>
        </div>
        <Button type="submit" className="w-full" disabled={mutation.isPending}>
          {mutation.isPending ? <LoaderCircle className="size-4 animate-spin" /> : null}
          Create workspace
        </Button>
      </form>
    </AuthShell>
  );
}
