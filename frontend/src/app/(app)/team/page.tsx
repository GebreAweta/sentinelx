'use client';

import { Suspense, useState } from 'react';
import { useSearchParams } from 'next/navigation';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { zodResolver } from '@hookform/resolvers/zod';
import { useForm, useWatch } from 'react-hook-form';
import { z } from 'zod';
import { toast } from 'sonner';
import { UserPlus } from 'lucide-react';
import { Badge, type BadgeProps } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { DataTable, type DataTableColumn } from '@/components/ui/data-table';
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle, DialogTrigger } from '@/components/ui/dialog';
import { FormField } from '@/components/ui/form-field';
import { Input } from '@/components/ui/input';
import { PageHeader } from '@/components/ui/page-header';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { EmptyState, ErrorState } from '@/components/ui/states';
import { Skeleton } from '@/components/ui/skeleton';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { apiFetch } from '@/lib/api/client';
import { endpoints } from '@/lib/api/endpoints';
import { queryKeys, useApiMutation } from '@/lib/api/hooks';
import { toErrorMessage } from '@/lib/api/errors';
import { parsePage } from '@/lib/api/pagination';
import { invitationSchema, memberSchema, organizationSchema, userSchema, type Invitation, type Member } from '@/lib/api/schemas';
import { invitationSchema as inviteFormSchema, type InvitationValues } from '@/lib/forms';
import { formatDate, humanize, initials } from '@/lib/utils';

const invitationTones: Record<string, BadgeProps['variant']> = {
  PENDING: 'warning',
  ACCEPTED: 'success',
  REVOKED: 'neutral',
};

function invitationStatus(invitation: Invitation): string {
  if (invitation.accepted_at) return 'ACCEPTED';
  if (invitation.revoked_at) return 'REVOKED';
  return 'PENDING';
}

function TeamContent() {
  const searchParams = useSearchParams();
  const queryClient = useQueryClient();

  const organizations = useQuery({
    queryKey: queryKeys.organizations(),
    queryFn: async ({ signal }) => {
      const raw = await apiFetch<unknown>(endpoints.organizations, { schema: z.unknown(), signal });
      return parsePage(organizationSchema, raw, 100).items;
    },
  });
  const selectedId = searchParams.get('org') ?? organizations.data?.[0]?.id ?? '';

  const me = useQuery({
    queryKey: [...queryKeys.team(), 'current-user'],
    queryFn: ({ signal }) => apiFetch(endpoints.me, { schema: userSchema, signal }),
    staleTime: 60_000,
    retry: false,
  });

  const organization = useQuery({
    queryKey: [...queryKeys.team(), selectedId, 'organization'],
    queryFn: ({ signal }) => apiFetch(endpoints.organization(selectedId), { schema: organizationSchema, signal }),
    enabled: Boolean(selectedId),
  });

  // No member-list route exists in the API. Resolve only the signed-in user's
  // membership so no teammates are invented from other response fields.
  const member = useQuery({
    queryKey: [...queryKeys.team(), selectedId, 'member', me.data?.id ?? ''],
    queryFn: ({ signal }) => apiFetch(endpoints.organizationMember(selectedId, me.data?.id ?? ''), { schema: memberSchema, signal }),
    enabled: Boolean(selectedId && me.data?.id),
    retry: false,
  });

  const invitations = useQuery({
    queryKey: [...queryKeys.team(), selectedId, 'invitations'],
    queryFn: async ({ signal }) => {
      const raw = await apiFetch<unknown>(endpoints.invitations(selectedId), { schema: z.unknown(), signal, query: { page_size: 100 } });
      return parsePage(invitationSchema, raw, 100).items;
    },
    enabled: Boolean(selectedId),
  });

  const invalidate = async () => {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: [...queryKeys.team(), selectedId] }),
      queryClient.invalidateQueries({ queryKey: queryKeys.organizations() }),
    ]);
  };

  const columns: Array<DataTableColumn<Member>> = [
    {
      key: 'user',
      header: 'Member',
      cell: (user) => (
        <div className="flex items-center gap-3">
          <span className="flex size-8 items-center justify-center rounded-full border border-cyan-500/30 bg-cyan-500/10 text-xs text-cyan-200">{initials(user.full_name ?? user.email ?? 'User')}</span>
          <div>
            <p className="font-medium text-slate-100">{user.full_name ?? user.email ?? 'Member'}</p>
            <p className="text-xs text-muted-ink">{user.email ?? ''}</p>
          </div>
        </div>
      ),
    },
    { key: 'role', header: 'Role', cell: (user) => <Badge variant="neutral">{humanize(user.role ?? 'member')}</Badge> },
    { key: 'status', header: 'Status', cell: (user) => <Badge variant={user.is_active === false ? 'neutral' : 'success'}>{user.is_active === false ? 'Inactive' : 'Active'}</Badge> },
    { key: 'joined', header: 'Joined', cell: (user) => <span className="text-xs text-muted-ink">{formatDate(user.joined_at)}</span> },
  ];

  return (
    <>
      <PageHeader
        eyebrow="Access"
        title="Team"
        description={organization.data ? `${organization.data.name}${organization.data.slug ? ` · ${organization.data.slug}` : ''}` : 'Manage organization membership and invitations.'}
        actions={selectedId ? <InviteDialog organizationId={selectedId} onInvited={invalidate} /> : undefined}
      />

      {organizations.isError ? <ErrorState message={toErrorMessage(organizations.error)} onRetry={() => void organizations.refetch()} /> : null}
      {organizations.isSuccess && organizations.data.length === 0 ? (
        <EmptyState title="No organizations" description="Your account is not a member of any organization." />
      ) : null}
      {me.isError ? <ErrorState title="Signed-in user unavailable" message={toErrorMessage(me.error)} onRetry={() => void me.refetch()} /> : null}
      {organization.isError ? <ErrorState message={toErrorMessage(organization.error)} onRetry={() => void organization.refetch()} /> : null}

      {selectedId ? (
        <div className="grid gap-4 lg:grid-cols-3">
          <Card className="lg:col-span-2">
            <CardHeader><CardTitle>Members</CardTitle></CardHeader>
            <CardContent className="space-y-3">
              <p className="text-xs text-muted-ink">Member listing is not available from the API. Only your own membership is shown; other members are not inferred.</p>
              {member.isError ? <p className="text-xs text-rose-300">Your membership details could not be loaded for this organization.</p> : null}
              {member.isPending || me.isPending ? <Skeleton className="h-24 w-full" /> : null}
              {member.data ? (
                <DataTable
                  columns={columns}
                  data={[member.data]}
                  rowKey={(user) => user.user_id}
                  isLoading={false}
                  emptyTitle="No member details"
                  emptyDescription="Your membership could not be confirmed."
                />
              ) : null}
            </CardContent>
          </Card>
          <Card>
            <CardHeader><CardTitle>Pending invitations</CardTitle></CardHeader>
            <CardContent>
              {invitations.isError ? <ErrorState message={toErrorMessage(invitations.error)} onRetry={() => void invitations.refetch()} /> : null}
              {invitations.isPending && selectedId ? <Skeleton className="h-32 w-full" /> : null}
              {invitations.isSuccess && invitations.data.length === 0 ? <EmptyState title="No invitations" description="Invite a teammate to grant workspace access." /> : null}
              {invitations.isSuccess && invitations.data.length > 0 ? (
                <Table>
                  <TableHeader><TableRow><TableHead>Email</TableHead><TableHead>Role</TableHead><TableHead>Status</TableHead><TableHead>Expires</TableHead></TableRow></TableHeader>
                  <TableBody>
                    {invitations.data.map((invitation, index) => {
                      const status = invitationStatus(invitation);
                      return (
                        <TableRow key={invitation.id ?? index}>
                          <TableCell>{invitation.email ?? '—'}</TableCell>
                          <TableCell>{humanize(invitation.role ?? 'member')}</TableCell>
                          <TableCell><Badge variant={invitationTones[status] ?? 'neutral'}>{humanize(status)}</Badge></TableCell>
                          <TableCell><span className="text-xs text-muted-ink">{formatDate(invitation.expires_at)}</span></TableCell>
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              ) : null}
            </CardContent>
          </Card>
        </div>
      ) : null}
    </>
  );
}

function InviteDialog({ organizationId, onInvited }: { organizationId: string; onInvited: () => Promise<void> }) {
  const [open, setOpen] = useState(false);
  const {
    register,
    handleSubmit,
    setValue,
    reset,
    control,
    formState: { errors },
  } = useForm<InvitationValues>({
    resolver: zodResolver(inviteFormSchema),
    defaultValues: { email: '', role: 'MEMBER' },
  });
  const role = useWatch({ control, name: 'role' }) ?? 'MEMBER';

  const mutation = useApiMutation<unknown, InvitationValues>({
    path: endpoints.invitations(organizationId),
    method: 'POST',
    schema: invitationSchema,
    options: {
      onSuccess: async () => {
        toast.success('Invitation created');
        await onInvited();
        setOpen(false);
        reset();
      },
      onError: (error) => toast.error(toErrorMessage(error)),
    },
  });

  return (
    <Dialog open={open} onOpenChange={(next) => { setOpen(next); if (!next) reset(); }}>
      <DialogTrigger asChild><Button><UserPlus className="size-4" /> Invite member</Button></DialogTrigger>
      <DialogContent>
        <DialogHeader><DialogTitle>Invite a teammate</DialogTitle><DialogDescription>The invitee receives access scoped to this organization.</DialogDescription></DialogHeader>
        <form className="space-y-4" noValidate onSubmit={handleSubmit((values) => mutation.mutate(values))}>
          <FormField label="Email" htmlFor="invite-email" error={errors.email?.message}>
            <Input id="invite-email" type="email" placeholder="teammate@company.com" {...register('email')} />
          </FormField>
          <FormField label="Role" htmlFor="invite-role" error={errors.role?.message}>
            <Select value={role} onValueChange={(value) => setValue('role', value as InvitationValues['role'])}>
              <SelectTrigger id="invite-role"><SelectValue /></SelectTrigger>
              <SelectContent>
                {['OWNER', 'ADMIN', 'MEMBER', 'VIEWER'].map((value) => <SelectItem key={value} value={value}>{humanize(value)}</SelectItem>)}
              </SelectContent>
            </Select>
          </FormField>
          <div className="flex justify-end gap-2 pt-2">
            <Button type="button" variant="outline" onClick={() => setOpen(false)}>Cancel</Button>
            <Button type="submit" disabled={mutation.isPending}>Send invite</Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  );
}

export default function TeamPage() {
  return (
    <Suspense fallback={<div className="h-96 animate-pulse rounded-xl bg-white/5" />}>
      <TeamContent />
    </Suspense>
  );
}
