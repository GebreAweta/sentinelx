'use client';

import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { z } from 'zod';
import { DataTable, type DataTableColumn } from '@/components/ui/data-table';
import { PageHeader } from '@/components/ui/page-header';
import { ErrorState } from '@/components/ui/states';
import { StatusBadge } from '@/components/ui/status-badge';
import { apiFetch } from '@/lib/api/client';
import { endpoints } from '@/lib/api/endpoints';
import { queryKeys } from '@/lib/api/hooks';
import { toErrorMessage } from '@/lib/api/errors';
import { parsePage } from '@/lib/api/pagination';
import { userSchema, type User } from '@/lib/api/schemas';
import { formatDate } from '@/lib/utils';

export default function AdminUsersPage() {
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const query = useQuery({
    queryKey: queryKeys.admin('users', { page, page_size: pageSize }),
    queryFn: async ({ signal }) => {
      const raw = await apiFetch<unknown>(endpoints.adminUsers, { schema: z.unknown(), signal, query: { page, page_size: pageSize } });
      return parsePage(userSchema, raw, pageSize);
    },
  });

  const columns: Array<DataTableColumn<User>> = [
    { key: 'name', header: 'User', cell: (user) => <div><p className="font-medium text-slate-100">{user.full_name ?? 'User'}</p><p className="text-xs text-muted-ink">{user.email ?? '—'}</p></div> },
    { key: 'status', header: 'Status', cell: (user) => (user.is_active === undefined ? '—' : <StatusBadge status={user.is_active ? 'ACTIVE' : 'INACTIVE'} />) },
    { key: 'access', header: 'Access', cell: (user) => <StatusBadge status={user.is_platform_admin === true || user.platform_admin === true ? 'PLATFORM_ADMIN' : 'MEMBER'} /> },
    { key: 'mfa', header: 'MFA', cell: (user) => (user.mfa_enabled === true ? 'Enabled' : user.mfa_enabled === false ? 'Disabled' : '—') },
    { key: 'created', header: 'Created', cell: (user) => <span className="text-xs text-muted-ink">{formatDate(user.created_at)}</span> },
  ];

  return (
    <>
      <PageHeader eyebrow="Platform" title="Users" description="Accounts returned by the platform admin endpoint." />
      <div className="glass-panel rounded-xl">
        {query.isError ? <ErrorState message={toErrorMessage(query.error)} onRetry={() => void query.refetch()} /> : (
          <DataTable
            columns={columns}
            data={query.data?.items ?? []}
            rowKey={(user) => user.id}
            isLoading={query.isPending}
            pagination={query.data ? { page: query.data.meta.page, pageSize: query.data.meta.page_size, total: query.data.meta.total, hasNext: query.data.meta.has_next } : undefined}
            onPageChange={setPage}
            onPageSizeChange={(size) => { setPageSize(size); setPage(1); }}
            emptyTitle="No users"
            emptyDescription="No user accounts were returned by the admin endpoint."
          />
        )}
      </div>
    </>
  );
}
