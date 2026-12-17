'use client';

import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { z } from 'zod';
import { DataTable, type DataTableColumn } from '@/components/ui/data-table';
import { PageHeader } from '@/components/ui/page-header';
import { ErrorState } from '@/components/ui/states';
import { apiFetch } from '@/lib/api/client';
import { endpoints } from '@/lib/api/endpoints';
import { queryKeys } from '@/lib/api/hooks';
import { toErrorMessage } from '@/lib/api/errors';
import { parsePage } from '@/lib/api/pagination';
import { normalizeAdminAudits } from '@/lib/api/normalize';
import { auditLogSchema, type AuditLog } from '@/lib/api/schemas';
import { formatDate, humanize } from '@/lib/utils';

export default function AdminAuditLogsPage() {
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const query = useQuery({
    queryKey: queryKeys.admin('audit-logs', { page, page_size: pageSize }),
    queryFn: async ({ signal }) => {
      const raw = await apiFetch<unknown>(endpoints.adminAuditLogs, { schema: z.unknown(), signal, query: { page, page_size: pageSize } });
      const parsed = parsePage(auditLogSchema, raw, pageSize);
      return {
        items: normalizeAdminAudits(Array.isArray(raw) ? { items: raw } : raw),
        meta: parsed.meta,
      };
    },
  });

  const columns: Array<DataTableColumn<AuditLog>> = [
    { key: 'sequence', header: 'Seq', cell: (log) => (log.sequence !== undefined ? `#${log.sequence}` : '—') },
    { key: 'action', header: 'Action', cell: (log) => <span className="font-medium text-slate-100">{humanize(log.action)}</span> },
    { key: 'actor', header: 'Actor', cell: (log) => log.actor ?? '—' },
    { key: 'target', header: 'Target', cell: (log) => log.target ?? '—' },
    { key: 'org', header: 'Organization', cell: (log) => log.organization_id?.slice(0, 8) ?? '—' },
    { key: 'created', header: 'Recorded', cell: (log) => <span className="text-xs text-muted-ink">{formatDate(log.created_at)}</span> },
  ];

  return (
    <>
      <PageHeader eyebrow="Platform" title="Audit logs" description="Append-only events with actor and target derived from backend identifiers." />
      <div className="glass-panel rounded-xl">
        {query.isError ? <ErrorState message={toErrorMessage(query.error)} onRetry={() => void query.refetch()} /> : (
          <DataTable
            columns={columns}
            data={query.data?.items ?? []}
            rowKey={(log) => log.id}
            isLoading={query.isPending}
            pagination={query.data ? { page: query.data.meta.page, pageSize: query.data.meta.page_size, total: query.data.meta.total, hasNext: query.data.meta.has_next } : undefined}
            onPageChange={setPage}
            onPageSizeChange={(size) => { setPageSize(size); setPage(1); }}
            emptyTitle="No audit events"
            emptyDescription="Audit events will appear here as actions are recorded."
          />
        )}
      </div>
    </>
  );
}
