import type { ReactNode } from 'react';
import { requirePlatformAdmin } from '@/lib/auth/server';
import { PageHeader } from '@/components/ui/page-header';

export default async function AdminLayout({ children }: { children: ReactNode }) {
  await requirePlatformAdmin();
  return (
    <div>
      <PageHeader eyebrow="Platform" title="Administration" description="Platform-wide visibility. Access is verified against the backend on every request." />
      {children}
    </div>
  );
}
