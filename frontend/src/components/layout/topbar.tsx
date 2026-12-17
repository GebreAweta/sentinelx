'use client';

import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { Building2, ChevronDown, LogOut, Settings, ShieldCheck, UserCircle } from 'lucide-react';
import { useQuery } from '@tanstack/react-query';
import { z } from 'zod';
import { useAuth } from '@/components/providers/auth-provider';
import { Button } from '@/components/ui/button';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip';
import { endpoints } from '@/lib/api/endpoints';
import { paginated, organizationSchema } from '@/lib/api/schemas';
import { ADMIN_NAV, APP_NAV, SETTINGS_NAV } from '@/lib/constants';
import { isAdminUser } from '@/lib/auth/client';
import { humanize, initials } from '@/lib/utils';
import { toast } from 'sonner';

const healthSchema = z.object({ status: z.string() });

function pageTitle(pathname: string): string {
  const items = [...APP_NAV, ...ADMIN_NAV, ...SETTINGS_NAV];
  const match = items
    .filter((item) => pathname === item.href || pathname.startsWith(`${item.href}/`))
    .sort((a, b) => b.href.length - a.href.length)[0];
  if (match) return match.label;
  const segment = pathname.split('/').filter(Boolean).at(-1) ?? 'Workspace';
  return humanize(segment);
}

export function Topbar() {
  const pathname = usePathname();
  const { user, logout } = useAuth();

  const organizations = useQuery({
    queryKey: ['sentinelx', 'organizations'],
    queryFn: () => fetch(endpoints.organizations, { credentials: 'same-origin' }).then(async (response) => {
      if (!response.ok) return [];
      const payload: unknown = await response.json().catch(() => []);
      const parsed = paginated(organizationSchema).safeParse(payload);
      return parsed.success ? (Array.isArray(parsed.data) ? parsed.data : parsed.data.items) : [];
    }),
    staleTime: 60_000,
  });

  const health = useQuery({
    queryKey: ['sentinelx', 'bff-health'],
    queryFn: async ({ signal }) => {
      const response = await fetch('/api/health', { signal, cache: 'no-store' });
      if (!response.ok) throw new Error('Frontend service unavailable');
      return healthSchema.parse(await response.json());
    },
    refetchInterval: 60_000,
  });

  const handleLogout = async () => {
    await logout();
    toast.success('Signed out');
  };

  return (
    <div className="flex h-16 shrink-0 items-center justify-between gap-4 border-b border-line/60 bg-ink-950/75 px-4 backdrop-blur-xl sm:px-6">
      <div className="min-w-0">
        <h2 className="truncate text-base font-semibold text-white">{pageTitle(pathname)}</h2>
        <p className="hidden text-xs text-muted-ink sm:block">SentinelX workspace</p>
      </div>

      <div className="flex items-center gap-2">
        <Tooltip>
          <TooltipTrigger asChild>
            <span className="hidden items-center gap-1.5 rounded-full border border-line bg-white/[0.02] px-2.5 py-1 text-xs text-muted-ink sm:inline-flex">
              <span className={`size-1.5 rounded-full ${health.data?.status === 'ok' ? 'bg-emerald-400' : 'bg-rose-400'}`} />
              {health.data?.status === 'ok' ? 'Operational' : 'Checking…'}
            </span>
          </TooltipTrigger>
          <TooltipContent>Frontend service health</TooltipContent>
        </Tooltip>

        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button variant="outline" size="sm" className="max-w-44">
              <Building2 className="size-4 shrink-0 text-cyan-300" aria-hidden="true" />
              <span className="truncate">
                {organizations.data?.[0]?.name ?? 'Organization'}
              </span>
              <ChevronDown className="size-3.5 shrink-0 text-muted-ink" aria-hidden="true" />
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end">
            <DropdownMenuLabel>Organizations</DropdownMenuLabel>
            {organizations.data?.length ? (
              organizations.data.map((organization) => (
                <DropdownMenuItem key={organization.id} asChild>
                  <Link href={`/team?org=${encodeURIComponent(organization.id)}`}>
                    <Building2 className="size-4" /> {organization.name ?? organization.id}
                  </Link>
                </DropdownMenuItem>
              ))
            ) : (
              <DropdownMenuItem asChild>
                <Link href="/team">
                  <Building2 className="size-4" /> Manage organizations
                </Link>
              </DropdownMenuItem>
            )}
            <DropdownMenuSeparator />
            <DropdownMenuItem asChild>
              <Link href="/team">
                <UserCircle className="size-4" /> Team & access
              </Link>
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>

        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <button
              type="button"
              className="flex size-9 items-center justify-center rounded-full border border-cyan-500/30 bg-cyan-500/10 text-xs font-semibold text-cyan-200"
              aria-label="Account menu"
            >
              {initials(user?.full_name ?? user?.email ?? 'User')}
            </button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end" className="min-w-56">
            <DropdownMenuLabel className="normal-case tracking-normal text-slate-200">
              <span className="block truncate">{user?.full_name ?? 'Account'}</span>
              <span className="block truncate font-normal text-muted-ink">{user?.email ?? 'Signed in'}</span>
            </DropdownMenuLabel>
            <DropdownMenuSeparator />
            <DropdownMenuItem asChild>
              <Link href="/settings"><Settings className="size-4" /> Settings</Link>
            </DropdownMenuItem>
            <DropdownMenuItem asChild>
              <Link href="/settings/security"><ShieldCheck className="size-4" /> Security</Link>
            </DropdownMenuItem>
            {isAdminUser(user) ? (
              <DropdownMenuItem asChild>
                <Link href="/admin"><ShieldCheck className="size-4" /> Platform admin</Link>
              </DropdownMenuItem>
            ) : null}
            <DropdownMenuSeparator />
            <DropdownMenuItem onSelect={() => void handleLogout()} className="text-rose-300">
              <LogOut className="size-4" /> Sign out
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      </div>
    </div>
  );
}
