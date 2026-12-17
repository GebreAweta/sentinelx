'use client';

import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { Activity, ChevronLeft, Menu, ShieldCheck, X } from 'lucide-react';
import { useState } from 'react';
import { ADMIN_NAV, APP_NAV, SETTINGS_NAV } from '@/lib/constants';
import { useAuth } from '@/components/providers/auth-provider';
import { isAdminUser } from '@/lib/auth/client';
import { cn } from '@/lib/utils';
import { Button } from '@/components/ui/button';
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip';

function NavLinks({ items, pathname, onNavigate }: { items: typeof APP_NAV; pathname: string; onNavigate?: () => void }) {
  return (
    <ul className="space-y-1">
      {items.map((item) => {
        const active = pathname === item.href || pathname.startsWith(`${item.href}/`);
        return (
          <li key={item.href}>
            <Tooltip>
              <TooltipTrigger asChild>
                <Link
                  href={item.href}
                  onClick={onNavigate}
                  aria-current={active ? 'page' : undefined}
                  className={cn(
                    'group flex items-center gap-3 rounded-lg px-3 py-2 text-sm text-muted-ink transition-colors hover:bg-white/5 hover:text-white',
                    active && 'border border-cyan-500/30 bg-cyan-500/10 text-cyan-200',
                  )}
                >
                  <item.icon className="size-4 shrink-0" aria-hidden="true" />
                  <span className="sidebar-label">{item.label}</span>
                </Link>
              </TooltipTrigger>
              <TooltipContent side="right" className="sidebar-tooltip hidden">
                {item.label}
              </TooltipContent>
            </Tooltip>
          </li>
        );
      })}
    </ul>
  );
}

export function Sidebar() {
  const pathname = usePathname();
  const { user } = useAuth();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [collapsed, setCollapsed] = useState(false);
  const showAdmin = isAdminUser(user);

  const content = (
    <div className="flex h-full flex-col gap-6 p-4">
      <div className="flex items-center justify-between px-1">
        <Link href="/dashboard" className="flex items-center gap-2.5" onClick={() => setMobileOpen(false)}>
          <span className="flex size-9 items-center justify-center rounded-lg border border-cyan-500/40 bg-cyan-500/10">
            <ShieldCheck className="size-5 text-cyan-300" aria-hidden="true" />
          </span>
          <span className="sidebar-label text-base font-semibold text-white">
            Sentinel<span className="text-cyan-400">X</span>
          </span>
        </Link>
        <Button
          variant="ghost"
          size="icon"
          className="hidden lg:inline-flex"
          onClick={() => setCollapsed((value) => !value)}
          aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
        >
          {collapsed ? <ChevronLeft className="size-4 rotate-180" /> : <ChevronLeft className="size-4" />}
        </Button>
      </div>

      <nav className="scrollbar-thin flex-1 space-y-6 overflow-y-auto" aria-label="Application navigation">
        <div>
          <p className="sidebar-label mb-2 px-3 text-[11px] font-semibold uppercase tracking-widest text-slate-500">Workspace</p>
          <NavLinks items={APP_NAV} pathname={pathname} onNavigate={() => setMobileOpen(false)} />
        </div>
        {showAdmin ? (
          <div>
            <p className="sidebar-label mb-2 px-3 text-[11px] font-semibold uppercase tracking-widest text-slate-500">Platform</p>
            <NavLinks items={ADMIN_NAV} pathname={pathname} onNavigate={() => setMobileOpen(false)} />
          </div>
        ) : null}
        <div>
          <p className="sidebar-label mb-2 px-3 text-[11px] font-semibold uppercase tracking-widest text-slate-500">Preferences</p>
          <NavLinks items={SETTINGS_NAV} pathname={pathname} onNavigate={() => setMobileOpen(false)} />
        </div>
      </nav>

      <div className="sidebar-label rounded-lg border border-line/70 bg-white/[0.02] p-3 text-xs text-muted-ink">
        <div className="flex items-center gap-2 text-cyan-300">
          <Activity className="size-3.5" aria-hidden="true" /> Authorized scope only
        </div>
        <p className="mt-1.5 leading-relaxed">Scans require verified ownership and an active grant.</p>
      </div>
    </div>
  );

  return (
    <>
      <div className={cn('hidden shrink-0 border-r border-line/60 bg-ink-900/60 transition-all lg:block', collapsed ? 'w-16' : 'w-64')}>
        <div className={cn('fixed bottom-0 top-0 border-r border-line/60 bg-ink-900/60', collapsed ? 'w-16' : 'w-64')}>
          <div className={cn('h-full', collapsed && 'collapsed-sidebar')}>{content}</div>
        </div>
      </div>

      <div className="lg:hidden">
        <Button variant="ghost" size="icon" onClick={() => setMobileOpen(true)} aria-label="Open navigation">
          <Menu className="size-5" />
        </Button>
      </div>
      {mobileOpen ? (
        <div className="fixed inset-0 z-50 lg:hidden">
          <button
            type="button"
            className="absolute inset-0 bg-ink-950/80 backdrop-blur-sm"
            onClick={() => setMobileOpen(false)}
            aria-label="Close navigation overlay"
          />
          <aside className="absolute inset-y-0 left-0 w-72 border-r border-line bg-ink-900 shadow-2xl">
            <Button
              variant="ghost"
              size="icon"
              className="absolute right-2 top-2 z-10"
              onClick={() => setMobileOpen(false)}
              aria-label="Close navigation"
            >
              <X className="size-4" />
            </Button>
            {content}
          </aside>
        </div>
      ) : null}
    </>
  );
}
