import Link from 'next/link';
import { ShieldCheck } from 'lucide-react';
import type { ReactNode } from 'react';
import { Card, CardContent } from '@/components/ui/card';

export function AuthShell({
  title,
  description,
  children,
  footer,
}: {
  title: string;
  description: string;
  children: ReactNode;
  footer?: ReactNode;
}) {
  return (
    <div className="mx-auto grid min-h-[calc(100vh-8rem)] max-w-6xl items-center gap-10 px-4 py-12 sm:px-6 lg:grid-cols-2">
      <div className="hidden lg:block">
        <div className="cyber-grid rounded-2xl border border-line/40 p-10">
          <span className="flex size-12 items-center justify-center rounded-xl border border-cyan-500/40 bg-cyan-500/10">
            <ShieldCheck className="size-6 text-cyan-300" aria-hidden="true" />
          </span>
          <h2 className="mt-8 text-3xl font-semibold leading-tight tracking-tight text-white">
            External visibility,<br /><span className="gradient-text">inside your boundaries.</span>
          </h2>
          <p className="mt-4 max-w-md text-muted-ink">
            Verify ownership, define authorization, and assess only what you are permitted to assess.
          </p>
          <ul className="mt-8 space-y-3 text-sm text-slate-300">
            <li>• Verified asset inventory with evidence</li>
            <li>• Policy-bounded scan orchestration</li>
            <li>• Severity-ranked remediation workflow</li>
          </ul>
        </div>
      </div>
      <div className="mx-auto w-full max-w-md">
        <Card>
          <CardContent className="p-7">
            <h1 className="text-2xl font-semibold tracking-tight text-white">{title}</h1>
            <p className="mt-2 text-sm text-muted-ink">{description}</p>
            <div className="mt-7">{children}</div>
          </CardContent>
        </Card>
        {footer ? <div className="mt-5 text-center text-sm text-muted-ink">{footer}</div> : null}
        <p className="mt-8 text-center text-xs text-slate-600">
          By continuing you agree to assess only assets you are authorized to test.{' '}
          <Link className="text-cyan-400 hover:underline" href="/about">Learn more</Link>
        </p>
      </div>
    </div>
  );
}
