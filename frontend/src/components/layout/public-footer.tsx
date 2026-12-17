import Link from 'next/link';
import { ShieldCheck } from 'lucide-react';

export function PublicFooter() {
  return (
    <footer className="border-t border-line/60 py-10">
      <div className="mx-auto flex max-w-7xl flex-col gap-6 px-4 sm:px-6 md:flex-row md:items-center md:justify-between">
        <div className="flex items-center gap-2 text-sm text-muted-ink">
          <ShieldCheck className="size-4 text-cyan-400" aria-hidden="true" />
          <span>SentinelX · Authorized attack-surface monitoring only</span>
        </div>
        <nav className="flex flex-wrap gap-x-5 gap-y-2 text-sm text-muted-ink" aria-label="Footer navigation">
          <Link className="hover:text-white" href="/features">Features</Link>
          <Link className="hover:text-white" href="/pricing">Pricing</Link>
          <Link className="hover:text-white" href="/about">About</Link>
          <Link className="hover:text-white" href="/login">Sign in</Link>
        </nav>
      </div>
    </footer>
  );
}
