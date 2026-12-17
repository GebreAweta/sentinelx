import type { Metadata } from 'next';
import Link from 'next/link';
import { ArrowRight, LockKeyhole, Scale, ShieldCheck } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardTitle } from '@/components/ui/card';

export const metadata: Metadata = { title: 'About' };

export default function AboutPage() {
  return (
    <div className="mx-auto max-w-5xl px-4 py-20 sm:px-6">
      <p className="text-xs font-semibold uppercase tracking-[0.18em] text-cyan-400">Our approach</p>
      <h1 className="mt-2 text-4xl font-semibold tracking-tight text-white">Security that starts with permission</h1>
      <p className="mt-5 max-w-2xl text-base leading-relaxed text-muted-ink">
        SentinelX exists for teams that need visibility into their external attack surface without
        losing control of scope. Ownership verification, active grants, and policy checks are
        prerequisites for assessment — not optional checkboxes.
      </p>

      <div className="mt-12 grid gap-4 md:grid-cols-3">
        <Card className="p-6">
          <ShieldCheck className="size-5 text-cyan-300" aria-hidden="true" />
          <CardTitle className="mt-4">Authorization first</CardTitle>
          <CardContent className="px-0 pt-2 text-sm leading-relaxed text-muted-ink">
            Scan jobs carry short-lived, job-bound tokens. Egress is mediated, DNS-pinned, and checked against deny ranges.
          </CardContent>
        </Card>
        <Card className="p-6">
          <LockKeyhole className="size-5 text-cyan-300" aria-hidden="true" />
          <CardTitle className="mt-4">Data boundaries</CardTitle>
          <CardContent className="px-0 pt-2 text-sm leading-relaxed text-muted-ink">
            Tenant context is derived from membership and enforced in storage. Sessions are HttpOnly cookies with CSRF on mutations.
          </CardContent>
        </Card>
        <Card className="p-6">
          <Scale className="size-5 text-cyan-300" aria-hidden="true" />
          <CardTitle className="mt-4">Bounded by design</CardTitle>
          <CardContent className="px-0 pt-2 text-sm leading-relaxed text-muted-ink">
            No exploitation, no destructive tests, no stealth techniques. Advisory AI output never controls scanners.
          </CardContent>
        </Card>
      </div>

      <div className="mt-12">
        <Button asChild>
          <Link href="/features">See how it works <ArrowRight className="size-4" aria-hidden="true" /></Link>
        </Button>
      </div>
    </div>
  );
}
