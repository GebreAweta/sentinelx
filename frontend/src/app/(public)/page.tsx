import Link from 'next/link';
import { ArrowRight, BadgeCheck, Bug, Radar, ShieldCheck, Workflow } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardTitle } from '@/components/ui/card';

const capabilities = [
  {
    icon: Radar,
    title: 'Continuous surface discovery',
    body: 'Track the domains and IPs you own, with authorization recorded before any assessment begins.',
  },
  {
    icon: Workflow,
    title: 'Safe, scoped assessments',
    body: 'Every scan rechecks verified ownership, active grants, policy limits, and exact target scope.',
  },
  {
    icon: Bug,
    title: 'Findings you can act on',
    body: 'Review severity-ranked evidence, assign remediation status, and export reports for your team.',
  },
  {
    icon: BadgeCheck,
    title: 'Tenant-safe by design',
    body: 'Membership-scoped access, HttpOnly sessions, CSRF protection, and append-only audit trails.',
  },
];

export default function HomePage() {
  return (
    <>
      <section className="relative overflow-hidden border-b border-line/50">
        <div className="cyber-grid pointer-events-none absolute inset-0" aria-hidden="true" />
        <div className="relative mx-auto grid max-w-7xl gap-12 px-4 py-20 sm:px-6 lg:grid-cols-2 lg:py-28">
          <div className="flex flex-col justify-center">
            <span className="mb-6 inline-flex w-fit items-center gap-2 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-3 py-1 text-xs font-medium text-cyan-200">
              <ShieldCheck className="size-3.5" aria-hidden="true" /> Authorized attack-surface intelligence
            </span>
            <h1 className="text-4xl font-semibold leading-tight tracking-tight sm:text-5xl lg:text-6xl">
              Know your exposure.
              <br />
              <span className="gradient-text">Prove your authorization.</span>
            </h1>
            <p className="mt-6 max-w-xl text-base leading-relaxed text-muted-ink sm:text-lg">
              SentinelX gives security teams a controlled workspace to inventory external assets, run
              safety-bounded assessments, and manage remediation — never scanning a target without
              verified ownership and an active grant.
            </p>
            <div className="mt-8 flex flex-wrap gap-3">
              <Button asChild size="lg">
                <Link href="/register">
                  Create workspace <ArrowRight className="size-4" aria-hidden="true" />
                </Link>
              </Button>
              <Button asChild size="lg" variant="outline">
                <Link href="/features">Explore the platform</Link>
              </Button>
            </div>
          </div>
          <div className="relative flex items-center">
            <Card className="w-full overflow-hidden">
              <div className="flex items-center justify-between border-b border-line/70 px-5 py-3">
                <div className="flex items-center gap-2 text-xs text-muted-ink">
                  <span className="size-2 rounded-full bg-cyan-400 pulse-ring" />
                  Assessment control plane
                </div>
                <span className="font-mono text-[11px] text-slate-500">scope / verified</span>
              </div>
              <CardContent className="space-y-4 pt-5">
                {[
                  { label: 'Ownership', detail: 'DNS TXT challenge completed · evidence recorded' },
                  { label: 'Authorization', detail: 'Active grant covers exact target scope' },
                  { label: 'Policy', detail: 'Modules, rate, redirect and byte limits enforced' },
                  { label: 'Egress', detail: 'DNS pinned, deny-list checked, redirects revalidated' },
                ].map((step) => (
                  <div key={step.label} className="flex gap-3 rounded-lg border border-line/60 bg-white/[0.02] p-3">
                    <ShieldCheck className="mt-0.5 size-4 shrink-0 text-cyan-300" aria-hidden="true" />
                    <div>
                      <p className="text-sm font-medium text-slate-100">{step.label}</p>
                      <p className="text-xs text-muted-ink">{step.detail}</p>
                    </div>
                  </div>
                ))}
              </CardContent>
            </Card>
          </div>
        </div>
      </section>

      <section className="mx-auto max-w-7xl px-4 py-20 sm:px-6">
        <div className="mb-10 max-w-2xl">
          <p className="text-xs font-semibold uppercase tracking-[0.18em] text-cyan-400">Capabilities</p>
          <h2 className="mt-2 text-3xl font-semibold tracking-tight text-white">Built for responsible security work</h2>
        </div>
        <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-4">
          {capabilities.map((capability) => (
            <Card key={capability.title} className="p-5">
              <capability.icon className="size-5 text-cyan-300" aria-hidden="true" />
              <CardTitle className="mt-4">{capability.title}</CardTitle>
              <CardDescription className="mt-2 leading-relaxed">{capability.body}</CardDescription>
            </Card>
          ))}
        </div>
      </section>

      <section className="border-y border-line/50 bg-ink-900/40">
        <div className="mx-auto flex max-w-7xl flex-col items-start gap-4 px-4 py-14 sm:px-6 md:flex-row md:items-center md:justify-between">
          <div>
            <h2 className="text-2xl font-semibold text-white">Start with a verified inventory</h2>
            <p className="mt-2 text-sm text-muted-ink">Register an asset, prove ownership, then assess it within policy.</p>
          </div>
          <Button asChild>
            <Link href="/register">Get started <ArrowRight className="size-4" aria-hidden="true" /></Link>
          </Button>
        </div>
      </section>
    </>
  );
}
