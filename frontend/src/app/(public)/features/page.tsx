import type { Metadata } from 'next';
import Link from 'next/link';
import { ArrowRight, Bug, FileBarChart2, Fingerprint, GitBranch, Radar, ShieldCheck } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Card, CardDescription, CardTitle } from '@/components/ui/card';

export const metadata: Metadata = { title: 'Features' };

const features = [
  { icon: Fingerprint, title: 'Verified asset ownership', body: 'DNS TXT, well-known HTTP, or documented manual IP verification with recorded evidence and expiring challenges.' },
  { icon: Radar, title: 'Scoped scan orchestration', body: 'Choose modules and schedule work. The authorization gate rechecks scope, grants, plan and policy before queueing.' },
  { icon: Bug, title: 'Remediation workflow', body: 'Triage findings by severity, update status with notes, and track resolution progress from real backend data.' },
  { icon: FileBarChart2, title: 'Exportable reports', body: 'Generate assessment reports and download them directly through the authenticated BFF.' },
  { icon: GitBranch, title: 'Continuous monitoring', body: 'Configure rules to watch assets and react to changes in your external posture.' },
  { icon: ShieldCheck, title: 'Multi-tenant controls', body: 'Organization membership, least-privilege roles, platform admin separation, and an append-only audit trail.' },
];

export default function FeaturesPage() {
  return (
    <div className="mx-auto max-w-7xl px-4 py-20 sm:px-6">
      <div className="max-w-2xl">
        <p className="text-xs font-semibold uppercase tracking-[0.18em] text-cyan-400">Platform</p>
        <h1 className="mt-2 text-4xl font-semibold tracking-tight text-white">Features</h1>
        <p className="mt-4 text-muted-ink">
          A single workspace for inventory, authorization, assessment, and remediation — with safety
          boundaries enforced before any network action.
        </p>
      </div>
      <div className="mt-12 grid gap-4 md:grid-cols-2 lg:grid-cols-3">
        {features.map((feature) => (
          <Card key={feature.title} className="p-6">
            <feature.icon className="size-5 text-cyan-300" aria-hidden="true" />
            <CardTitle className="mt-4">{feature.title}</CardTitle>
            <CardDescription className="mt-2 leading-relaxed">{feature.body}</CardDescription>
          </Card>
        ))}
      </div>
      <div className="mt-12">
        <Button asChild>
          <Link href="/register">Create a workspace <ArrowRight className="size-4" aria-hidden="true" /></Link>
        </Button>
      </div>
    </div>
  );
}
