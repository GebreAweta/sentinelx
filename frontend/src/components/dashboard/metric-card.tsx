import type { ReactNode } from 'react';
import { Card } from '@/components/ui/card';

export function MetricCard({
  label,
  value,
  caption,
  icon,
}: {
  label: string;
  value: string;
  caption?: string;
  icon?: ReactNode;
}) {
  return (
    <Card className="p-5">
      <div className="flex items-start justify-between gap-3">
        <p className="text-xs font-medium uppercase tracking-wider text-muted-ink">{label}</p>
        {icon ? <span className="text-cyan-300/80">{icon}</span> : null}
      </div>
      <p className="mt-3 text-3xl font-semibold tracking-tight text-white">{value}</p>
      {caption ? <p className="mt-2 text-xs text-muted-ink">{caption}</p> : null}
    </Card>
  );
}
