'use client';

import { Bar, BarChart, CartesianGrid, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import type { SeverityCounts } from '@/lib/api/normalize';
import { EmptyState } from '@/components/ui/states';
import { SEVERITIES } from '@/lib/constants';
import { humanize } from '@/lib/utils';

const colors: Record<string, string> = {
  CRITICAL: '#fb7185',
  HIGH: '#f97316',
  MEDIUM: '#fbbf24',
  LOW: '#38bdf8',
  INFORMATIONAL: '#94a3b8',
};

export function SeverityChart({ counts }: { counts: SeverityCounts }) {
  const data = SEVERITIES.flatMap((severity) => {
    const value = counts[severity];
    return value === null ? [] : [{ name: humanize(severity), value, color: colors[severity] ?? '#38bdf8' }];
  });

  if (data.length === 0) {
    return <EmptyState title="No severity data" description="Severity counts appear after the first assessment." />;
  }

  return (
    <div className="h-64 w-full" role="img" aria-label="Findings by severity">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} margin={{ top: 8, right: 8, left: -20, bottom: 0 }}>
          <CartesianGrid strokeDasharray="3 3" stroke="#1d3359" vertical={false} />
          <XAxis dataKey="name" tick={{ fill: '#8ca2c4', fontSize: 11 }} axisLine={false} tickLine={false} />
          <YAxis allowDecimals={false} tick={{ fill: '#8ca2c4', fontSize: 11 }} axisLine={false} tickLine={false} />
          <Tooltip
            cursor={{ fill: 'rgba(34,211,238,0.06)' }}
            contentStyle={{ background: '#0e1b34', border: '1px solid #1d3359', borderRadius: 10, color: '#e7eefb' }}
          />
          <Bar dataKey="value" name="Findings" radius={[6, 6, 0, 0]}>
            {data.map((entry) => (
              <Cell key={entry.name} fill={entry.color} />
            ))}
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}
