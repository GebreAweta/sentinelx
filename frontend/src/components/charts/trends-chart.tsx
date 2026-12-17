'use client';

import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import type { TrendPoint } from '@/lib/api/normalize';
import { EmptyState } from '@/components/ui/states';

export function TrendsChart({ points }: { points: TrendPoint[] }) {
  const data = points.flatMap((point) => {
    const scans = point.scans ?? 0;
    const findings = point.findings ?? 0;
    if (point.scans === null && point.findings === null) return [];
    return [{ date: point.date.slice(5, 10), scans, findings }];
  });

  if (data.length === 0) {
    return <EmptyState title="No trend data" description="Activity trends become available as scans complete." />;
  }

  return (
    <div className="h-64 w-full" role="img" aria-label="Scan and finding trends">
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={data} margin={{ top: 8, right: 8, left: -20, bottom: 0 }}>
          <defs>
            <linearGradient id="scanFill" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#22d3ee" stopOpacity={0.4} />
              <stop offset="100%" stopColor="#22d3ee" stopOpacity={0} />
            </linearGradient>
            <linearGradient id="findingFill" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#818cf8" stopOpacity={0.35} />
              <stop offset="100%" stopColor="#818cf8" stopOpacity={0} />
            </linearGradient>
          </defs>
          <CartesianGrid strokeDasharray="3 3" stroke="#1d3359" vertical={false} />
          <XAxis dataKey="date" tick={{ fill: '#8ca2c4', fontSize: 11 }} axisLine={false} tickLine={false} minTickGap={24} />
          <YAxis allowDecimals={false} tick={{ fill: '#8ca2c4', fontSize: 11 }} axisLine={false} tickLine={false} />
          <Tooltip contentStyle={{ background: '#0e1b34', border: '1px solid #1d3359', borderRadius: 10, color: '#e7eefb' }} />
          <Area type="monotone" dataKey="scans" name="Scans" stroke="#22d3ee" fill="url(#scanFill)" strokeWidth={2} />
          <Area type="monotone" dataKey="findings" name="Findings" stroke="#818cf8" fill="url(#findingFill)" strokeWidth={2} />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
}
