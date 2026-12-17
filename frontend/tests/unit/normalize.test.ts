import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import {
  normalizeAdminAudits,
  normalizeAdminSummary,
  normalizeIntegrations,
  normalizeOverview,
  normalizeSystemHealth,
  normalizeTeam,
  normalizeTrends,
} from '@/lib/api/normalize';
import { parsePage } from '@/lib/api/pagination';
import { assetSchema } from '@/lib/api/schemas';

describe('API response normalization', () => {
  it('reads dashboard metrics from the real backend overview shape', () => {
    const overview = normalizeOverview({
      assets_total: 12,
      assets_verified: 9,
      scans_total: 40,
      scans_running: 1,
      scans_completed_30d: 11,
      vulnerabilities_open: 5,
      severity_counts: [
        { severity: 'CRITICAL', count: 1 },
        { severity: 'HIGH', count: 2 },
      ],
      reports_total: 3,
      generated_at: '2026-01-01T00:00:00Z',
    });
    expect(overview.securityScore).toBeNull();
    expect(overview.totalAssets).toBe(12);
    expect(overview.verifiedAssets).toBe(9);
    expect(overview.totalScans).toBe(40);
    expect(overview.runningScans).toBe(1);
    expect(overview.completedScans).toBe(11);
    expect(overview.totalFindings).toBe(5);
    expect(overview.severityCounts.HIGH).toBe(2);
    expect(overview.severityCounts.LOW).toBeNull();
    expect(overview.recentFindings).toEqual([]);
  });

  it('does not invent values when fields are absent', () => {
    const overview = normalizeOverview({});
    expect(overview.securityScore).toBeNull();
    expect(overview.totalAssets).toBeNull();
    expect(overview.recentFindings).toEqual([]);
    expect(overview.remediation.resolved).toBeNull();
  });

  it('reads trends from backend day/new_vulnerabilities/resolved_vulnerabilities', () => {
    expect(
      normalizeTrends({
        items: [
          {
            day: '2026-01-01',
            scans: 3,
            new_vulnerabilities: 7,
            resolved_vulnerabilities: 2,
          },
        ],
      })[0],
    ).toEqual({ date: '2026-01-01', scans: 3, findings: 7, resolved: 2 });
  });

  it('normalizes team, health, admin summary, and audit rows from backend fields', () => {
    const team = normalizeTeam({
      organization: { id: 'o1', name: 'Acme' },
      members: [{ user_id: 'u1', email: 'a@example.com', role: 'MEMBER', joined_at: '2026-01-01T00:00:00Z' }],
      invitations: [{ id: 'i1', email: 'b@example.com', role: 'VIEWER' }],
    });
    expect(team.members[0]?.email).toBe('a@example.com');
    expect(team.invitations[0]?.email).toBe('b@example.com');

    const health = normalizeSystemHealth({
      database: true,
      redis: true,
      migrations_current: true,
      celery_broker: false,
      environment: 'development',
    });
    expect(health.status).toBe('degraded');
    expect(health.components.map((item) => item.name)).toContain('Celery Broker');
    expect(health.components.find((item) => item.name === 'Celery Broker')?.status).toBe('error');

    expect(normalizeAdminSummary({ scope: 'platform', capabilities: ['users', 'audit-logs'] })).toEqual([
      { label: 'Scope', value: 'platform' },
      { label: 'Capabilities', value: 'users, audit-logs' },
    ]);

    const audits = normalizeAdminAudits({
      items: [
        {
          id: 'log-1',
          actor_id: 'u1',
          action: 'scan.started',
          target_type: 'scan',
          target_id: 's1',
          details: { actor_email: 'admin@example.com' },
          created_at: '2026-01-01T00:00:00Z',
        },
      ],
    });
    expect(audits[0]?.actor).toBe('admin@example.com');
    expect(audits[0]?.target).toBe('scan:s1');

    expect(normalizeIntegrations({ integrations: [{ name: 'email', status: 'not_configured' }] })[0]?.name).toBe('email');
  });

  it('normalizes both paginated and bare-array list responses with dictionary labels', () => {
    const envelope = parsePage(assetSchema, {
      items: [{ id: 'a1', type: 'domain', value: 'example.com', labels: { env: 'prod' } }],
      meta: { page: 2, page_size: 10, total: 11, has_next: false },
    });
    expect(envelope.meta.page).toBe(2);
    expect(envelope.items[0]?.labels).toEqual({ env: 'prod' });
    const bare = parsePage(assetSchema, [{ id: 'a2', type: 'ip', value: '192.0.2.1' }]);
    expect(bare.meta.total).toBe(1);
    const invalid = parsePage(z.object({ id: z.string().min(1) }), { unexpected: true });
    expect(invalid.items).toEqual([]);
  });
});
