import { z } from 'zod';
import {
  assetSchema,
  auditLogSchema,
  integrationSchema,
  invitationSchema,
  memberSchema,
  scanSchema,
  vulnerabilitySchema,
  type AuditLog,
  type Integration,
  type Invitation,
  type Member,
  type Vulnerability,
} from './schemas';
import { humanize } from '@/lib/utils';

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function getPath(value: unknown, path: string): unknown {
  return path.split('.').reduce<unknown>(
    (current, key) => (isRecord(current) ? current[key] : undefined),
    value,
  );
}

export function readNumber(value: unknown, paths: string[]): number | null {
  for (const path of paths) {
    const candidate = getPath(value, path);
    if (typeof candidate === 'number' && Number.isFinite(candidate)) return candidate;
    if (typeof candidate === 'string' && candidate.trim() !== '' && Number.isFinite(Number(candidate))) {
      return Number(candidate);
    }
  }
  return null;
}

export function readString(value: unknown, paths: string[]): string | null {
  for (const path of paths) {
    const candidate = getPath(value, path);
    if (typeof candidate === 'string' && candidate.trim() !== '') return candidate;
  }
  return null;
}

export function readBoolean(value: unknown, paths: string[]): boolean | null {
  for (const path of paths) {
    const candidate = getPath(value, path);
    if (typeof candidate === 'boolean') return candidate;
  }
  return null;
}

export function readRecord(value: unknown, paths: string[]): Record<string, unknown> | null {
  for (const path of paths) {
    const candidate = getPath(value, path);
    if (isRecord(candidate)) return candidate;
  }
  return null;
}

export function readArray(value: unknown, paths: string[]): unknown[] {
  for (const path of paths) {
    const candidate = getPath(value, path);
    if (Array.isArray(candidate)) return candidate;
  }
  return [];
}

export function parseItems<T>(schema: z.ZodType<T>, value: unknown): T[] {
  if (!Array.isArray(value)) return [];
  return value.flatMap((item) => {
    const result = schema.safeParse(item);
    return result.success ? [result.data] : [];
  });
}

/** The backend returns severity counts as `[{ severity, count }]`. */
function severityCountsFrom(value: unknown): Record<string, unknown> | null {
  const paths = ['severity_counts', 'by_severity', 'findings.by_severity', 'vulnerabilities.by_severity'];
  const record = readRecord(value, paths);
  if (record) return record;
  const items = readArray(value, paths);
  if (items.length === 0) return null;
  const result: Record<string, unknown> = {};
  for (const item of items) {
    const severity = readString(item, ['severity', 'name', 'key'])?.toUpperCase();
    const count = readNumber(item, ['count', 'total', 'value']);
    if (severity && count !== null) result[severity] = count;
  }
  return result;
}

export interface SeverityCounts {
  CRITICAL: number | null;
  HIGH: number | null;
  MEDIUM: number | null;
  LOW: number | null;
  INFORMATIONAL: number | null;
}

export interface TopAsset {
  id: string;
  value: string;
  count: number | null;
  score: number | null;
}

export interface DashboardOverview {
  securityScore: number | null;
  totalAssets: number | null;
  verifiedAssets: number | null;
  totalScans: number | null;
  runningScans: number | null;
  completedScans: number | null;
  totalFindings: number | null;
  severityCounts: SeverityCounts;
  recentFindings: Vulnerability[];
  topAssets: TopAsset[];
  remediation: { resolved: number | null; total: number | null; rate: number | null };
}

export function normalizeOverview(raw: unknown): DashboardOverview {
  const severitySource = severityCountsFrom(raw);
  const severities: SeverityCounts = {
    CRITICAL: readNumber(severitySource, ['CRITICAL', 'critical']),
    HIGH: readNumber(severitySource, ['HIGH', 'high']),
    MEDIUM: readNumber(severitySource, ['MEDIUM', 'medium']),
    LOW: readNumber(severitySource, ['LOW', 'low']),
    INFORMATIONAL: readNumber(severitySource, ['INFORMATIONAL', 'informational', 'INFO', 'info']),
  };

  const topAssets = parseItems(assetSchema, readArray(raw, ['top_assets', 'assets.top'])).map((asset, index) => {
    const source = readArray(raw, ['top_assets', 'assets.top'])[index];
    return {
      id: asset.id,
      value: asset.value ?? humanize(asset.type ?? 'Asset'),
      count: readNumber(source, ['findings_count', 'vulnerabilities_count', 'count', 'findings']),
      score: readNumber(source, ['risk_score', 'score', 'security_score']),
    };
  });

  const remediationSource = readRecord(raw, ['remediation', 'remediation_progress']);
  return {
    securityScore: readNumber(raw, ['security_score', 'securityScore', 'score']),
    totalAssets: readNumber(raw, ['assets_total', 'total_assets', 'assets.total', 'assets_count']),
    verifiedAssets: readNumber(raw, ['assets_verified', 'verified_assets', 'assets.verified']),
    totalScans: readNumber(raw, ['scans_total', 'total_scans', 'scans.total']),
    runningScans: readNumber(raw, ['scans_running', 'running_scans', 'scans.running']),
    completedScans: readNumber(raw, ['scans_completed_30d', 'completed_scans', 'scans.completed']),
    totalFindings: readNumber(raw, [
      'vulnerabilities_open',
      'total_vulnerabilities',
      'total_findings',
      'findings.total',
    ]),
    severityCounts: severities,
    recentFindings: parseItems(
      vulnerabilitySchema,
      readArray(raw, ['recent_findings', 'recent_vulnerabilities', 'findings.recent', 'vulnerabilities.recent']),
    ),
    topAssets,
    remediation: {
      resolved: readNumber(remediationSource, ['resolved', 'resolved_count', 'fixed']),
      total: readNumber(remediationSource, ['total', 'total_findings', 'total_count']),
      rate: readNumber(remediationSource, ['rate', 'percentage', 'progress', 'completion_rate']),
    },
  };
}

export interface TrendPoint {
  date: string;
  scans: number | null;
  findings: number | null;
  resolved: number | null;
}

export function normalizeTrends(raw: unknown): TrendPoint[] {
  const items = readArray(raw, ['items', 'trends', 'data.trends', 'data', 'points']);
  const source = Array.isArray(raw) ? raw : items;
  return source.flatMap((item) => {
    const date = readString(item, ['date', 'day', 'timestamp', 'bucket', 'period']);
    if (!date) return [];
    return [
      {
        date,
        scans: readNumber(item, ['scans', 'scan_count', 'total_scans']),
        findings: readNumber(item, [
          'new_vulnerabilities',
          'findings',
          'finding_count',
          'vulnerabilities',
          'vulnerability_count',
        ]),
        resolved: readNumber(item, ['resolved_vulnerabilities', 'resolved', 'remediated', 'resolved_count']),
      },
    ];
  });
}

export interface TeamData {
  organization: { id: string; name: string; plan: string | null } | null;
  members: Member[];
  invitations: Invitation[];
}

export function normalizeTeam(raw: unknown): TeamData {
  const org = readRecord(raw, ['organization', 'data']);
  const source = org ?? (isRecord(raw) ? raw : null);
  const id = readString(source, ['id']) ?? '';
  return {
    organization: id
      ? {
          id,
          name: readString(source, ['name']) ?? 'Organization',
          plan: readString(source, ['plan']),
        }
      : null,
    members: parseItems(memberSchema, readArray(raw, ['members', 'organization.members', 'data.members', 'users'])),
    invitations: parseItems(
      invitationSchema,
      readArray(raw, ['invitations', 'organization.invitations', 'data.invitations']),
    ),
  };
}

export interface HealthComponent {
  name: string;
  status: string;
  detail: string | null;
  latencyMs: number | null;
}

export interface SystemHealthData {
  status: string | null;
  components: HealthComponent[];
}

export function normalizeSystemHealth(raw: unknown): SystemHealthData {
  const components = readArray(raw, ['components', 'checks', 'services', 'dependencies']);
  if (components.length > 0) {
    return {
      status: readString(raw, ['status', 'overall', 'state']),
      components: components.map((component, index) => ({
        name:
          readString(component, ['name', 'service', 'component']) ??
          (isRecord(component) ? Object.keys(component)[index] : undefined) ??
          `Component ${index + 1}`,
        status: readString(component, ['status', 'state']) ?? 'unknown',
        detail: readString(component, ['message', 'detail', 'error']),
        latencyMs: readNumber(component, ['latency_ms', 'latencyMs', 'response_time_ms']),
      })),
    };
  }

  // The admin endpoint reports boolean dependency flags rather than a list.
  const source = isRecord(raw) ? raw : null;
  if (!source) return { status: null, components: [] };
  const flags = ['database', 'redis', 'migrations_current', 'celery_broker'] as const;
  const items: HealthComponent[] = flags.map((key) => ({
    name: humanize(key),
    status: source[key] === true ? 'ok' : 'error',
    detail: null,
    latencyMs: null,
  }));
  if (typeof source.environment === 'string') {
    items.push({ name: 'Environment', status: source.environment, detail: null, latencyMs: null });
  }
  return {
    status: flags.every((key) => source[key] === true) ? 'healthy' : 'degraded',
    components: items,
  };
}

export interface AdminSummaryItem {
  label: string;
  value: string | number | boolean | null;
}

export function normalizeAdminSummary(raw: unknown): AdminSummaryItem[] {
  const source = readRecord(raw, ['data', 'overview', 'stats', 'summary']) ?? (isRecord(raw) ? raw : null);
  if (!source) return [];
  return Object.entries(source).flatMap(([key, value]) => {
    if (Array.isArray(value)) {
      return [{ label: humanize(key), value: value.map(String).join(', ') }];
    }
    if (typeof value === 'object' && value !== null) return [];
    if (typeof value === 'number' || typeof value === 'string' || typeof value === 'boolean') {
      return [{ label: humanize(key), value }];
    }
    return [];
  });
}

export function normalizeAdminAudits(raw: unknown): AuditLog[] {
  return parseItems(auditLogSchema, readArray(raw, ['items', 'audit_logs', 'events', 'data'])).map((item) => {
    const derivedTarget = [item.target_type, item.target_id].filter(Boolean).join(':');
    return {
      ...item,
      actor:
        item.actor ??
        readString(item.details, ['actor_email', 'email', 'actor']) ??
        item.actor_id ??
        'System',
      target: item.target ?? (derivedTarget || null),
    };
  });
}

export function normalizeIntegrations(raw: unknown): Integration[] {
  return parseItems(integrationSchema, readArray(raw, ['items', 'integrations', 'providers', 'data']));
}

export function normalizeRecentScans(raw: unknown) {
  return parseItems(scanSchema, readArray(raw, ['items', 'scans', 'data']));
}
