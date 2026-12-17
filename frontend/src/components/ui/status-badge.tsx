import { Badge, type BadgeProps } from '@/components/ui/badge';
import type { Severity } from '@/lib/constants';
import { humanize } from '@/lib/utils';

const severityTones: Record<string, BadgeProps['variant']> = {
  CRITICAL: 'danger',
  HIGH: 'danger',
  MEDIUM: 'warning',
  LOW: 'info',
  INFORMATIONAL: 'neutral',
};

const statusTones: Record<string, BadgeProps['variant']> = {
  COMPLETED: 'success',
  VERIFIED: 'success',
  ACTIVE: 'success',
  RESOLVED: 'success',
  CONFIRMED: 'success',
  HEALTHY: 'success',
  NEW: 'info',
  PENDING: 'warning',
  QUEUED: 'warning',
  RUNNING: 'info',
  IN_PROGRESS: 'info',
  ACKNOWLEDGED: 'warning',
  PROCESSING: 'warning',
  CANCELLED: 'neutral',
  FAILED: 'danger',
  ERROR: 'danger',
  REOPENED: 'danger',
  REVOKED: 'danger',
  FALSE_POSITIVE: 'neutral',
  NOT_CONFIGURED: 'neutral',
  DISABLED: 'neutral',
};

export function SeverityBadge({ severity }: { severity: string | Severity | undefined }) {
  const value = severity?.toUpperCase() ?? 'UNKNOWN';
  return <Badge variant={severityTones[value] ?? 'neutral'}>{humanize(value)}</Badge>;
}

export function StatusBadge({ status }: { status: string | null | undefined }) {
  const value = status?.toUpperCase() ?? 'UNKNOWN';
  return <Badge variant={statusTones[value] ?? 'neutral'}>{humanize(value)}</Badge>;
}
