import { z } from 'zod';
import { SCAN_MODULES, SEVERITIES, VULNERABILITY_STATUSES } from '@/lib/constants';

const email = z.string().trim().min(1, 'Email is required').email('Enter a valid email address');
/** Mirrors the backend password policy so users see errors before the request. */
const password = z
  .string()
  .min(12, 'Password must be at least 12 characters')
  .regex(/[a-z]/, 'Password must include a lowercase letter')
  .regex(/[A-Z]/, 'Password must include an uppercase letter')
  .regex(/\d/, 'Password must include a digit');

export const loginSchema = z.object({
  email,
  password: z.string().min(1, 'Password is required'),
  mfa_code: z.string().trim().optional(),
});
export type LoginValues = z.infer<typeof loginSchema>;

export const registerSchema = z
  .object({
    email,
    password,
    confirmPassword: z.string().min(1, 'Confirm your password'),
    full_name: z.string().trim().min(1, 'Enter your full name').max(200),
    organization_name: z.string().trim().min(1, 'Enter an organization name').max(200),
  })
  .refine((values) => values.password === values.confirmPassword, {
    message: 'Passwords do not match',
    path: ['confirmPassword'],
  });
export type RegisterValues = z.infer<typeof registerSchema>;

export const forgotPasswordSchema = z.object({ email });
export type ForgotPasswordValues = z.infer<typeof forgotPasswordSchema>;

export const resetPasswordSchema = z
  .object({
    token: z.string().trim().min(20, 'Enter the complete reset token').max(200),
    password,
    confirmPassword: z.string().min(1, 'Confirm your password'),
  })
  .refine((values) => values.password === values.confirmPassword, {
    message: 'Passwords do not match',
    path: ['confirmPassword'],
  });
export type ResetPasswordValues = z.infer<typeof resetPasswordSchema>;

/** The backend only accepts domains and IPs; `url` would be rejected with 422. */
export const assetSchema = z.object({
  type: z.enum(['domain', 'ip']),
  value: z.string().trim().min(1, 'Enter a domain or IP address').max(435),
  labels: z.string().optional(),
});
export type AssetValues = z.infer<typeof assetSchema>;

/** Backend labels are `dict[str, str]`; the comma-separated field supplies keys. */
export function parseLabels(value: string | undefined): Record<string, string> {
  if (!value) return {};
  const labels: Record<string, string> = {};
  for (const entry of value.split(',')) {
    const [rawKey, ...rest] = entry.split('=');
    const key = (rawKey ?? '').trim();
    if (!key) continue;
    labels[key.slice(0, 64)] = rest.join('=').trim().slice(0, 256);
    if (Object.keys(labels).length >= 50) break;
  }
  return labels;
}

export const scanSchema = z.object({
  asset_id: z.string().min(1, 'Select an asset'),
  modules: z.array(z.enum(SCAN_MODULES)).min(1, 'Select at least one module'),
  scheduled_for: z.string().optional(),
});
export type ScanValues = z.infer<typeof scanSchema>;

export const verifyAssetSchema = z.object({
  method: z.enum(['dns_txt', 'http_well_known', 'manual_ip']),
  target: z.string().trim().max(435).optional(),
});
export type VerifyAssetValues = z.infer<typeof verifyAssetSchema>;

export const vulnerabilityUpdateSchema = z.object({
  status: z.enum(VULNERABILITY_STATUSES),
  note: z.string().trim().max(2000).optional(),
});
export type VulnerabilityUpdateValues = z.infer<typeof vulnerabilityUpdateSchema>;

export const reportSchema = z.object({
  title: z.string().trim().min(2, 'Enter a report title').max(200),
  format: z.enum(['pdf', 'json', 'csv']),
  scan_id: z.string().optional(),
});
export type ReportValues = z.infer<typeof reportSchema>;

export const monitoringRuleSchema = z.object({
  name: z.string().trim().min(1, 'Enter a rule name').max(160),
  asset_id: z.string().min(1, 'Select an asset'),
  cron: z.string().trim().min(5, 'Enter a 5-field cron expression').max(64),
  modules: z.array(z.enum(SCAN_MODULES)).min(1, 'Select at least one module'),
  enabled: z.boolean(),
});
export type MonitoringRuleValues = z.infer<typeof monitoringRuleSchema>;

export const scanPolicySchema = z.object({
  max_scans_per_day: z.number().int().min(1).max(1000),
  max_concurrent_scans: z.number().int().min(1).max(100),
  max_duration_seconds: z.number().int().min(60).max(86400),
});
export type ScanPolicyValues = z.infer<typeof scanPolicySchema>;

export const invitationSchema = z.object({
  email,
  role: z.enum(['OWNER', 'ADMIN', 'MEMBER', 'VIEWER']),
});
export type InvitationValues = z.infer<typeof invitationSchema>;

export const organizationSchema = z.object({
  name: z.string().trim().min(1, 'Enter an organization name').max(200),
});
export type OrganizationValues = z.infer<typeof organizationSchema>;

export const mfaActivateSchema = z.object({
  code: z.string().trim().regex(/^\d{6}$/, 'Enter the 6-digit code'),
});
export type MfaActivateValues = z.infer<typeof mfaActivateSchema>;

export const mfaDisableSchema = z.object({
  password: z.string().min(1, 'Password is required'),
  code: z.string().trim().regex(/^\d{6}$/, 'Enter the 6-digit code'),
});
export type MfaDisableValues = z.infer<typeof mfaDisableSchema>;

export const severitySchema = z.enum(SEVERITIES);
