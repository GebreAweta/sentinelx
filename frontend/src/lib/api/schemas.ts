import { z } from 'zod';

/** Responses are validated with Zod but remain open to additive backend fields. */
export const loose = <T extends z.ZodRawShape>(shape: T) => z.looseObject(shape);

export const paginationSchema = loose({
  page: z.number().int().optional(),
  page_size: z.number().int().optional(),
  total: z.number().int().optional(),
  has_next: z.boolean().optional(),
});

const dictionary = () => z.record(z.string(), z.unknown());

export const userSchema = loose({
  id: z.string().min(1),
  email: z.string().optional(),
  full_name: z.string().nullable().optional(),
  role: z.string().optional(),
  is_platform_admin: z.boolean().optional(),
  platform_admin: z.boolean().optional(),
  is_active: z.boolean().optional(),
  mfa_enabled: z.boolean().optional(),
  created_at: z.string().optional(),
  organizations: z.array(z.unknown()).optional(),
});
export type User = z.infer<typeof userSchema>;

/** Team members use `user_id`, not the session user's `id`. */
export const memberSchema = loose({
  user_id: z.string().min(1),
  email: z.string().optional(),
  full_name: z.string().optional(),
  role: z.string().optional(),
  is_active: z.boolean().optional(),
  joined_at: z.string().optional(),
});
export type Member = z.infer<typeof memberSchema>;

export const organizationSchema = loose({
  id: z.string().min(1),
  name: z.string().optional(),
  slug: z.string().optional(),
  plan: z.string().optional(),
  role: z.string().optional(),
  created_at: z.string().optional(),
  deleted_at: z.string().nullable().optional(),
  member_count: z.number().optional(),
});
export type Organization = z.infer<typeof organizationSchema>;

/** The backend stores labels as a dictionary; keep arrays for older fixtures. */
export const labelsSchema = z.union([dictionary(), z.array(z.string())]);

export const assetSchema = loose({
  id: z.string().min(1),
  organization_id: z.string().optional(),
  type: z.string().optional(),
  value: z.string().optional(),
  display_value: z.string().optional(),
  labels: labelsSchema.optional(),
  verification_status: z.string().optional(),
  status: z.string().optional(),
  verified: z.boolean().optional(),
  created_at: z.string().optional(),
  last_scan_at: z.string().nullable().optional(),
  risk_score: z.number().nullable().optional(),
});
export type Asset = z.infer<typeof assetSchema>;

export const verificationAttemptSchema = loose({
  id: z.string().optional(),
  asset_id: z.string().optional(),
  method: z.string().optional(),
  status: z.string().optional(),
  challenge_target: z.string().optional(),
  expires_at: z.string().optional(),
  verified_at: z.string().nullable().optional(),
  revoked_at: z.string().nullable().optional(),
  evidence: dictionary().optional(),
  created_at: z.string().optional(),
});

/** POST /assets/:id/verify is the only response that may carry the raw challenge value. */
export const verificationIssueSchema = verificationAttemptSchema.extend({
  challenge_token: z.string().optional(),
});
export type VerificationIssue = z.infer<typeof verificationIssueSchema>;

export const authorizationGrantSchema = loose({
  id: z.string().optional(),
  asset_id: z.string().optional(),
  scope: z.array(z.string()).optional(),
  issued_by: z.string().nullable().optional(),
  expires_at: z.string().optional(),
  revoked_at: z.string().nullable().optional(),
});

export const verificationSchema = loose({
  asset_id: z.string().optional(),
  status: z.string().optional(),
  latest_verification: verificationAttemptSchema.nullable().optional(),
  authorization_grant: authorizationGrantSchema.nullable().optional(),
  // Legacy flat fields remain accepted for older mocks and fixtures.
  verified: z.boolean().optional(),
  method: z.string().nullable().optional(),
  challenge: z.string().nullable().optional(),
  record_name: z.string().nullable().optional(),
  record_value: z.string().nullable().optional(),
  expires_at: z.string().nullable().optional(),
  verified_at: z.string().nullable().optional(),
});
export type Verification = z.infer<typeof verificationSchema>;

export const scanSchema = loose({
  id: z.string().min(1),
  organization_id: z.string().optional(),
  asset_id: z.string().optional(),
  asset_value: z.string().optional(),
  status: z.string().optional(),
  requested_modules: z.array(z.string()).optional(),
  modules: z.array(z.string()).optional(),
  scheduled_for: z.string().nullable().optional(),
  created_at: z.string().optional(),
  started_at: z.string().nullable().optional(),
  finished_at: z.string().nullable().optional(),
  cancelled_at: z.string().nullable().optional(),
  findings_count: z.number().optional(),
  progress: z.number().optional(),
});
export type Scan = z.infer<typeof scanSchema>;

export const scanResultSchema = loose({
  scan_id: z.string().optional(),
  status: z.string().optional(),
  results: z.array(loose({
    id: z.string().optional(),
    job_id: z.string().optional(),
    scan_id: z.string().optional(),
    module: z.string().optional(),
    result: z.unknown().optional(),
    created_at: z.string().optional(),
  })).optional(),
  // Legacy shapes are accepted so cached fixtures remain useful.
  module_results: z.array(z.unknown()).optional(),
  findings: z.array(z.unknown()).optional(),
  errors: z.array(z.unknown()).optional(),
  metrics: dictionary().optional(),
});
export type ScanResult = z.infer<typeof scanResultSchema>;

export const severitySchema = z.string().transform((value) => value.toUpperCase());

export const vulnerabilitySchema = loose({
  id: z.string().min(1),
  title: z.string().optional(),
  severity: severitySchema.optional(),
  status: z.string().optional(),
  asset_id: z.string().optional(),
  scan_id: z.string().nullable().optional(),
  description: z.string().optional(),
  recommendation: z.string().nullable().optional(),
  confidence: z.string().optional(),
  cvss: z.number().nullable().optional(),
  cwe: z.string().nullable().optional(),
  rule_id: z.string().optional(),
  evidence: z.unknown().optional(),
  created_at: z.string().optional(),
  first_seen: z.string().optional(),
  last_seen: z.string().optional(),
  updated_at: z.string().optional(),
});
export type Vulnerability = z.infer<typeof vulnerabilitySchema>;

export const reportSchema = loose({
  id: z.string().min(1),
  organization_id: z.string().optional(),
  report_type: z.string().optional(),
  status: z.string().optional(),
  scan_id: z.string().nullable().optional(),
  file_name: z.string().optional(),
  expires_at: z.string().nullable().optional(),
  error: z.string().nullable().optional(),
  created_at: z.string().optional(),
  // Legacy display-only fields.
  title: z.string().optional(),
  format: z.string().optional(),
  completed_at: z.string().nullable().optional(),
  download_url: z.string().nullable().optional(),
  size_bytes: z.number().nullable().optional(),
});
export type Report = z.infer<typeof reportSchema>;

export const monitoringRuleSchema = loose({
  id: z.string().min(1),
  organization_id: z.string().optional(),
  name: z.string().optional(),
  asset_id: z.string().optional(),
  cron: z.string().optional(),
  modules: z.array(z.string()).optional(),
  enabled: z.boolean().optional(),
  last_run_at: z.string().nullable().optional(),
  next_run_at: z.string().nullable().optional(),
  created_at: z.string().optional(),
  severity: z.string().optional(),
});
export type MonitoringRule = z.infer<typeof monitoringRuleSchema>;

export const invitationSchema = loose({
  id: z.string().optional(),
  email: z.string().optional(),
  role: z.string().optional(),
  token: z.string().nullable().optional(),
  expires_at: z.string().optional(),
  accepted_at: z.string().nullable().optional(),
  revoked_at: z.string().nullable().optional(),
  created_at: z.string().optional(),
  status: z.string().optional(),
});
export type Invitation = z.infer<typeof invitationSchema>;

export const auditLogSchema = loose({
  id: z.string().min(1),
  sequence: z.number().optional(),
  organization_id: z.string().nullable().optional(),
  actor_id: z.string().nullable().optional(),
  action: z.string().optional(),
  target_type: z.string().nullable().optional(),
  target_id: z.string().nullable().optional(),
  details: dictionary().optional(),
  created_at: z.string().optional(),
  hash: z.string().optional(),
  prev_hash: z.string().optional(),
  // Legacy display fields.
  actor: z.string().optional(),
  actor_email: z.string().optional(),
  target: z.string().nullable().optional(),
  ip_address: z.string().nullable().optional(),
});
export type AuditLog = z.infer<typeof auditLogSchema>;

export const integrationSchema = loose({
  id: z.string().optional(),
  name: z.string().optional(),
  provider: z.string().optional(),
  status: z.string().optional(),
  enabled: z.boolean().optional(),
  configured: z.boolean().optional(),
  description: z.string().nullable().optional(),
});
export type Integration = z.infer<typeof integrationSchema>;

export const billingSubscriptionSchema = loose({
  id: z.string().optional(),
  organization_id: z.string().optional(),
  plan_id: z.string().optional(),
  plan_code: z.string().optional(),
  status: z.string().optional(),
  period_start: z.string().optional(),
  period_end: z.string().nullable().optional(),
  limits: dictionary().optional(),
  // Legacy display fields.
  plan: z.string().optional(),
  seats: z.number().optional(),
  current_period_end: z.string().nullable().optional(),
  cancel_at_period_end: z.boolean().optional(),
});
export type BillingSubscription = z.infer<typeof billingSubscriptionSchema>;

export const billingUsageSchema = loose({
  organization_id: z.string().optional(),
  plan_code: z.string().optional(),
  period_start: z.string().optional(),
  period_end: z.string().nullable().optional(),
  items: z.array(loose({
    metric: z.string().optional(),
    quantity: z.number().optional(),
    limit: z.number().nullable().optional(),
  })).optional(),
  // Legacy display fields.
  assets: z.number().optional(),
  scans: z.number().optional(),
  scans_limit: z.number().nullable().optional(),
});
export type BillingUsage = z.infer<typeof billingUsageSchema>;

export const billingPlanSchema = loose({
  id: z.string().optional(),
  code: z.string().optional(),
  name: z.string().optional(),
  description: z.string().optional(),
  limits: dictionary().optional(),
  price_monthly_usd: z.number().optional(),
  is_active: z.boolean().optional(),
  // Legacy display fields.
  price_monthly: z.number().nullable().optional(),
  features: z.array(z.string()).optional(),
});
export type BillingPlan = z.infer<typeof billingPlanSchema>;

export const scanPolicySchema = loose({
  organization_id: z.string().optional(),
  allowed_modules: z.array(z.string()).optional(),
  max_scans_per_day: z.number().optional(),
  max_concurrent_scans: z.number().optional(),
  max_duration_seconds: z.number().optional(),
  limits: dictionary().optional(),
  updated_at: z.string().optional(),
});
export type ScanPolicy = z.infer<typeof scanPolicySchema>;

export const systemHealthSchema = loose({});
export const adminOverviewSchema = loose({});
export const dashboardOverviewSchema = loose({});
export const dashboardTrendsSchema = loose({});
export const organizationDetailsSchema = loose({
  id: z.string().min(1),
  name: z.string().optional(),
  slug: z.string().optional(),
  created_at: z.string().optional(),
  plan: z.string().optional(),
  role: z.string().optional(),
  member_count: z.number().optional(),
});
export const billingPlansResponseSchema = z.union([
  z.array(billingPlanSchema),
  loose({
    items: z.array(billingPlanSchema).optional(),
    plans: z.array(billingPlanSchema).optional(),
  }),
]);

export const messageSchema = loose({
  message: z.string().optional(),
  detail: z.string().optional(),
  status: z.string().optional(),
});

export function paginated<T extends z.ZodType>(item: T) {
  return z.union([
    loose({ items: z.array(item).optional(), meta: paginationSchema.optional() }),
    z.array(item),
  ]);
}

export type PaginatedEnvelope<T> = {
  items: T[];
  meta: { page: number; page_size: number; total: number; has_next: boolean };
};
