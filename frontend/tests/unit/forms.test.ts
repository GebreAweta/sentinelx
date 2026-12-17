import { describe, expect, it } from 'vitest';
import {
  assetSchema,
  loginSchema,
  monitoringRuleSchema,
  parseLabels,
  registerSchema,
  reportSchema,
  scanPolicySchema,
  scanSchema,
  vulnerabilityUpdateSchema,
} from '@/lib/forms';

describe('form validation', () => {
  it('requires credentials and a valid email', () => {
    expect(loginSchema.safeParse({ email: 'not-an-email', password: 'x' }).success).toBe(false);
    expect(loginSchema.safeParse({ email: 'user@example.com', password: 'secret' }).success).toBe(true);
  });

  it('enforces password confirmation and backend password strength', () => {
    const base = {
      email: 'user@example.com',
      full_name: 'Alex Morgan',
      organization_name: 'Acme',
      password: 'CorrectHorse9',
    };
    expect(registerSchema.safeParse({ ...base, confirmPassword: 'different-value-x' }).success).toBe(false);
    expect(registerSchema.safeParse({ ...base, confirmPassword: base.password }).success).toBe(true);
    expect(registerSchema.safeParse({ ...base, password: 'short', confirmPassword: 'short' }).success).toBe(false);
    expect(
      registerSchema.safeParse({ ...base, password: 'lowercaseonly', confirmPassword: 'lowercaseonly' }).success,
    ).toBe(false);
  });

  it('validates backend-supported target types, modules, and statuses', () => {
    expect(assetSchema.safeParse({ type: 'domain', value: 'example.com' }).success).toBe(true);
    expect(assetSchema.safeParse({ type: 'ip', value: '192.0.2.10' }).success).toBe(true);
    expect(assetSchema.safeParse({ type: 'url', value: 'https://example.com' }).success).toBe(false);
    expect(scanSchema.safeParse({ asset_id: 'a1', modules: [] }).success).toBe(false);
    expect(scanSchema.safeParse({ asset_id: 'a1', modules: ['dns'] }).success).toBe(true);
    expect(vulnerabilityUpdateSchema.safeParse({ status: 'RESOLVED' }).success).toBe(true);
    expect(vulnerabilityUpdateSchema.safeParse({ status: 'DELETED' }).success).toBe(false);
  });

  it('parses labels into the backend dictionary shape', () => {
    expect(parseLabels(' production, external ')).toEqual({ production: '', external: '' });
    expect(parseLabels('env=prod, owner=security')).toEqual({ env: 'prod', owner: 'security' });
    expect(parseLabels(undefined)).toEqual({});
  });

  it('matches report, monitoring, and policy payloads to backend schemas', () => {
    expect(reportSchema.safeParse({ title: 'Monthly report', format: 'pdf' }).success).toBe(true);
    expect(reportSchema.safeParse({ title: 'x', format: 'doc' }).success).toBe(false);
    expect(
      monitoringRuleSchema.safeParse({
        name: 'Weekly scan',
        asset_id: 'a1',
        cron: '0 2 * * *',
        modules: ['dns', 'tls'],
        enabled: true,
      }).success,
    ).toBe(true);
    expect(monitoringRuleSchema.safeParse({ name: 'Rule', asset_id: 'a1', enabled: true }).success).toBe(false);
    expect(scanPolicySchema.safeParse({ max_scans_per_day: 10, max_concurrent_scans: 2, max_duration_seconds: 900 }).success).toBe(true);
    expect(scanPolicySchema.safeParse({ max_scans_per_day: 0, max_concurrent_scans: 2, max_duration_seconds: 900 }).success).toBe(false);
  });
});
