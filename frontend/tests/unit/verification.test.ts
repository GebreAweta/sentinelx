import { describe, expect, it } from 'vitest';
import { verificationIssueSchema } from '@/lib/api/schemas';

const issued = {
  id: '30000000-0000-4000-8000-000000000001',
  asset_id: '10000000-0000-4000-8000-000000000001',
  method: 'dns_txt',
  status: 'pending',
  challenge_target: 'sentinelx-verify.example.com',
  challenge_token: 'sentinelx-verify-abc123',
  expires_at: '2026-01-01T00:10:00Z',
  evidence: {},
  created_at: '2026-01-01T00:00:00Z',
};

describe('verification issuance contract', () => {
  it('reads the one-time challenge value from an issuance response', () => {
    expect(verificationIssueSchema.parse(issued).challenge_token).toBe('sentinelx-verify-abc123');
  });

  it('accepts a recheck response that does not repeat the token', () => {
    const recheck: Record<string, unknown> = { ...issued };
    delete recheck.challenge_token;
    expect(verificationIssueSchema.parse(recheck).challenge_token).toBeUndefined();
  });
});
