import type { User } from '@/lib/api/schemas';

/**
 * Platform administration is an explicit backend flag. An organization-level
 * `ADMIN` role does not grant access to `/admin`.
 */
export function isAdminUser(user: User | null | undefined): boolean {
  if (!user) return false;
  return user.is_platform_admin === true || user.platform_admin === true;
}
