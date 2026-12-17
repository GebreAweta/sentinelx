import type { LucideIcon } from 'lucide-react';
import {
  Activity,
  BarChart3,
  Bug,
  CreditCard,
  FileText,
  Gauge,
  LayoutDashboard,
  PlugZap,
  ScanLine,
  ServerCog,
  Settings,
  ShieldCheck,
  Users,
} from 'lucide-react';

export const COOKIE_NAMES = {
  access: 'sid',
  refresh: 'refresh',
  csrf: 'csrf',
} as const;

export const AUTH_ROUTES = {
  login: '/login',
  register: '/register',
  forgotPassword: '/forgot-password',
} as const;

export interface NavItem {
  href: string;
  label: string;
  icon: LucideIcon;
}

export const APP_NAV: NavItem[] = [
  { href: '/dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { href: '/assets', label: 'Assets', icon: ServerCog },
  { href: '/scans', label: 'Scans', icon: ScanLine },
  { href: '/vulnerabilities', label: 'Vulnerabilities', icon: Bug },
  { href: '/reports', label: 'Reports', icon: FileText },
  { href: '/monitoring', label: 'Monitoring', icon: Activity },
  { href: '/integrations', label: 'Integrations', icon: PlugZap },
  { href: '/team', label: 'Team', icon: Users },
  { href: '/billing', label: 'Billing', icon: CreditCard },
];

export const SETTINGS_NAV: NavItem[] = [
  { href: '/settings', label: 'General', icon: Settings },
  { href: '/settings/security', label: 'Security', icon: ShieldCheck },
];

export const ADMIN_NAV: NavItem[] = [
  { href: '/admin', label: 'Overview', icon: Gauge },
  { href: '/admin/users', label: 'Users', icon: Users },
  { href: '/admin/organizations', label: 'Organizations', icon: ServerCog },
  { href: '/admin/scans', label: 'Scans', icon: ScanLine },
  { href: '/admin/audit-logs', label: 'Audit logs', icon: FileText },
  { href: '/admin/system-health', label: 'System health', icon: BarChart3 },
];

export const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL'] as const;
export type Severity = (typeof SEVERITIES)[number];

export const VULNERABILITY_STATUSES = [
  'NEW',
  'CONFIRMED',
  'ACKNOWLEDGED',
  'IN_PROGRESS',
  'RESOLVED',
  'REOPENED',
  'FALSE_POSITIVE',
] as const;

export const SCAN_MODULES = ['dns', 'tls', 'http', 'network', 'web', 'tech'] as const;
