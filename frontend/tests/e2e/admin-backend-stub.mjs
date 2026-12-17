import http from 'node:http';

const port = Number(process.env.ADMIN_STUB_PORT ?? 3101);

const users = {
  'fixture-access-token': {
    id: '00000000-0000-4000-8000-000000000001',
    email: 'analyst@example.com',
    full_name: 'Fixture Analyst',
    role: 'MEMBER',
    mfa_enabled: false,
  },
  'org-admin-access-token': {
    id: '00000000-0000-4000-8000-000000000003',
    email: 'org-admin@example.com',
    full_name: 'Fixture Org Admin',
    role: 'ADMIN',
    is_platform_admin: false,
    mfa_enabled: false,
  },
  'admin-access-token': {
    id: '00000000-0000-4000-8000-000000000002',
    email: 'admin@example.com',
    full_name: 'Fixture Admin',
    role: 'PLATFORM_ADMIN',
    is_platform_admin: true,
    mfa_enabled: false,
  },
};

function send(res, status, body) {
  res.writeHead(status, {
    'content-type': 'application/json',
    'cache-control': 'no-store',
  });
  res.end(JSON.stringify(body));
}

http
  .createServer((req, res) => {
    const url = new URL(req.url ?? '/', `http://127.0.0.1:${port}`);
    if (url.pathname === '/health') {
      send(res, 200, { status: 'ok' });
      return;
    }
    const cookie = req.headers.cookie ?? '';
    const sid = /(?:^|;\s*)sid=([^;]*)/.exec(cookie)?.[1] ?? '';
    const user = users[sid];
    if (url.pathname === '/api/v1/auth/me') {
      if (!user) {
        send(res, 401, { error: { code: 'UNAUTHENTICATED', message: 'Sign in required' } });
        return;
      }
      send(res, 200, { data: user });
      return;
    }
    if (url.pathname === '/api/v1/admin') {
      if (!user?.is_platform_admin) {
        send(res, 403, { error: { code: 'FORBIDDEN', message: 'Platform admin required' } });
        return;
      }
      send(res, 200, {
        data: {
          scope: 'platform',
          role: 'PLATFORM_ADMIN',
          capabilities: ['users', 'organizations', 'scans', 'audit-logs', 'system-health'],
        },
      });
      return;
    }
    if (url.pathname === '/api/v1/dashboard/overview') {
      if (!user) {
        send(res, 401, { error: { code: 'UNAUTHENTICATED', message: 'Sign in required' } });
        return;
      }
      send(res, 200, {
        data: {
          assets_total: 0,
          assets_verified: 0,
          scans_total: 0,
          scans_running: 0,
          scans_completed_30d: 0,
          vulnerabilities_open: 0,
          severity_counts: [],
          reports_total: 0,
          generated_at: '2026-01-01T00:00:00Z',
        },
      });
      return;
    }
    send(res, 404, { error: { code: 'NOT_FOUND', message: 'Unknown stub route' } });
  })
  .listen(port, '127.0.0.1', () => {
    console.log(`admin backend stub listening on http://127.0.0.1:${port}`);
  });
