'use client';

import { useQuery, useQueryClient } from '@tanstack/react-query';
import { usePathname, useRouter } from 'next/navigation';
import { createContext, useContext, useEffect, useMemo, useState, type ReactNode } from 'react';
import { toast } from 'sonner';
import { apiFetch } from '@/lib/api/client';
import { endpoints } from '@/lib/api/endpoints';
import { queryKeys } from '@/lib/api/hooks';
import { userSchema, type User } from '@/lib/api/schemas';

interface AuthContextValue {
  user: User | null;
  isLoading: boolean;
  refresh: () => Promise<void>;
  logout: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const router = useRouter();
  const pathname = usePathname();
  const queryClient = useQueryClient();
  const [unauthorizedAt, setUnauthorizedAt] = useState<number | null>(null);

  const session = useQuery({
    queryKey: queryKeys.session(),
    queryFn: async ({ signal }) => {
      try {
        return await apiFetch(endpoints.me, { schema: userSchema, signal });
      } catch {
        // Identity may be exposed under a different path by the backend; the
        // BFF still enforces the authenticated cookie boundary.
        return null;
      }
    },
    retry: false,
    staleTime: 60_000,
  });

  useEffect(() => {
    const handler = () => {
      setUnauthorizedAt(Date.now());
      toast.error('Your session expired. Please sign in again.');
    };
    window.addEventListener('sentinelx:unauthorized', handler);
    return () => window.removeEventListener('sentinelx:unauthorized', handler);
  }, []);

  useEffect(() => {
    if (!unauthorizedAt || pathname === '/login') return;
    const next = encodeURIComponent(`${pathname}${window.location.search}`);
    router.replace(`/login?next=${next}`);
  }, [unauthorizedAt, pathname, router]);

  const value = useMemo<AuthContextValue>(
    () => ({
      user: session.data ?? null,
      isLoading: session.isPending,
      refresh: async () => {
        await queryClient.invalidateQueries({ queryKey: queryKeys.session() });
      },
      logout: async () => {
        await fetch(endpoints.logout, {
          method: 'POST',
          credentials: 'same-origin',
          headers: { 'Content-Type': 'application/json' },
          body: '{}',
        }).catch(() => undefined);
        queryClient.clear();
        router.replace('/login');
        router.refresh();
      },
    }),
    [session.data, session.isPending, queryClient, router],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const value = useContext(AuthContext);
  if (!value) throw new Error('useAuth must be used inside AuthProvider');
  return value;
}
