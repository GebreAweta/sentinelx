import Link from 'next/link';
import { Button } from '@/components/ui/button';
import { EmptyState } from '@/components/ui/states';

export default function NotFound() {
  return (
    <div className="flex min-h-screen items-center justify-center p-6">
      <EmptyState
        title="Page not found"
        description="The page you requested does not exist or is no longer available."
        action={<Button asChild><Link href="/dashboard">Go to dashboard</Link></Button>}
      />
    </div>
  );
}
