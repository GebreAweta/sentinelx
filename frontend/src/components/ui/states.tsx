import type { ReactNode } from 'react';
import { AlertTriangle, Inbox, RotateCw } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';

export function EmptyState({
  title = 'Nothing here yet',
  description = 'Data will appear here once it is available.',
  action,
}: {
  title?: string;
  description?: string;
  action?: ReactNode;
}) {
  return (
    <Card className="flex flex-col items-center justify-center gap-3 px-6 py-14 text-center">
      <div className="rounded-full border border-line bg-white/5 p-4">
        <Inbox className="size-6 text-cyan-300" aria-hidden="true" />
      </div>
      <h3 className="text-base font-semibold text-white">{title}</h3>
      <p className="max-w-md text-sm text-muted-ink">{description}</p>
      {action}
    </Card>
  );
}

export function ErrorState({
  message,
  onRetry,
  title = 'Unable to load data',
}: {
  message: string;
  onRetry?: () => void;
  title?: string;
}) {
  return (
    <Card role="alert" className="flex flex-col items-center justify-center gap-3 px-6 py-14 text-center">
      <div className="rounded-full border border-rose-500/30 bg-rose-500/10 p-4">
        <AlertTriangle className="size-6 text-rose-300" aria-hidden="true" />
      </div>
      <h3 className="text-base font-semibold text-white">{title}</h3>
      <p className="max-w-md text-sm text-muted-ink">{message}</p>
      {onRetry ? (
        <Button variant="outline" size="sm" onClick={onRetry}>
          <RotateCw className="size-4" aria-hidden="true" /> Try again
        </Button>
      ) : null}
    </Card>
  );
}
