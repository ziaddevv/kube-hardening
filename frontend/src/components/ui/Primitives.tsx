import React from 'react';
import { AlertTriangle, Info, RefreshCw, ShieldAlert } from 'lucide-react';
import { cn } from '../../utils/cn';

export type BadgeTone = 'neutral' | 'emerald' | 'amber' | 'rose' | 'sky' | 'violet';

const toneClasses: Record<BadgeTone, string> = {
  neutral: 'bg-surface-subtle text-fg-muted border-border',
  emerald: 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 border-emerald-500/30',
  amber: 'bg-amber-500/10 text-amber-700 dark:text-amber-300 border-amber-500/30',
  rose: 'bg-rose-500/10 text-rose-700 dark:text-rose-300 border-rose-500/30',
  sky: 'bg-sky-500/10 text-sky-700 dark:text-sky-300 border-sky-500/30',
  violet: 'bg-violet-500/10 text-violet-700 dark:text-violet-300 border-violet-500/30',
};

export const Badge: React.FC<{
  tone?: BadgeTone;
  className?: string;
  children: React.ReactNode;
  title?: string;
}> = ({ tone = 'neutral', className, children, title }) => (
  <span
    title={title}
    className={cn(
      'inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[11px] font-medium leading-tight whitespace-nowrap',
      toneClasses[tone],
      className,
    )}
  >
    {children}
  </span>
);

export const Card: React.FC<{
  className?: string;
  children: React.ReactNode;
}> = ({ className, children }) => (
  <div className={cn('rounded-md border border-border bg-surface-elevated', className)}>{children}</div>
);

export const Button: React.FC<
  React.ButtonHTMLAttributes<HTMLButtonElement> & {
    variant?: 'primary' | 'secondary' | 'ghost';
    size?: 'sm' | 'md';
  }
> = ({ variant = 'secondary', size = 'sm', className, ...props }) => (
  <button
    type="button"
    {...props}
    className={cn(
      'inline-flex items-center justify-center gap-1.5 rounded border font-medium transition-colors disabled:opacity-45 disabled:cursor-not-allowed focus:outline-none focus:ring-2 focus:ring-accent/40',
      size === 'sm' ? 'h-7 px-2.5 text-xs' : 'h-8 px-3 text-xs',
      variant === 'primary' && 'border-accent bg-accent text-accent-fg hover:bg-accent/90',
      variant === 'secondary' && 'border-border bg-surface-elevated text-fg hover:bg-surface-subtle',
      variant === 'ghost' && 'border-transparent bg-transparent text-fg-muted hover:bg-surface-subtle hover:text-fg',
      className,
    )}
  />
);

export const NoticeBanner: React.FC<{
  tone?: 'info' | 'warning' | 'error';
  title?: string;
  children: React.ReactNode;
  className?: string;
  action?: React.ReactNode;
}> = ({ tone = 'info', title, children, className, action }) => {
  const Icon = tone === 'error' ? ShieldAlert : tone === 'warning' ? AlertTriangle : Info;
  const styles =
    tone === 'error'
      ? 'border-rose-500/35 bg-rose-500/10 text-rose-800 dark:text-rose-200'
      : tone === 'warning'
        ? 'border-amber-500/35 bg-amber-500/10 text-amber-800 dark:text-amber-200'
        : 'border-sky-500/30 bg-sky-500/10 text-sky-900 dark:text-sky-200';

  return (
    <div role="status" className={cn('flex items-start gap-2.5 rounded-md border px-3 py-2 text-xs', styles, className)}>
      <Icon className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
      <div className="min-w-0 flex-1 space-y-0.5">
        {title && <div className="font-semibold">{title}</div>}
        <div className="leading-relaxed opacity-95">{children}</div>
      </div>
      {action && <div className="shrink-0">{action}</div>}
    </div>
  );
};

export const LoadingState: React.FC<{ label?: string; className?: string }> = ({
  label = 'Loading telemetry from backend API…',
  className,
}) => (
  <div className={cn('flex items-center justify-center gap-2 py-12 text-xs text-fg-muted', className)}>
    <RefreshCw className="h-4 w-4 animate-spin text-accent" aria-hidden="true" />
    <span>{label}</span>
  </div>
);

export const ErrorState: React.FC<{
  title?: string;
  message: string;
  onRetry?: () => void;
}> = ({ title = 'Unable to load data', message, onRetry }) => (
  <NoticeBanner
    tone="error"
    title={title}
    action={
      onRetry ? (
        <Button variant="secondary" onClick={onRetry}>
          <RefreshCw className="h-3.5 w-3.5" />
          Retry
        </Button>
      ) : undefined
    }
  >
    {message}
  </NoticeBanner>
);

export const EmptyState: React.FC<{
  title: string;
  description: string;
  action?: React.ReactNode;
}> = ({ title, description, action }) => (
  <div className="flex flex-col items-center justify-center rounded-md border border-dashed border-border bg-surface-subtle/40 px-6 py-10 text-center">
    <div className="text-sm font-semibold text-fg">{title}</div>
    <p className="mt-1 max-w-md text-xs text-fg-muted">{description}</p>
    {action && <div className="mt-3">{action}</div>}
  </div>
);

export const KeyValueGrid: React.FC<{
  items: Array<{ label: string; value: React.ReactNode; mono?: boolean }>;
  columns?: 1 | 2;
}> = ({ items, columns = 2 }) => (
  <dl className={cn('grid gap-x-4 gap-y-2 text-xs', columns === 2 ? 'grid-cols-2' : 'grid-cols-1')}>
    {items.map((item) => (
      <div key={item.label} className="min-w-0">
        <dt className="text-[11px] font-medium text-fg-muted">{item.label}</dt>
        <dd className={cn('mt-0.5 truncate text-fg', item.mono && 'font-mono text-[11px]')}>{item.value}</dd>
      </div>
    ))}
  </dl>
);
