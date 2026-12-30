import { RefreshCw } from 'lucide-react'
import { cn } from '../../lib/cn'
import type { BackendConnectionState } from '../../types/security'

interface ConnectionStatusProps {
  state: BackendConnectionState
  version?: string
  onRefresh?: () => void
  compact?: boolean
}

const STATE_CONFIG: Record<
  BackendConnectionState,
  { label: string; classes: string; dot: string }
> = {
  connected: {
    label: 'Connected',
    classes: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300',
    dot: 'bg-emerald-400',
  },
  checking: {
    label: 'Checking',
    classes: 'border-amber-500/30 bg-amber-500/10 text-amber-300',
    dot: 'bg-amber-400 animate-pulse',
  },
  disconnected: {
    label: 'Disconnected',
    classes: 'border-red-500/30 bg-red-500/10 text-red-300',
    dot: 'bg-red-400',
  },
}

export function ConnectionStatus({
  state,
  version,
  onRefresh,
  compact = false,
}: ConnectionStatusProps) {
  const cfg = STATE_CONFIG[state]
  return (
    <div
      className={cn(
        'inline-flex items-center gap-2 rounded-full border px-2.5 py-1 text-xs font-medium',
        cfg.classes,
      )}
      role="status"
      aria-live="polite"
      title={
        version
          ? `Backend API (/api/v1/health): ${cfg.label} · v${version}`
          : `Backend API (/api/v1/health): ${cfg.label}`
      }
    >
      <span className={cn('h-2 w-2 rounded-full shrink-0', cfg.dot)} aria-hidden="true" />
      <span>
        {compact ? cfg.label : `API: ${cfg.label}`}
      </span>
      {onRefresh && (
        <button
          type="button"
          onClick={onRefresh}
          aria-label="Refresh backend connection status"
          className="rounded-full p-0.5 text-current/80 hover:bg-white/10 hover:text-current transition"
        >
          <RefreshCw
            className={cn('h-3 w-3', state === 'checking' && 'animate-spin')}
            aria-hidden="true"
          />
        </button>
      )}
    </div>
  )
}
