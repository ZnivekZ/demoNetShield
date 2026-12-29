import { useEffect, useState, useSyncExternalStore } from 'react';
import { useIsFetching, useIsMutating } from '@tanstack/react-query';
import { LoaderCircle } from 'lucide-react';
import { getPendingRequests, subscribeRequestActivity } from '../../services/requestActivity';

export default function GlobalActivityIndicator() {
  const requests = useSyncExternalStore(subscribeRequestActivity, getPendingRequests);
  const fetching = useIsFetching();
  const mutating = useIsMutating();
  const active = requests + fetching + mutating > 0;
  const [visible, setVisible] = useState(false);

  useEffect(() => {
    const timer = window.setTimeout(() => setVisible(active), active ? 350 : 0);
    return () => window.clearTimeout(timer);
  }, [active]);

  if (!active || !visible) return null;
  return <div role="status" aria-live="polite" className="ns-activity pointer-events-none fixed right-4 top-16 z-[60] flex items-center gap-2 rounded-lg border border-cyan-500/30 bg-surface-900/95 px-3 py-2 text-xs font-medium text-surface-100 shadow-lg shadow-black/20 backdrop-blur sm:right-6">
    <LoaderCircle size={16} className="animate-spin text-cyan-300" aria-hidden="true" />
    Procesando…
  </div>;
}
