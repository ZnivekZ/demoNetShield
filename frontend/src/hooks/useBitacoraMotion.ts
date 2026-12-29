import { useEffect, useRef } from 'react';
import { useQueryClient } from '@tanstack/react-query';

const effects = [
  {
    selector: '.ns-value, .summary-number, .wazuh-kpi .text-xl, .agent-summary .text-lg, .health-stat-card__value, .bl-stat span, .widget-stat, .text-2xl:not(h1, h2, [aria-hidden]), .text-lg.font-bold',
    frames: [{ offset: .36, translate: '0 -4px', opacity: .62 }],
    duration: 620,
  },
  {
    selector: 'tbody tr, .ns-results > div, .ns-row, .ticket-card, .incident-card, .wazuh-incident, .wazuh-table-row, .location-card',
    frames: [{ offset: .35, backgroundColor: 'color-mix(in srgb, var(--accent-primary) 17%, var(--bg-secondary))' }],
    duration: 720,
  },
  {
    selector: '.recharts-area-curve, .recharts-line-curve',
    frames: [{ offset: .42, strokeWidth: '4px', opacity: .68 }],
    duration: 740,
  },
  {
    selector: '.ns-meter, .recharts-bar-rectangles, .recharts-pie, .recharts-area-area',
    frames: [{ offset: .4, opacity: .44 }],
    duration: 600,
  },
];

// data-refresh enumera los prefijos de queryKey que alimentan cada bloque.
// No se incluyen los parámetros de consulta, como IP, filtros o paginación.
function matchesQuery(block: HTMLElement, key: readonly unknown[]) {
  // La campanita consulta notificaciones por separado de la lista de tickets.
  if (key[0] === 'glpi' && key[1] === 'tickets' && key[2] === 'notifications') return false;
  return block.dataset.refresh?.split(' ').some(prefix =>
    prefix.split('.').every((part, index) => key[index] === part)
  );
}

function inViewport(node: Element) {
  const rect = node.getBoundingClientRect();
  return rect.height > 0 && rect.bottom > 0 && rect.top < window.innerHeight &&
    rect.right > 0 && rect.left < window.innerWidth;
}

export function useBitacoraMotion() {
  const page = useRef<HTMLDivElement>(null);
  const client = useQueryClient();

  useEffect(() => {
    const root = page.current;
    if (!root) return;
    const reduced = window.matchMedia('(prefers-reduced-motion: reduce)');
    const active = new Set<Animation>();
    const pending = new Set<HTMLElement>();
    let frame = 0;
    let unsubscribe: (() => void) | undefined;

    function animateUpdates() {
      frame = 0;
      for (const block of pending) {
        if (!block.isConnected || !inViewport(block)) continue;
        for (const { selector, frames, duration } of effects) {
          let index = 0;
          const nodes = block.matches(selector) ? [block] : block.querySelectorAll(selector);
          for (const node of nodes) {
            if (!inViewport(node)) continue;
            // Si React acaba de insertar una fila, ya tiene una entrada CSS.
            if (node.getAnimations().some(a => a.id === 'bitacora-refresh' ||
              (a instanceof CSSAnimation && a.animationName.startsWith('bitacora-')))) continue;
            const animation = node.animate(frames, {
              id: 'bitacora-refresh', duration, delay: Math.min(index * 42, 230), easing: 'ease-in-out',
            });
            active.add(animation);
            animation.onfinish = animation.oncancel = () => active.delete(animation);
            if (++index === 24) break;
          }
        }
      }
      pending.clear();
    }

    function stop() {
      unsubscribe?.();
      unsubscribe = undefined;
      cancelAnimationFrame(frame);
      frame = 0;
      pending.clear();
      active.forEach(animation => animation.cancel());
      active.clear();
    }

    const sync = () => {
      stop();
      const theme = document.documentElement.dataset.theme;
      if (document.hidden || reduced.matches || (theme !== 'bitacora-light' && theme !== 'bitacora-dark')) return;

      unsubscribe = client.getQueryCache().subscribe(event => {
        if (event.type !== 'updated' || event.action.type !== 'success' || !event.query.isActive()) return;
        const { data } = event.action;
        if (data == null || (typeof data === 'object' && 'success' in data && data.success === false)) return;
        for (const block of root.querySelectorAll<HTMLElement>('[data-refresh]')) {
          if (matchesQuery(block, event.query.queryKey)) pending.add(block);
        }
        if (pending.size && !frame) frame = requestAnimationFrame(animateUpdates);
      });
    };

    const themes = new MutationObserver(sync);
    themes.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
    reduced.addEventListener('change', sync);
    document.addEventListener('visibilitychange', sync);
    sync();
    return () => {
      stop();
      themes.disconnect();
      reduced.removeEventListener('change', sync);
      document.removeEventListener('visibilitychange', sync);
    };
  }, [client]);

  return page;
}
