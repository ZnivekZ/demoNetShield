import { lazy, memo, Suspense, useSyncExternalStore } from 'react';
import type { ActionState, Scene } from './actionScenes';

const Drawing = lazy(() => import('./SceneDrawing'));

function observeTheme(notify: () => void) {
  const observer = new MutationObserver(notify);
  observer.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
  return () => observer.disconnect();
}

function isBitacora() {
  const theme = document.documentElement.dataset.theme;
  return theme === 'bitacora-light' || theme === 'bitacora-dark';
}

const captions = {
  prepare: { proceso: 'Preparando datos…', exito: 'Datos preparados', error: 'No se pudieron preparar los datos' },
  report: { proceso: 'Generando informe…', exito: 'Informe generado', error: 'No se pudo generar el informe' },
  pdf: { proceso: 'Exportando PDF…', exito: 'PDF exportado', error: 'No se pudo exportar el PDF' },
  digest: { proceso: 'Generando resumen…', exito: 'Resumen generado', error: 'No se pudo generar el resumen' },
  diagnosis: { proceso: 'Analizando agentes…', exito: 'Diagnóstico completado', error: 'No se pudo completar el diagnóstico' },
  support: { proceso: 'Creando ticket…', exito: 'Ticket creado', error: 'No se pudo crear el ticket' },
  search: { proceso: 'Buscando en la red…', exito: 'Búsqueda finalizada', error: 'No se pudo completar la búsqueda' },
};

type Props = { action: 'fibot'; state?: ActionState }
  | { action: keyof typeof captions; state: Exclude<ActionState, 'cancelado'> | undefined };

export const ActionIllustration = memo(function ActionIllustration(props: Props) {
  const enabled = useSyncExternalStore(observeTheme, isBitacora);
  if (!enabled || (!props.state && props.action !== 'fibot')) return null;

  const { action, state } = props;
  const scene: Scene = action === 'prepare' || action === 'pdf' ? 'report' : action;
  const caption = action !== 'fibot' && state ? captions[action][state] : null;
  return <span className="bo-art" data-scene={scene} data-state={state ?? 'reposo'}
    role={caption ? 'status' : undefined} aria-hidden={caption ? undefined : true}>
    <Suspense fallback={null}><Drawing key={state} scene={scene} state={state} /></Suspense>
    {caption}
  </span>;
});
