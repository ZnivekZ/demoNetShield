import { ActionIllustration } from '../common/ActionIllustration';
import { mutationState } from '../common/actionStatus';
import { useState } from 'react';
import { DailyOverview } from './DailyOverview';
import { useSearchParams } from 'react-router-dom';
import { CalendarClock, RefreshCw, AlertTriangle } from 'lucide-react';
import {
  useDigestLatest,
  useDigestByDate,
  useDigestHistory,
  useDigestGenerate,
  useDigestUpdateCategory,
} from '../../hooks/useDigest';
import { RiskSemaphore }        from './RiskSemaphore';
import { DeltaSummaryCards }    from './DeltaSummaryCards';
import { TransientIncidents }   from './TransientIncidents';
import { CisaKevAlert }         from './CisaKevAlert';
import { AgentCategoryTabs }    from './AgentCategoryTabs';
import { AiDiagnosticCard }     from './AiDiagnosticCard';
import { DigestDatePicker }     from './DigestDatePicker';
import { DigestActions }        from './DigestActions';
import type { AgentCategory, DigestResponse } from '../../types';

// ── section heading ────────────────────────────────────────────
function EmptyState({ onGenerate, isGenerating }: { onGenerate: () => void; isGenerating: boolean }) {
  return (
    <div className="glass-card flex flex-col items-center justify-center gap-5 text-center p-16 animate-fade-in-up">
      <div style={{ fontSize: 64, filter: 'grayscale(0.3)' }}>🛡️</div>
      <div>
        <h2 className="text-xl font-bold text-surface-100 mb-2">Todavía no hay un resumen</h2>
        <p className="text-sm text-surface-400 max-w-md leading-relaxed">
          Generá el primero para revisar las alertas del último período cerrado y el inventario actual de Wazuh.
        </p>
      </div>
      <button
        onClick={onGenerate}
        disabled={isGenerating}
        className="flex items-center gap-2 px-6 py-3 rounded-xl font-semibold text-sm transition-all disabled:opacity-50 disabled:cursor-not-allowed"
        style={{
          background: 'linear-gradient(135deg, #6366f1, #4f46e5)',
          color: '#fff',
          boxShadow: '0 4px 20px rgba(99,102,241,0.3)',
        }}
      >
        <RefreshCw className={`w-4 h-4 ${isGenerating ? 'animate-spin' : ''}`} />
        {isGenerating ? 'Generando…' : 'Generar primer resumen'}
      </button>
    </div>
  );
}

// ── loading skeleton ───────────────────────────────────────────
function LoadingSkeleton() {
  return (
    <div className="flex flex-col gap-4 animate-pulse">
      {[96, 56, 180, 110].map((h, i) => (
        <div
          key={i}
          className="rounded-xl bg-surface-800/40"
          style={{ height: h, opacity: 0.7 - i * 0.1 }}
        />
      ))}
    </div>
  );
}

// ── error state ────────────────────────────────────────────────
function ErrorState({ message }: { message: string }) {
  return (
    <div className="glass-card p-5 flex items-start gap-3 border-danger/20">
      <AlertTriangle className="w-5 h-5 text-danger flex-shrink-0 mt-0.5" />
      <div>
        <p className="text-sm font-semibold text-danger mb-1">Error al cargar el resumen</p>
        <p className="text-sm text-surface-400">{message}</p>
      </div>
    </div>
  );
}

// ── main digest content ────────────────────────────────────────
function DigestContent({ digest }: { digest: DigestResponse }) {
  const updateCategory = useDigestUpdateCategory();

  const handleUpdateCategory = (agentId: string, category: AgentCategory) => {
    updateCategory.mutate({ agentId, category });
  };

  // Normalize agents_by_category — may have missing keys
  const agentsByCategory = {
    proxy:    digest.agents_by_category?.proxy    ?? [],
    mail:     digest.agents_by_category?.mail     ?? [],
    notebook: digest.agents_by_category?.notebook ?? [],
    server:   digest.agents_by_category?.server   ?? [],
  };

  return (
    <div className="flex flex-col gap-6">
      <DailyOverview digest={digest} />
      {digest.delta.ai_requested && <section className="glass-card p-4 text-sm">
        <h2 className="font-semibold text-surface-100 mb-2">Resumen ejecutivo · IA</h2>
        <p className="text-surface-300 leading-relaxed">{digest.ai_summary && !digest.ai_is_mock ? digest.ai_summary :
          'La síntesis de IA no está disponible. Las prioridades se calculan con la evidencia de las fuentes.'}</p>
        {digest.ai_payload_sent && <details className="mt-2 text-xs">
          <summary className="cursor-pointer text-cyan-300">Datos preparados para Groq · {digest.ai_model_used}</summary>
          <pre className="whitespace-pre-wrap break-words text-surface-400 mt-2">{JSON.stringify(digest.ai_payload_sent, null, 2)}</pre>
        </details>}
      </section>}
      <CisaKevAlert digestDate={digest.date} matches={digest.cisa_kev_matches ?? []}
        status={digest.cisa_kev_status ?? 'needs_regeneration'} totalChecked={digest.cisa_kev_total_checked ?? 0}
        generatedAt={digest.generated_at} />
      <details className="space-y-3">
        <summary className="text-sm font-semibold text-surface-200 cursor-pointer">Métricas y evaluación de riesgo</summary>
        {digest.delta.alerts_available === false || digest.delta.agents_available === false || digest.delta.current_cves_available === false
          || (!!digest.delta.summary && digest.cisa_kev_status !== 'verified')
          ? <p className="text-amber-300 text-sm">Faltan fuentes para evaluar el riesgo completo.</p>
          : <RiskSemaphore level={digest.risk_level} score={digest.risk_score} reasoning={digest.risk_reasoning ?? ''}
              generatedAt={digest.generated_at} isMock={digest.ai_model_used === 'mock'} />}
        <DeltaSummaryCards delta={digest.delta} agentsByCategory={agentsByCategory} generatedAt={digest.generated_at} />
      </details>
      <details className="space-y-3">
        <summary className="text-sm font-semibold text-surface-200 cursor-pointer">Incidentes transitorios del período</summary>
        {digest.delta.incidents_available === false ? <p className="text-sm text-amber-300">No hay una lectura completa de desconexiones.</p> :
          <TransientIncidents incidents={digest.delta.transient_incidents ?? []} />}
      </details>
      <details className="space-y-3">
        <summary className="text-sm font-semibold text-surface-200 cursor-pointer">Equipos por categoría y detalle técnico</summary>
        {digest.delta.agents_available === false ? <p className="text-sm text-amber-300">Listado de equipos no disponible.</p> :
          <AgentCategoryTabs agentsByCategory={agentsByCategory} period={digest.delta}
            onUpdateCategory={handleUpdateCategory} isUpdating={updateCategory.isPending} />}
      </details>
      {!digest.delta.summary && digest.ai_summary && <details className="space-y-3">
        <summary className="text-sm font-semibold text-surface-200 cursor-pointer">Análisis histórico de IA</summary>
        <AiDiagnosticCard aiSummary={digest.ai_summary} aiModelUsed={digest.ai_model_used}
          aiIsMock={digest.ai_is_mock} aiPayloadSent={digest.ai_payload_sent} aiGeneratedAt={digest.ai_generated_at} />
      </details>}
    </div>
  );
}

// ── page ───────────────────────────────────────────────────────
export default function DigestPage() {
  const [params, setParams] = useSearchParams();
  const date = params.get('date');
  const selectedDate = date && /^\d{4}-\d{2}-\d{2}$/.test(date) ? date : null;
  const setSelectedDate = (value: string | null) => {
    const next = new URLSearchParams(params);
    if (value) next.set('date', value);
    else next.delete('date');
    setParams(next, { replace: true });
  };

  const latestQuery  = useDigestLatest();
  const byDateQuery  = useDigestByDate(selectedDate);
  const historyQuery = useDigestHistory(60);
  const generate     = useDigestGenerate();

  const isViewingLatest = selectedDate === null;
  const activeQuery     = isViewingLatest ? latestQuery : byDateQuery;

  const digest: DigestResponse | null = activeQuery.data ?? null;

  const [includeAi, setIncludeAi] = useState(false);
  const handleGenerate = () => generate.mutate(includeAi, { onSuccess: () => setIncludeAi(false) });

  return (
    <div data-refresh="digest.delta digest.latest" className="space-y-6">
      {/* Page header — same pattern as WazuhDashboard */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="flex items-center gap-2 mb-1">
            <CalendarClock className="w-5 h-5 text-indigo-400" />
            <h1 className="text-2xl font-bold text-surface-100">Resumen diario</h1>
          </div>
          <p className="text-sm text-surface-400">
            Períodos de 24 horas con corte a las 08:00 de Argentina. El inventario se consulta al generar.
          </p>
        </div>
        {isViewingLatest ? <div className="space-y-2">
          <DigestActions
          onGenerate={handleGenerate}
          isGenerating={generate.isPending}
          lastGeneratedAt={digest?.generated_at}
          generationMethod={digest?.generation_method}
          />
          <label className="text-xs flex items-center gap-2 text-surface-300">
            <input type="checkbox" checked={includeAi} disabled={generate.isPending} onChange={e => setIncludeAi(e.target.checked)} />
            Incluir resumen ejecutivo con IA
          </label>
          {includeAi && <p className="text-xs text-surface-400 max-w-xs">Al generar se enviarán a Groq cifras agregadas, límites de cobertura e identificadores de CVE.</p>}
        </div> : <button type="button" className="btn btn-ghost" onClick={() => setSelectedDate(null)}>Volver al último resumen</button>}
      </div>

      {generate.isError && <p role="alert" className="text-red-300 text-sm">No se pudo generar el resumen. Se conserva la vista anterior.</p>}
      <ActionIllustration action="digest" state={mutationState(generate, !!generate.data?.success && !!generate.data.data)} />

      {/* Two-column layout: main + sidebar */}
      <div
        className="digest-grid"
        style={{
          display: 'grid',
          gridTemplateColumns: 'minmax(0, 1fr) 230px',
          gap: 24,
          alignItems: 'start',
        }}
      >
        {/* Main content */}
        <div>
          {activeQuery.isLoading && <LoadingSkeleton />}
          {activeQuery.isError && (
            <ErrorState message={(activeQuery.error as Error)?.message ?? 'Error desconocido'} />
          )}
          {!activeQuery.isLoading && !activeQuery.isError && !digest && (
            isViewingLatest ? <EmptyState onGenerate={handleGenerate} isGenerating={generate.isPending} /> :
              <p className="text-sm text-surface-400">No hay resumen para la fecha elegida.</p>
          )}
          {digest && <DigestContent key={digest.generated_at} digest={digest} />}
        </div>

        {/* Sidebar: date picker */}
        <div style={{ position: 'sticky', top: 20 }}>
          <DigestDatePicker
            history={historyQuery.data ?? []}
            selectedDate={selectedDate}
            onSelectDate={setSelectedDate}
            isLoading={historyQuery.isLoading}
          />
        </div>
      </div>

      {/* Responsive override */}
      <style>{`
        @media (max-width: 768px) {
          .digest-grid { grid-template-columns: 1fr !important; }
        }
      `}</style>
    </div>
  );
}
