import { ActionIllustration } from '../common/ActionIllustration';
import { mutationState } from '../common/actionStatus';
import { useEffect, useState } from 'react';
import type { ChangeEvent } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link, useSearchParams } from 'react-router-dom';
import { useEditor, EditorContent } from '@tiptap/react';
import StarterKit from '@tiptap/starter-kit';
import Underline from '@tiptap/extension-underline';
import TextAlign from '@tiptap/extension-text-align';
import Highlight from '@tiptap/extension-highlight';
import { Download, FileText, Save, Bold, Italic, Underline as UnderlineIcon, Highlighter,
  Heading1, Heading2, List, ListOrdered, AlignLeft, AlignCenter, Undo2, Redo2 } from 'lucide-react';
import { reportsApi, viewsApi, wazuhApi } from '../../services/api';
import { TemplateSelector } from './TemplateSelector';
import { ReportHistory } from './ReportHistory';
import { ReportSchedules } from './ReportSchedules';
import { RequestPreview } from './RequestPreview';
import MitreReportPanel from './MitreReportPanel';
import type { PreparedReport, ReportScope, ReportTemplate, SavedReport } from '../../types';

type Tab = 'general' | 'mitre' | 'history' | 'schedules';
type PrepareInput = {
  signature: string;
  scope?: ReportScope;
  prompt: string;
  audience: string;
  data_sources: string[];
  date_range?: { from_date: string; to_date: string };
  attached_documents: string[];
};

function sourceForWidget(type: string): string | null {
  if (type === 'wazuh_kev') return 'wazuh_kev';
  if (type === 'block_candidates') return 'block_candidates';
  if (type === 'quarantine_active') return 'quarantine_active';
  if (type === 'blocked_ips') return 'mikrotik_address_lists';
  if (type === 'wazuh_summary') return 'wazuh_agents';
  if (type.includes('activity_heatmap') || type.includes('agent_alert_heatmap')) return 'wazuh_alerts';
  if (type.includes('nat')) return 'mikrotik_nat';
  if (type.includes('route')) return 'mikrotik_routes';
  if (type.includes('queue')) return 'mikrotik_queues';
  if (type.includes('live_logs')) return 'mikrotik_logs';
  if (type.includes('mitre')) return 'wazuh_mitre';
  if (type.includes('cve') || type.includes('vulnerabilit')) return 'wazuh_cves';
  if (type.includes('agent')) return 'wazuh_agents';
  if (type.includes('wazuh') || type.includes('event')) return 'wazuh_alerts';
  if (type.includes('firewall')) return 'firewall_rules';
  if (type.includes('traffic') || type.includes('network') || type.includes('bandwidth')) return 'network_activity';
  if (type.includes('dhcp') || type.includes('subnet')) return 'dhcp_leases';
  if (type.includes('ticket')) return 'glpi_tickets';
  if (type.includes('glpi') || type.includes('asset')) return 'glpi_inventory';
  if (type.includes('candidate')) return 'block_candidates';
  if (type.includes('action') || type.includes('quarantine')) return 'action_history';
  if (type.includes('mikrotik')) return 'mikrotik_health';
  return null;
}

function markdownToHtml(markdown: string): string {
  const inline = (value: string) => value.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;')
    .replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>').replace(/`(.+?)`/g, '<code>$1</code>');
  const lines = markdown.split('\n');
  const parts: string[] = [];
  let listOpen = false;
  const close = () => {
    if (listOpen) { parts.push('</ul>'); listOpen = false; }
  };
  for (const raw of lines) {
    const line = raw.trim();
    if (line.startsWith('|') && line.endsWith('|')) {
      if (listOpen) { parts.push('</ul>'); listOpen = false; }
      if (/^\|[\s:|-]+\|$/.test(line)) continue;
      parts.push('<p>' + line.slice(1, -1).split('|').map(cell => inline(cell.trim())).join(' · ') + '</p>');
      continue;
    }
    if (line.startsWith('- ')) {
      if (!listOpen) { parts.push('<ul>'); listOpen = true; }
      parts.push('<li>' + inline(line.slice(2)) + '</li>');
      continue;
    }
    if (listOpen) { parts.push('</ul>'); listOpen = false; }
    if (!line) continue;
    const heading = line.match(/^(#{1,3})\s+(.+)$/);
    if (heading) parts.push('<h' + heading[1].length + '>' + inline(heading[2]) + '</h' + heading[1].length + '>');
    else parts.push('<p>' + inline(line) + '</p>');
  }
  close();
  return parts.join('');
}

function EditorToolbar({ editor }: { editor: ReturnType<typeof useEditor> }) {
  if (!editor) return null;
  const cls = (active: boolean) => active ? 'is-active' : '';
  return <div className="tiptap-toolbar">
    <button type="button" className={cls(editor.isActive('bold'))} onClick={() => editor.chain().focus().toggleBold().run()} title="Negrita"><Bold size={16} /></button>
    <button type="button" className={cls(editor.isActive('italic'))} onClick={() => editor.chain().focus().toggleItalic().run()} title="Cursiva"><Italic size={16} /></button>
    <button type="button" className={cls(editor.isActive('underline'))} onClick={() => editor.chain().focus().toggleUnderline().run()} title="Subrayado"><UnderlineIcon size={16} /></button>
    <button type="button" className={cls(editor.isActive('highlight'))} onClick={() => editor.chain().focus().toggleHighlight().run()} title="Resaltar"><Highlighter size={16} /></button>
    <div className="w-px h-6 bg-surface-700/30 mx-1" />
    <button type="button" className={cls(editor.isActive('heading', { level: 1 }))} onClick={() => editor.chain().focus().toggleHeading({ level: 1 }).run()} title="Título 1"><Heading1 size={16} /></button>
    <button type="button" className={cls(editor.isActive('heading', { level: 2 }))} onClick={() => editor.chain().focus().toggleHeading({ level: 2 }).run()} title="Título 2"><Heading2 size={16} /></button>
    <div className="w-px h-6 bg-surface-700/30 mx-1" />
    <button type="button" className={cls(editor.isActive('bulletList'))} onClick={() => editor.chain().focus().toggleBulletList().run()} title="Lista"><List size={16} /></button>
    <button type="button" className={cls(editor.isActive('orderedList'))} onClick={() => editor.chain().focus().toggleOrderedList().run()} title="Numerada"><ListOrdered size={16} /></button>
    <div className="w-px h-6 bg-surface-700/30 mx-1" />
    <button type="button" className={cls(editor.isActive({ textAlign: 'left' }))} onClick={() => editor.chain().focus().setTextAlign('left').run()} title="Izquierda"><AlignLeft size={16} /></button>
    <button type="button" className={cls(editor.isActive({ textAlign: 'center' }))} onClick={() => editor.chain().focus().setTextAlign('center').run()} title="Centro"><AlignCenter size={16} /></button>
    <div className="w-px h-6 bg-surface-700/30 mx-1" />
    <button type="button" disabled={!editor.can().undo()} onClick={() => editor.chain().focus().undo().run()} title="Deshacer"><Undo2 size={16} /></button>
    <button type="button" disabled={!editor.can().redo()} onClick={() => editor.chain().focus().redo().run()} title="Rehacer"><Redo2 size={16} /></button>
  </div>;
}

const origins = {
  digest: 'Resumen diario', finding: 'Hallazgo de diagnóstico', investigation: 'Investigación de CVE',
  inventory: 'Inventario de CVE', agent: 'Equipo', trend: 'Evolución de resúmenes diarios',
};
const dayMs = 86_400_000;
const latestCutoff = () => new Date(Date.now() - 11 * 3600_000).toISOString().slice(0, 10);
function trendStart(end: string, days: number) {
  const time = Date.parse(end);
  return Number.isFinite(time) ? new Date(time - (days - 1) * dayMs).toISOString().slice(0, 10) : '';
}

function readScope(params: URLSearchParams): ReportScope | undefined {
  const kind = params.get('kind') as ReportScope['kind'];
  if (!kind) return;
  const scope: ReportScope = { kind };
  for (const key of ['agent_id', 'at', 'cve_id', 'search', 'status'] as const) {
    const value = params.get(key);
    if (value) scope[key] = value;
  }
  for (const key of ['finding_id', 'run_id'] as const) {
    if (params.has(key)) scope[key] = Number(params.get(key));
  }
  return scope;
}

function reportError(error: Error) {
  const detail = (error as { response?: { data?: { detail?: unknown } } }).response?.data?.detail;
  if (typeof detail === 'string') return detail;
  return detail ? 'Revisá el alcance y los identificadores del informe.' : error.message;
}

export default function ReportsPage() {
  const [params] = useSearchParams();
  const templates = useQuery({ queryKey: ['report-templates'], queryFn: reportsApi.getTemplates, staleTime: 300_000 });
  if (templates.isLoading) return <p role="status">Cargando plantillas…</p>;
  return <ReportWorkspace key={params.toString()} templates={templates.data?.data ?? []} />;
}

function ReportWorkspace({ templates }: { templates: ReportTemplate[] }) {
  const qc = useQueryClient();
  const [searchParams] = useSearchParams();
  const [origin, setOrigin] = useState(() => readScope(searchParams));
  const viewId = searchParams.has('kind') ? null : searchParams.get('view');
  const preset = origin && ({ digest: 'executive', inventory: 'patches', investigation: 'patches',
    agent: 'agent', finding: 'agent', trend: 'trend' })[origin.kind];
  const initial = templates.find(t => t.id === (preset ?? 'executive'));
  const [active, setActive] = useState(viewId ? '' : initial?.id ?? '');
  const [agent, setAgent] = useState('');
  const [days, setDays] = useState(7);
  const [tab, setTab] = useState<Tab>('general');
  const [prompt, setPrompt] = useState(initial?.prompt ?? '');
  const [audience, setAudience] = useState(initial?.audience ?? 'technical');
  const [selectedSources, setSelectedSources] = useState<string[]>(initial?.data_sources ?? []);
  const [fromDate, setFromDate] = useState(origin?.kind === 'digest' ? searchParams.get('day') ?? '' : '');
  const [toDate, setToDate] = useState(fromDate);
  const scope: ReportScope | undefined = origin ?? (active === 'agent' ? { kind: 'agent', agent_id: agent }
    : active === 'trend' ? { kind: 'trend' } : undefined);
  const snapshot = scope && !['agent', 'inventory'].includes(scope.kind) ? scope.kind : undefined;
  const agents = useQuery({ queryKey: ['report-agents'], queryFn: wazuhApi.getAgents, enabled: active === 'agent' && !origin });
  const [documents, setDocuments] = useState<string[]>([]);
  const [documentWarning, setDocumentWarning] = useState('');
  const [prepared, setPrepared] = useState<PreparedReport | null>(null);
  const [preparedSignature, setPreparedSignature] = useState('');
  const [hasContent, setHasContent] = useState(false);
  const [title, setTitle] = useState('');
  const [savedId, setSavedId] = useState<number | null>(null);
  const [saveError, setSaveError] = useState('');
  const [saving, setSaving] = useState(false);
  const [saved, setSaved] = useState(false);
  const [viewContext, setViewContext] = useState('');

  const editor = useEditor({
    extensions: [StarterKit, Underline, TextAlign.configure({ types: ['heading', 'paragraph'] }), Highlight],
    content: '<p></p>',
    editorProps: { attributes: { class: 'focus:outline-none' } },
    onUpdate: ({ editor }) => { setSaved(false); setHasContent(!editor.isEmpty); },
  });
  const sourcesQuery = useQuery({ queryKey: ['report-sources'], queryFn: reportsApi.getSources, staleTime: 300_000 });
  const sources = (sourcesQuery.data?.data ?? []).filter(source => {
    if (snapshot) return false;
    if (scope?.kind === 'inventory') return source.id === 'wazuh_cves';
    if (scope?.kind === 'agent') return ['wazuh_agents', 'wazuh_cves', 'wazuh_alerts', 'wazuh_kev'].includes(source.id);
    return true;
  });
  const validSources = snapshot ? [snapshot] : selectedSources.filter(id => sources.some(source => source.id === id));
  const groups = [...new Set(sources.map(source => source.group))];
  const signature = JSON.stringify({ prompt, audience, validSources, fromDate, toDate, documents, scope });
  const stale = prepared !== null && signature !== preparedSignature;

  useEffect(() => {
    if (!viewId) return;
    let active = true;
    viewsApi.getById(viewId).then(response => {
      if (!active || !response.data) return;
      const view = response.data;
      const ids = [...new Set(view.widgets.map(widget => sourceForWidget(widget.type)).filter((id): id is string => !!id))];
      if (view.widgets.some(widget => widget.type === 'hybrid_defense_layers')) ids.push('wazuh_agents', 'mikrotik_health');
      if (view.widgets.some(widget => widget.type === 'hybrid_dhcp_discovery')) ids.push('glpi_inventory');
      setPrompt('Prepará un informe de la vista «' + view.name + '». Describí los hallazgos y las acciones recomendadas.');
      if (ids.length) setSelectedSources([...new Set(ids)]);
      setViewContext(view.name);
    }).catch(() => setViewContext('No se pudo cargar la vista'));
    return () => { active = false; };
  }, [viewId]);

  const prepare = useMutation({
    mutationFn: async (input: PrepareInput) => {
      const { prompt, audience, data_sources, date_range, scope, attached_documents } = input;
      const response = await reportsApi.prepare({ prompt, audience, data_sources, date_range, scope, attached_documents });
      if (!response.data) throw new Error('No se pudo preparar el informe');
      return response.data;
    },
    onSuccess: (data, input) => { setPrepared(data); setPreparedSignature(input.signature); },
  });
  const selection = useMutation({
    mutationFn: (rows: Record<string, number[]>) => reportsApi.selectRows(prepared!.preparation_id, rows),
    onSuccess: response => { if (response.data) setPrepared(response.data); },
  });
  const generate = useMutation({
    mutationFn: () => reportsApi.generate(prepared!.preparation_id,
      Object.fromEntries(prepared!.sources.map(s => [s.id, s.selected_rows]))),
    onSuccess: response => {
      if (!response.data) return;
      editor?.commands.setContent(response.data.html_content);
      setTitle(response.data.title);
      setSavedId(response.data.saved_report_id ?? null);
      qc.invalidateQueries({ queryKey: ['saved-reports'] });
      qc.invalidateQueries({ queryKey: ['scheduled-preparations'] });
    },
  });
  const exportPdf = useMutation({
    mutationFn: () => reportsApi.exportPdf(editor?.getHTML() ?? '', title || 'Informe NetShield', { audience }),
    onSuccess: blob => {
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = (title || 'informe-netshield') + '.pdf';
      link.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    },
  });

  // Sólo la operación más reciente conserva su ilustración.
  const lastAction = Math.max(prepare.submittedAt, selection.submittedAt, generate.submittedAt, exportPdf.submittedAt);
  const save = async () => {
    setSaving(true); setSaveError(''); setSaved(false);
    try {
      const html = editor?.getHTML() ?? '';
      if (savedId) await reportsApi.updateSaved(savedId, { title: title || 'Sin título', html_content: html });
      else {
        const response = await reportsApi.createSaved({ title: title || 'Sin título', html_content: html,
          prompt, audience, data_sources: validSources });
        if (response.data) setSavedId(response.data.id);
      }
      setSaved(true);
      qc.invalidateQueries({ queryKey: ['saved-reports'] });
    } catch (error) { setSaveError((error as Error).message); }
    finally { setSaving(false); }
  };
  const loadSaved = async (report: SavedReport) => {
    try {
      const response = await reportsApi.getSaved(report.id);
      if (!response.data?.html_content) throw new Error('Informe sin contenido');
      editor?.commands.setContent(response.data.html_content);
      setTitle(response.data.title);
      setAudience(response.data.audience);
      setSavedId(report.id);
      setPrepared(null);
      setTab('general');
    } catch (error) { setSaveError((error as Error).message); }
  };
  const reviewScheduled = async (preparationId: string) => {
    try {
      const response = await reportsApi.getPrepared(preparationId);
      if (!response.data) throw new Error('Preparación no encontrada');
      const data = response.data;
      const config = data.configuration;
      const nextPrompt = config.prompt;
      const nextAudience = config.audience;
      const nextSources = config.data_sources;
      const nextFrom = config.date_range?.from_date ?? '';
      const nextTo = config.date_range?.to_date ?? '';
      const nextDocuments = config.attached_documents ?? [];
      setOrigin(undefined); setActive(''); setDocumentWarning('');
      setPrompt(nextPrompt); setAudience(nextAudience); setSelectedSources(nextSources);
      setFromDate(nextFrom); setToDate(nextTo); setDocuments(nextDocuments);
      setPrepared(data);
      setPreparedSignature(JSON.stringify({ prompt: nextPrompt, audience: nextAudience,
        validSources: nextSources, fromDate: nextFrom, toDate: nextTo, documents: nextDocuments }));
      setViewContext(config.schedule_name ? 'Programación: ' + config.schedule_name : 'Preparación programada');
      setTab('general');
    } catch (error) { setSaveError((error as Error).message); }
  };
  const editMitre = (markdown: string, reportTitle: string, format: 'technical' | 'executive') => {
    editor?.commands.setContent(markdownToHtml(markdown));
    setTitle(reportTitle);
    setPrepared(null);
    setPrompt('Copia editable del informe MITRE ' + (format === 'executive' ? 'ejecutivo' : 'técnico'));
    setAudience(format);
    setSavedId(null);
    setTab('general');
  };
  const toggleRow = (sourceId: string, index: number) => {
    if (!prepared || selection.isPending || generate.isPending) return;
    const rows: Record<string, number[]> = Object.fromEntries(prepared.sources.map(source => [source.id, source.selected_rows]));
    rows[sourceId] = rows[sourceId].includes(index) ? rows[sourceId].filter(i => i !== index) : [...rows[sourceId], index];
    selection.mutate(rows);
  };
  const upload = async (event: ChangeEvent<HTMLInputElement>) => {
    const files = [...(event.target.files ?? [])];
    const contents = await Promise.all(files.slice(0, 3).map(file => file.text()));
    setDocumentWarning(files.length > 3 || contents.some(text => text.length > 10000)
      ? 'Se incluyeron solo los primeros 3 documentos y hasta 10.000 caracteres de cada uno.' : '');
    setDocuments(contents.map(text => text.slice(0, 10000)));
  };

  const choose = (template: ReportTemplate) => {
    setActive(template.id); setPrompt(template.prompt); setAudience(template.audience);
    setSelectedSources(template.data_sources); setPrepared(null); setViewContext('');
    setDocuments([]); setDocumentWarning(''); setAgent(''); setDays(7);
    const end = template.id === 'trend' ? latestCutoff() : '';
    setFromDate(trendStart(end, 7)); setToDate(end);
    prepare.reset();
  };
  const limited = prepared?.sources.filter(source => source.truncated || source.status !== 'ok') ?? [];
  const points = prepared?.sources.find(source => source.id === 'trend');
  const included = points?.selected_rows.map(i => points.rows[i].data) ?? [];
  const missing = included.filter(row => row.coverage !== 'completa').map(row => String(row.date));
  const comparable = included.length - missing.length;
  const busy = prepare.isPending || selection.isPending || generate.isPending;
  const audienceLabel = audience === 'executive' ? 'Ejecutiva' : audience === 'technical' ? 'Técnica' : 'Operativa';
  return <div className="space-y-5 min-w-0">
    <div>
      <h1 className="text-xl font-bold text-surface-100 flex items-center gap-2"><FileText size={20} /> Centro de informes</h1>
      <p className="text-sm text-surface-500">Elegí una plantilla, revisá los datos y editá el informe antes de exportarlo.</p>
    </div>
    <div className="flex flex-wrap gap-2" role="tablist" aria-label="Secciones de reportes">
      {([['general', 'Crear informe'], ['mitre', 'Informe MITRE'], ['history', 'Historial'], ['schedules', 'Programación']] as const).map(([id, label]) =>
        <button key={id} type="button" role="tab" aria-selected={tab === id}
          className={'btn ' + (tab === id ? 'btn-primary' : 'btn-ghost')} onClick={() => setTab(id)}>{label}</button>)}
    </div>
    {tab === 'mitre' && <MitreReportPanel onEdit={editMitre} />}
    {tab === 'history' && <div className="glass-card p-5"><ReportHistory onLoadReport={loadSaved} /></div>}
    {tab === 'schedules' && <div className="glass-card p-5"><ReportSchedules onReview={reviewScheduled} /></div>}
    {tab === 'general' && !origin && (templates.length
      ? <TemplateSelector templates={templates} active={active} onSelect={choose} />
      : <p role="alert">No se pudieron cargar las plantillas. Podés usar las opciones avanzadas.</p>)}
    {tab === 'general' && <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
      <div className="space-y-4">
        {viewContext && <p className="text-xs text-cyan-300">Vista: {viewContext}. Revisá las fuentes antes de preparar.</p>}
        <section className="glass-card p-4 space-y-3 text-sm">
          <div className="flex flex-wrap justify-between gap-2">
            <h2 className="font-semibold text-surface-100">Alcance del informe</h2>
            {origin && <Link to="/reports" className="text-xs text-cyan-300">Cambiar alcance</Link>}
          </div>
          {origin && <div className="text-cyan-300 break-words">
            <p>{[origins[origin.kind], origin.cve_id, origin.agent_id && 'Equipo ' + origin.agent_id,
              origin.run_id && 'Consulta #' + origin.run_id, origin.finding_id && 'Hallazgo #' + origin.finding_id,
              origin.status, origin.search].filter(Boolean).join(' · ')}</p>
            {origin.at && <p className="text-xs mt-1">Origen · {new Date(origin.at).toLocaleString('es-AR')}</p>}
            {origin.kind === 'digest' && <p>Corte del {fromDate}</p>}
            {['inventory', 'agent'].includes(origin.kind) && <p className="text-xs text-surface-400">Se volverá a consultar Wazuh para esta selección.</p>}
          </div>}
          {active === 'agent' && !origin && <label className="block">Equipo de Wazuh
            <input list="report-agents" placeholder="ID del agente" className="input" value={agent}
              onChange={e => setAgent(e.target.value.trim())} />
            <datalist id="report-agents">{agents.data?.data?.map(a => <option key={a.id} value={a.id}>{a.name}</option>)}</datalist>
            {agents.isError && <span className="text-xs text-amber-300">No se pudo listar equipos. Ingresá el ID.</span>}
          </label>}
          {scope?.kind === 'trend' && <>
            <label className="block">Período<select className="input" value={days} onChange={e => {
              setDays(Number(e.target.value)); setFromDate(trendStart(toDate, Number(e.target.value)));
            }}><option value={7}>Semanal · 7 días</option><option value={30}>Mensual · 30 días</option></select></label>
            <label className="block">Último corte<input type="date" className="input" max={latestCutoff()} value={toDate}
              onChange={e => { setToDate(e.target.value); setFromDate(trendStart(e.target.value, days)); }} /></label>
            <p className="text-xs text-surface-400">Desde {fromDate} · Cortes a las 08 h de Argentina. Solo se comparan días completos.</p>
          </>}
          <p className="text-xs text-surface-300">Audiencia · {audienceLabel}</p>
          <p className="text-xs text-surface-300">{snapshot ? origins[snapshot] : sources.filter(s => validSources.includes(s.id)).map(s => s.label).join(' · ')}</p>
          {sourcesQuery.isError && !snapshot && <p role="alert" className="text-xs text-red-300">No se pudo cargar el catálogo.</p>}
        </section>
        <details className="glass-card p-3 space-y-3" key={active}>
          <summary className="text-sm cursor-pointer text-surface-200">Opciones avanzadas</summary>
        <div className="space-y-3">
          <label className="text-sm font-semibold text-surface-200 block" htmlFor="report-instruction">Objetivo</label>
          <textarea id="report-instruction" className="input min-h-28" value={prompt}
            onChange={event => setPrompt(event.target.value)} placeholder="Qué querés analizar y para quién" />
          <label className="text-sm font-semibold text-surface-200 block" htmlFor="report-audience">Audiencia</label>
          <select id="report-audience" className="input" value={audience} onChange={event => setAudience(event.target.value)}>
            <option value="technical">Técnica</option><option value="executive">Ejecutiva</option><option value="operational">Operacional</option>
          </select>
        </div>
        {!snapshot && <div className="space-y-3">
          <h2 className="text-sm font-semibold text-surface-200">Fuentes de datos</h2>
          {groups.map(group => <fieldset key={group} className="space-y-1">
            <legend className="text-xs font-semibold text-surface-400">{group}</legend>
            {sources.filter(source => source.group === group).map(source => <label key={source.id}
              className="flex items-center gap-2 text-xs text-surface-200 cursor-pointer">
              <input type="checkbox" checked={selectedSources.includes(source.id)}
                onChange={() => setSelectedSources(current => current.includes(source.id) ? current.filter(id => id !== source.id) : [...current, source.id])} />
              {source.label}<span className="text-surface-500">{source.historical ? 'histórico' : 'consulta al preparar'}</span>
            </label>)}
          </fieldset>)}
        </div>}
        <div className="space-y-3">
          {sources.some(s => s.historical && validSources.includes(s.id)) && <>
          <h2 className="text-sm font-semibold text-surface-200">Período de fuentes históricas</h2>
          <div className="grid grid-cols-2 gap-2">
            <label className="text-xs text-surface-400">Desde<input type="date" className="input" value={fromDate} onChange={event => setFromDate(event.target.value)} /></label>
            <label className="text-xs text-surface-400">Hasta<input type="date" className="input" value={toDate} onChange={event => setToDate(event.target.value)} /></label>
          </div>
          <p className="text-xs text-surface-500">Fechas en UTC. Sin fechas, las alertas cubren las últimas 24 h. Las consultas actuales se fechan por separado.</p></>}
          <label className="text-xs text-surface-300 block">Documentos de contexto (.txt o .md, hasta 3)
            <input type="file" accept=".txt,.md,text/plain,text/markdown" multiple onChange={upload} className="block mt-1 text-xs" />
          </label>
          {documents.length > 0 && <p className="text-xs text-surface-500">{documents.length} documentos adjuntos</p>}
        </div>
        </details>
        {documentWarning && <p className="text-xs text-amber-300">{documentWarning}</p>}
        <p className="text-xs text-surface-400">Preparar reúne la evidencia. Solo se enviará a Groq cuando lo confirmes.</p>
        <button type="button" className="btn btn-primary w-full"
          disabled={busy || (scope?.kind === 'agent' && !scope.agent_id) || (scope?.kind === 'trend' && (!toDate || toDate > latestCutoff())) || prompt.trim().length < 3 || validSources.length === 0 || Boolean(fromDate) !== Boolean(toDate)}
          onClick={() => prepare.mutate({ signature, scope, prompt: prompt.trim(), audience,
            data_sources: [...validSources], date_range: fromDate && toDate ? { from_date: fromDate, to_date: toDate } : undefined,
            attached_documents: [...documents] })}>{prepare.isPending ? 'Preparando…' : 'Preparar informe'}</button>
        {lastAction === prepare.submittedAt && prepare.variables?.signature === signature &&
          <ActionIllustration action="prepare" state={mutationState(prepare)} />}
        {prepare.isError && <p role="alert" className="text-xs text-red-300">{reportError(prepare.error)}</p>}
      </div>
      <div className="xl:col-span-2 min-w-0 space-y-4">
        {prepared && <div className="glass-card p-4 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-surface-100">Datos preparados y envío a Groq</h2>
            <span className="text-xs text-surface-400">{prepared.model}</span>
          </div>
          {stale && <p role="alert" className="text-xs text-amber-300">Cambiaste la configuración. Volvé a preparar los datos.</p>}
          {!prepared.configured && <p role="alert" className="text-xs text-amber-300">GROQ_API_KEY no configurada. Podés revisar, pero aún no generar.</p>}
          {limited.map(source => <p key={source.id} className="text-xs text-amber-300">{source.label} · {source.error ?? 'Muestra limitada. Se recortaron filas o detalles.'}</p>)}
          {points && <p className="text-sm text-surface-300">{comparable} de {included.length} cortes seleccionados con cobertura comparable.
            {comparable < 2 && <span className="text-amber-300"> Hacen falta dos cortes completos para evaluar la evolución.</span>}
            {missing.length > 0 && <span className="text-amber-300"> Sin cobertura comparable · {missing.join(', ')}</span>}</p>}
          <details className="space-y-2">
            <summary className="text-sm text-cyan-300 cursor-pointer">Selección avanzada de filas · {prepared.sources.reduce((n, s) => n + s.selected_rows.length, 0)} incluidas</summary>
          {prepared.sources.map(source => <details key={source.id} className="border border-surface-700 rounded-lg p-3">
            <summary className="cursor-pointer text-sm text-surface-200">{source.label} · {source.status === 'ok'
              ? source.selected_rows.length + '/' + source.rows.length + ' filas' : 'no disponible'}{source.truncated ? ' · muestra limitada' : ''}</summary>
            <p className="text-xs text-surface-500 mt-2">Consultado: {new Date(source.observed_at).toLocaleString('es-AR')} · {source.historical ? 'datos históricos' : 'consulta actual'}</p>
            {source.error && <p className="text-xs text-amber-300">{source.error}</p>}
            <div className="max-h-48 overflow-y-auto space-y-1 mt-2">{source.rows.map((row, index) => <label key={row.id} className="flex gap-2 text-xs text-surface-300">
              <input type="checkbox" checked={source.selected_rows.includes(index)} disabled={busy || stale}
                onChange={() => toggleRow(source.id, index)} />
              <code className="break-all">{row.id} · {JSON.stringify(row.data)}</code>
            </label>)}</div>
          </details>)}
          </details>
          {selection.isError && <p role="alert" className="text-xs text-red-300">{reportError(selection.error)}</p>}
          <RequestPreview request={prepared.request} />
          <button type="button" className="btn btn-primary" disabled={stale || !prepared.configured || busy || (!!points && !comparable) || !prepared.sources.some(s => s.selected_rows.length)}
            onClick={() => generate.mutate()}>{generate.isPending ? 'Generando…' : 'Enviar a Groq y generar'}</button>
          {lastAction === generate.submittedAt && !stale &&
            <ActionIllustration action="report" state={mutationState(generate, !!generate.data?.success && !!generate.data.data?.html_content)} />}
          {generate.isError && <p role="alert" className="text-xs text-red-300">{reportError(generate.error)}</p>}
        </div>}
        <div className="glass-card p-4 space-y-3">
          <h2 className="text-sm font-semibold text-surface-200">Documento editable</h2>
          {!hasContent && <p className="text-xs text-surface-400">Acá aparecerá el borrador generado. También podés escribir un informe manualmente.</p>}
          {hasContent && !prepared && <p className="text-xs text-amber-300">Este documento se conserva al cambiar de plantilla. Generar otro informe reemplazará su contenido.</p>}
          <input className="input text-lg font-semibold" aria-label="Título del informe" placeholder="Título" value={title} onChange={event => { setTitle(event.target.value); setSaved(false); }} />
          <div className="tiptap-editor"><EditorToolbar editor={editor} /><EditorContent editor={editor} /></div>
          <div className="flex flex-wrap gap-2">
            <button type="button" className="btn btn-ghost" disabled={saving || !hasContent} onClick={save}><Save size={14} />{saving ? 'Guardando…' : saved ? 'Guardado' : 'Guardar'}</button>
            <button type="button" className="btn btn-success" disabled={exportPdf.isPending || !hasContent} onClick={() => exportPdf.mutate()}><Download size={14} />Exportar PDF</button>
          </div>
          {savedId && <p className="text-xs text-surface-500">Informe guardado #{savedId}</p>}
          {saveError && <p role="alert" className="text-xs text-red-300">{saveError}</p>}
          {lastAction === exportPdf.submittedAt &&
            <ActionIllustration action="pdf" state={mutationState(exportPdf)} />}
          {exportPdf.isError && <p role="alert" className="text-xs text-red-300">Error al exportar PDF.</p>}
        </div>
      </div>
    </div>}
  </div>;
}
