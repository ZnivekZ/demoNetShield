import { useEffect, useRef, useState } from 'react';
import { Link, NavLink, Route, Routes, useSearchParams } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { api } from '../../services/api';
import FibotPage from './FibotPage';
import { RatedResponses } from './ResponseRatings';
import { requestId } from './requestId';
import './fibot.css';

const base = '/fibot/documents';
const get = async <T,>(path: string) => (await api.get<T>(path)).data;
const error = (e: unknown) => {
  const detail = (e as {response?: {data?: {detail?: unknown}}})?.response?.data?.detail;
  return typeof detail === 'string' ? detail : 'No se pudo completar la operación.';
};
type Metadata = {titulo: string; producto: string; tema: string; version_producto: string | null; incidencias_conversion: string[]};
type Document = {id: string; metadata: Metadata; removed: boolean; published: boolean; status: string; job_id: string; done: number; total: number; error: string | null};
type Preview = {metadata: Metadata; body: string; hash: string; estimated_tokens: number; chunks: {position: number; section: string; text: string; tokens: number}[]};
type Job = {id: string; document_id: string; status: string; done: number; total: number; error?: string};
const working = (status?: string) => ['pendiente', 'procesando', 'esperando_cuota'].includes(status || '');

function Chat() {
  const [params] = useSearchParams();
  const chat = Number(params.get('chat')) || null;
  return <FibotPage key={chat || 'new'} initialChat={chat}/>;
}

function Library() {
  const query = useQuery({queryKey: ['fibot-documents'], queryFn: () => get<Document[]>(base),
    refetchInterval: q => q.state.data?.some(d => working(d.status)) ? 3000 : false});
  const status = useQuery({queryKey: ['fibot-document-status'], queryFn: () => get<{available: boolean; embeddings_configured: boolean}>(base + '/status')});
  const [issue, setIssue] = useState('');
  async function act(path: string, method: 'post' | 'delete') {
    try {await api[method](path); setIssue(''); await query.refetch();} catch (e) {setIssue(error(e));}
  }
  return <section className="fb-knowledge"><h1>Documentos de Fibot</h1><p>Biblioteca compartida. Los documentos publicados se consultan cuando la pregunta necesita sus fuentes.</p>
    <Link to="/fibot/cargar">Cargar información</Link>
    {status.data && !status.data.embeddings_configured && <p role="status">Cloudflare no está configurado o falta confirmar su modalidad Free. La búsqueda textual del corpus existente sigue disponible.</p>}
    {query.isLoading && <p>Cargando biblioteca…</p>}{query.isError && <p role="alert">{error(query.error)}</p>}{issue && <p role="alert">{issue}</p>}
    {query.data?.length === 0 && <p>Todavía no hay documentos. Prepará un Markdown con el prompt de carga.</p>}
    {query.data?.map(doc => <article className="fb-library-card" key={doc.id}><h2>{doc.metadata.titulo}</h2>
      <p>{doc.metadata.producto} · {doc.metadata.tema} · Versión: {doc.metadata.version_producto || 'no indicada'}</p>
      <p>{doc.removed ? 'Retirado' : doc.published ? 'Publicado' : 'Sin publicar'} · Última carga: {doc.status} · {doc.done}/{doc.total} fragmentos</p>
      {doc.error && <p role="alert">{doc.error}</p>}<Link to={'/fibot/cargar?document=' + doc.id}>Ver o reemplazar</Link>
      {['fallido', 'interrumpido', 'esperando_cuota'].includes(doc.status) && <button onClick={() => act(base + '/jobs/' + doc.job_id + '/retry', 'post')}>Reintentar carga</button>}
      {!doc.removed && !working(doc.status) && <button onClick={() => {if (window.confirm('¿Retirar este documento de las búsquedas? Los extractos de respuestas anteriores se conservarán.')) void act(base + '/' + doc.id, 'delete');}}>Retirar del corpus</button>}
    </article>)}
  </section>;
}

function UploadRoute() {
  const [params] = useSearchParams();
  return <Upload key={params.get('document') || 'new'}/>;
}

function Upload() {
  const [params] = useSearchParams();
  const document = params.get('document');
  const prompt = useQuery({queryKey: ['fibot-normalization-prompt'], queryFn: () => get<{text: string; version: number}>(base + '/prompt')});
  const current = useQuery({queryKey: ['fibot-document', document], enabled: !!document, queryFn: () => get<{markdown: string}>(base + '/' + document)});
  const [markdown, setMarkdown] = useState('');
  const [preview, setPreview] = useState<Preview | null>(null);
  const [reviewed, setReviewed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [issue, setIssue] = useState('');
  const [jobId, setJobId] = useState<string | null>(null);
  const request = useRef<string | null>(null);
  const client = useQueryClient();
  useEffect(() => {if (current.data) {setMarkdown(current.data.markdown); setPreview(null); setReviewed(false); request.current = null;}}, [current.data]);
  const job = useQuery({queryKey: ['fibot-document-job', jobId], enabled: !!jobId, queryFn: () => get<Job>(base + '/jobs/' + jobId),
    refetchInterval: q => working(q.state.data?.status) || !q.state.data ? 2000 : false});
  function edit(value: string) {setMarkdown(value); setPreview(null); setReviewed(false); request.current = null; setJobId(null);}
  function download(text: string, name: string) {
    const url = URL.createObjectURL(new Blob([text], {type: 'text/markdown;charset=utf-8'}));
    const link = window.document.createElement('a'); link.href = url; link.download = name; link.click(); URL.revokeObjectURL(url);
  }
  async function inspect() {
    setBusy(true); setIssue('');
    try {setPreview((await api.post<Preview>(base + '/preview', {markdown})).data); setReviewed(false);}
    catch (e) {setIssue(error(e)); setPreview(null);} finally {setBusy(false);}
  }
  async function submit() {
    setBusy(true); setIssue('');
    try {
      request.current ??= requestId();
      const result = (await api.post<{id?: string; status: string}>(base, {markdown, reviewed, document_id: document, request_id: request.current})).data;
      setJobId(result.id || null); if (result.status === 'sin_cambios') setIssue('El documento ya estaba indexado: no se generaron nuevos embeddings.');
      await client.invalidateQueries({queryKey: ['fibot-documents']});
    } catch (e) {setIssue(error(e));} finally {setBusy(false);}
  }
  return <section className="fb-knowledge"><h1>{document ? 'Revisar o reemplazar documento' : 'Cargar información'}</h1>
    <p>Prepará la fuente en Codex o Claude con este prompt. Después subí el Markdown, revisá los extractos y confirmá la indexación.</p>
    {prompt.isError && <p role="alert">{error(prompt.error)}</p>}
    <details><summary>Prompt de preparación · versión {prompt.data?.version ?? '—'}</summary><pre>{prompt.data?.text}</pre></details>
    <div className="fb-knowledge-actions"><button disabled={!prompt.data} onClick={async () => {
      try {await navigator.clipboard.writeText(prompt.data!.text); setIssue('Prompt copiado.');}
      catch {setIssue('No se pudo copiar. Usá Descargar prompt.');}
    }}>Copiar prompt</button>
      <button disabled={!prompt.data} onClick={() => download(prompt.data!.text, 'fibot-preparar-documento.md')}>Descargar prompt</button></div>
    {current.isError && <p role="alert">{error(current.error)}</p>}
    <label>Archivo Markdown<input type="file" accept=".md,text/markdown,text/plain" onChange={async event => {
      const file = event.target.files?.[0]; if (!file) return;
      if (file.size > 524288) {setIssue('El archivo supera 512 KiB. Dividilo por temas.'); return;}
      try {edit(new TextDecoder('utf-8', {fatal: true}).decode(await file.arrayBuffer())); setIssue('');} catch {setIssue('El archivo debe estar codificado en UTF-8.');}
    }}/></label>
    <label>Contenido y metadatos<textarea className="fb-document-editor" value={markdown} onChange={e => edit(e.target.value)} spellCheck={false} placeholder="---\nschema_version: 1\n..."/></label>
    <button disabled={busy || !markdown.trim()} onClick={inspect}>Validar y ver extractos</button>
    {issue && <p role="status">{issue}</p>}
    {preview && <div><h2>Revisión</h2><p><strong>{preview.metadata.titulo}</strong> · Producto: {preview.metadata.producto} · {preview.metadata.tema}</p>
      <p>Versión: {preview.metadata.version_producto || 'no indicada'} · {preview.chunks.length} fragmentos · {preview.estimated_tokens} tokens estimados</p>
      <p>Corregí el producto u otros metadatos en el encabezado si no corresponden y volvé a validar.</p>
      {preview.metadata.incidencias_conversion.map((issue, i) => <p role="alert" key={i}>Revisar: {issue}</p>)}
      <details><summary>Documento completo</summary><pre>{preview.body}</pre></details>
      {preview.chunks.map(chunk => <details key={chunk.position}><summary>{chunk.position + 1}. {chunk.section} · {chunk.tokens} tokens estimados</summary><pre>{chunk.text}</pre></details>)}
      <label><input type="checkbox" checked={reviewed} onChange={e => setReviewed(e.target.checked)}/> Revisé contenido, producto e incidencias de conversión.</label>
      <button disabled={!reviewed || busy || working(job.data?.status)} onClick={submit}>Indexar documento</button></div>}
    {job.isError && <p role="alert">No se pudo consultar el progreso. Podés revisarlo desde Documentos.</p>}
    {job.data && <p role="status">Carga {job.data.status} · {job.data.done}/{job.data.total} fragmentos. {job.data.error} <Link to="/fibot/documentos">Ver biblioteca</Link></p>}
  </section>;
}

type TurnMetrics = {
  turns: number; statuses: Record<string, number>; tokens: number; missing_usage: number;
  tokens_per_turn: number | null; p95_ms: number | null; timed_turns: number; errors: number; index_requests: number;
};
type HistoryMetrics = TurnMetrics & {
  versions: Record<string, TurnMetrics>; ratings: Record<string, number>; pending_reviews: number;
};

function Metrics() {
  const [open, setOpen] = useState(false);
  const query = useQuery({queryKey: ['fibot-ratings', 'metrics'], enabled: open,
    queryFn: () => get<HistoryMetrics>('/fibot/metrics')});
  const data = query.data;
  return <details onToggle={event => setOpen(event.currentTarget.open)}>
    <summary>Rendimiento y valoraciones de los últimos 50 turnos finalizados</summary>
    {query.isLoading && <p role="status">Cargando métricas…</p>}
    {query.isError && <p role="alert">{error(query.error)} <button onClick={() => query.refetch()}>Reintentar</button></p>}
    {data && (data.turns === 0 ? <p>Todavía no hay turnos finalizados.</p> : <>
      <p>{data.turns} turnos · {data.ratings.up ?? 0} votos útiles · {data.ratings.down ?? 0} votos negativos · {data.pending_reviews} revisiones pendientes</p>
      {Object.entries(data.versions).map(([version, group]) => <article className="fb-review-card" key={version}>
        <strong>FiBot · {version} · {group.turns} turnos</strong>
        <p>{group.statuses.done ?? 0} completos · {group.statuses.partial ?? 0} parciales · {group.statuses.failed ?? 0} fallidos · {group.statuses.cancelled ?? 0} cancelados</p>
        <p>{group.p95_ms === null ? 'Sin tiempos disponibles' :
          'El 95 % terminó en ' + (group.p95_ms / 1000).toLocaleString('es-AR') + ' s o menos (' + group.timed_turns + ' medidos)'}
          {' · '}{group.errors} errores de proveedor
          {version !== 'sin versión' && version !== '1.0' && ' · ' + group.index_requests + ' solicitudes al Indexer'}</p>
        <p>{group.tokens.toLocaleString('es-AR')} tokens de chat informados
          {' · '}{group.tokens_per_turn === null ? 'Promedio sin datos completos' : group.tokens_per_turn.toLocaleString('es-AR') + ' por turno'}
          {group.missing_usage > 0 && ' · ' + group.missing_usage + ' solicitudes sin consumo informado'}</p>
      </article>)}
      <small>El estado completo indica que el turno terminó. La exactitud se comprueba con los casos de evaluación.</small>
    </>)}
  </details>;
}

function History() {
  const chats = useQuery({queryKey: ['fibot-chats'], queryFn: () => get<{id: number; title: string}[]>('/fibot/chats')});
  return <section className="fb-knowledge"><h1>Historial compartido</h1><Metrics/><RatedResponses openTurn={(id) => {window.location.href = '/fibot?chat=' + id;}}/>
    {chats.isError && <p role="alert">{error(chats.error)}</p>}{chats.data?.map(chat => <p key={chat.id}><Link to={'/fibot?chat=' + chat.id}>{chat.title}</Link></p>)}</section>;
}

export default function FibotWorkspace() {
  return <div className="fb-workspace"><nav className="fb-workspace-nav" aria-label="Secciones de Fibot">
    <NavLink to="/fibot" end>Chat</NavLink><NavLink to="/fibot/cargar">Cargar información</NavLink>
    <NavLink to="/fibot/documentos">Documentos</NavLink><NavLink to="/fibot/historial">Historial</NavLink></nav>
    <Routes><Route index element={<Chat/>}/><Route path="cargar" element={<UploadRoute/>}/><Route path="documentos" element={<Library/>}/><Route path="historial" element={<History/>}/></Routes></div>;
}
