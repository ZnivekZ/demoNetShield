import { useState } from 'react';
import { useInfiniteQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { api } from '../../services/api';

export type Rating = 'up' | 'down';
type RatedTurn = {id: number; chat_id: number; prompt: string; created: string; feedback_id: number; user_id: number; reason: string | null; comment: string; review_status: string; review_note: string};
type RatingPage = {items: RatedTurn[]; next: number | null};
const reasons = [{value: 'fuente_equivocada', label: 'Fuente equivocada'}, {value: 'dato_incorrecto', label: 'Dato incorrecto'}, {value: 'falto_informacion', label: 'Faltó información'}];
const choices = [{value: 'up', icon: '👍', label: 'Me sirvió'}, {value: 'down', icon: '👎', label: 'No me sirvió'}] as const;

export function RatingButtons({chat, turn, rating, reason, comment}: {chat: number; turn: number; rating: Rating | null; reason?: string | null; comment?: string}) {
  const client = useQueryClient();
  const vote = useMutation({
    mutationFn: (body: {rating: Rating | null; reason?: string | null; comment?: string}) => api.put(`/fibot/chats/${chat}/turns/${turn}/rating`, body),
    onSuccess: () => Promise.all([client.invalidateQueries({queryKey: ['fibot-turns', chat]}), client.invalidateQueries({queryKey: ['fibot-ratings']})]),
  });
  return <div className="fb-feedback"><div className="fb-vote" role="group" aria-label="Valorar esta respuesta">
    {choices.map(({value, icon, label}) => <button type="button" key={value} aria-label={label} aria-pressed={rating === value} disabled={vote.isPending}
      title={rating === value ? 'Retirar valoración' : label} onClick={() => vote.mutate({rating: rating === value ? null : value})}><span aria-hidden="true">{icon}</span></button>)}
    {vote.isError && <small role="alert">No se pudo guardar el voto. Volvé a intentar.</small>}</div>
    {rating === 'down' && <form key={`${reason}-${comment}`} className="fb-feedback-form" onSubmit={event => {
      event.preventDefault(); const fields = new FormData(event.currentTarget);
      vote.mutate({rating: 'down', reason: String(fields.get('reason') || '') || null, comment: String(fields.get('comment') || '')});
    }}><label>Motivo opcional<select name="reason" defaultValue={reason || ''}><option value="">Sin motivo</option>{reasons.map(r => <option key={r.value} value={r.value}>{r.label}</option>)}</select></label>
      <label>Comentario<textarea name="comment" defaultValue={comment || ''} maxLength={2000} placeholder="Qué faltó o qué habría que corregir"/></label>
      <button disabled={vote.isPending}>Guardar detalle</button></form>}
  </div>;
}

export function RatedResponses({openTurn}: {openTurn: (chat: number, turn: number) => void}) {
  const client = useQueryClient();
  const [open, setOpen] = useState(false);
  const [filter, setFilter] = useState<Rating>('down');
  const [issue, setIssue] = useState('');
  const results = useInfiniteQuery({queryKey: ['fibot-ratings', filter], enabled: open, initialPageParam: null as number | null,
    queryFn: async ({pageParam}) => (await api.get<RatingPage>('/fibot/ratings', {params: {rating: filter, before: pageParam}})).data,
    getNextPageParam: page => page.next ?? undefined});
  return <details onToggle={event => setOpen(event.currentTarget.open)}><summary>Respuestas valoradas · revisión compartida</summary>
    <select aria-label="Filtrar por valoración" value={filter} onChange={e => setFilter(e.target.value as Rating)}>{choices.map(c => <option key={c.value} value={c.value}>{c.icon} {c.label}</option>)}</select>
    {results.isLoading && <p role="status">Cargando valoraciones…</p>}{results.isError && <p role="alert">No se pudieron cargar las valoraciones. <button onClick={() => results.refetch()}>Reintentar</button></p>}
    {results.data?.pages[0].items.length === 0 && <p>Sin respuestas con esta valoración.</p>}{issue && <p role="alert">{issue}</p>}
    {results.data?.pages.flatMap(page => page.items).map(turn => <article className="fb-review-card" key={turn.feedback_id}>
      <button onClick={() => openTurn(turn.chat_id, turn.id)}>{turn.prompt}</button><small>{new Date(turn.created).toLocaleString('es-AR')} · Usuario {turn.user_id}</small>
      <p>{reasons.find(r => r.value === turn.reason)?.label || 'Sin motivo'} · {turn.comment}</p>
      <form onSubmit={async event => {
        event.preventDefault(); const data = new FormData(event.currentTarget);
        try {await api.put(`/fibot/ratings/${turn.feedback_id}/review`, {status: data.get('status'), note: data.get('note')}); await client.invalidateQueries({queryKey: ['fibot-ratings']}); setIssue('');}
        catch {setIssue('No se pudo guardar la revisión.');}
      }}><select name="status" defaultValue={turn.review_status} aria-label="Estado de revisión"><option value="pendiente">Pendiente</option><option value="revisado">Revisado</option><option value="cambio_aplicado">Cambio aplicado</option><option value="reevaluado">Reevaluado</option></select>
        <textarea name="note" defaultValue={turn.review_note} maxLength={2000} aria-label="Nota de revisión"/><button>Guardar revisión</button></form>
      <button onClick={async () => {
        try {const {data} = await api.get(`/fibot/ratings/${turn.feedback_id}/evaluation`); const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], {type: 'application/json'})); const a = document.createElement('a'); a.href = url; a.download = `fibot-evaluacion-${turn.id}.json`; a.click(); URL.revokeObjectURL(url);}
        catch {setIssue('No se pudo exportar el caso.');}
      }}>Exportar caso para evaluación</button></article>)}
    {results.hasNextPage && <button disabled={results.isFetchingNextPage} onClick={() => results.fetchNextPage()}>Ver más</button>}
  </details>;
}
