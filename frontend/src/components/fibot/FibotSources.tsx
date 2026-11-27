import { useState } from 'react';

export type DocumentSource = {citation_id: string; title: string; section: string; excerpt: string; product: string; version?: string | null; url?: string | null; origin: string};
export function SourceCard({source}: {source: DocumentSource}) {
  const url = source.url && /^https?:\/\//i.test(source.url) ? source.url : null;
  return <article className="fb-source-card"><strong>{source.title}</strong><small>{source.product} · {source.section} · Versión: {source.version || 'no indicada'}</small>
    <pre>{source.excerpt}</pre><small>{source.origin}</small>{url && <a href={url} target="_blank" rel="noreferrer">Abrir fuente original</a>}</article>;
}

export function FibotAnswer({answer, sources}: {answer: string; sources: DocumentSource[]}) {
  const [opened, setOpened] = useState<string | null>(null);
  const unique = [...new Map(sources.map(source => [source.citation_id, source])).values()];
  const inline = (text: string) => text.split(/(\[D[a-zA-Z0-9_-]+\])/g).map((part, i) => {
    const source = unique.find(s => '[' + s.citation_id + ']' === part);
    return source ? <button className="fb-citation" key={i} onClick={() => setOpened(opened === source.citation_id ? null : source.citation_id)}
      aria-expanded={opened === source.citation_id} title={source.title}>Fuente {unique.indexOf(source) + 1}</button> : part;
  });
  const blocks = answer.split(/(```[\s\S]*?```)/g);
  const source = unique.find(s => s.citation_id === opened);
  return <div className="fb-answer" aria-live="polite">{blocks.map((block, i) => block.startsWith('```')
    ? <div className="fb-suggested-command" key={i}><small>Texto o comando sugerido · no ejecutado</small><pre>{block.replace(/^```[^\n]*\n?/, '').replace(/```$/, '')}</pre>
        <button onClick={() => navigator.clipboard.writeText(block.replace(/^```[^\n]*\n?/, '').replace(/```$/, '')).catch(() => undefined)}>Copiar</button></div>
    : <p key={i}>{inline(block)}</p>)}{source && <SourceCard source={source}/>}</div>;
}

export function DocumentResults({sources, notice, answer}: {sources: DocumentSource[]; notice?: string | null; answer: string}) {
  return <section className="fb-document-results"><strong>Documentación recuperada · {sources.length} extractos</strong>
    {notice && <p role="status">{notice}</p>}{!sources.length && <p>No se encontraron extractos suficientes para esta búsqueda.</p>}
    {sources.map(source => <details key={source.citation_id}><summary>{answer.includes('[' + source.citation_id + ']') ? 'Citada' : 'Disponible en el contexto'} · {source.title} · {source.section}</summary><SourceCard source={source}/></details>)}
  </section>;
}
