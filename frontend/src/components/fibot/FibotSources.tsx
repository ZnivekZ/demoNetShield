import { createElement, useMemo, useState, type ReactNode } from 'react';
import MarkdownIt from 'markdown-it';
import type Token from 'markdown-it/lib/token.mjs';

export type DocumentSource = {citation_id: string; title: string; section: string; excerpt: string; product: string; version?: string | null; url?: string | null; origin: string};

const markdown = new MarkdownIt({html: false, linkify: true, breaks: true});
const citationPattern = /(\[D[a-zA-Z0-9_-]+\])/g;
const allowedTags = new Set(['p', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'strong', 'em', 's',
  'blockquote', 'ul', 'ol', 'li', 'table', 'thead', 'tbody', 'tr', 'th', 'td']);

export function SourceCard({source}: {source: DocumentSource}) {
  const url = source.url && /^https?:\/\//i.test(source.url) ? source.url : null;
  return <article className="fb-source-card"><strong>{source.title}</strong><small>{source.product} · {source.section} · Versión: {source.version || 'no indicada'}</small>
    <pre>{source.excerpt}</pre><small>{source.origin}</small>{url && <a href={url} target="_blank" rel="noreferrer">Abrir fuente original</a>}</article>;
}

function SuggestedCode({code, language}: {code: string; language?: string}) {
  const content = code.replace(/\n$/, '');
  return <div className="fb-suggested-command"><div className="fb-code-heading">
    <small>Texto o comando sugerido · no ejecutado</small>{language && <span>{language}</span>}
    <button type="button" onClick={() => navigator.clipboard?.writeText(content).catch(() => undefined)}>Copiar</button>
  </div><pre><code>{content}</code></pre></div>;
}

export function FibotAnswer({answer, sources}: {answer: string; sources: DocumentSource[]}) {
  const [opened, setOpened] = useState<string | null>(null);
  const unique = [...new Map(sources.map(source => [source.citation_id, source])).values()];
  const byCitation = new Map(unique.map((source, index) => [source.citation_id, {source, index}]));
  const tokens = useMemo(() => markdown.parse(answer, {}), [answer]);

  const inlineText = (content: string, key: string): ReactNode[] => content.split(citationPattern).map((part, index) => {
    const match = /^\[(D[a-zA-Z0-9_-]+)\]$/.exec(part);
    const cited = match && byCitation.get(match[1]);
    return cited ? <button type="button" className="fb-citation" key={key + '-' + index}
      onClick={() => setOpened(current => current === cited.source.citation_id ? null : cited.source.citation_id)}
      aria-expanded={opened === cited.source.citation_id} title={cited.source.title}>Fuente {cited.index + 1}</button>
      : part;
  });

  const render = (items: Token[], start = 0, closing?: string): [ReactNode[], number] => {
    const result: ReactNode[] = [];
    for (let index = start; index < items.length; index += 1) {
      const token = items[index];
      if (token.type === closing) return [result, index + 1];
      const key = `${start}-${index}`;
      if (token.type.endsWith('_open')) {
        const [children, next] = render(items, index + 1, token.type.replace(/_open$/, '_close'));
        const tag = token.tag;
        if (token.hidden) result.push(<span key={key}>{children}</span>);
        else if (token.type === 'link_open') {
          const href = token.attrGet('href') || '';
          result.push(/^https?:\/\//i.test(href)
            ? <a key={key} href={href} target="_blank" rel="noopener noreferrer">{children}</a>
            : <span key={key}>{children}</span>);
        } else if (tag === 'table') result.push(<div className="fb-answer-table" key={key}><table>{children}</table></div>);
        else if (allowedTags.has(tag)) result.push(createElement(tag, {key,
          ...(tag === 'ol' && token.attrGet('start') ? {start: Number(token.attrGet('start'))} : {})}, children));
        else result.push(<span key={key}>{children}</span>);
        index = next - 1;
      } else if (token.type === 'inline') result.push(<span key={key} className="fb-answer-inline">{render(token.children || [])[0]}</span>);
      else if (token.type === 'text' || token.type === 'html_inline' || token.type === 'html_block') result.push(...inlineText(token.content, key));
      else if (token.type === 'code_inline') result.push(<code key={key}>{token.content}</code>);
      else if (token.type === 'fence' || token.type === 'code_block') result.push(
        <SuggestedCode key={key} code={token.content} language={token.info.trim().split(/\s+/)[0] || undefined}/>);
      else if (token.type === 'softbreak' || token.type === 'hardbreak') result.push(<br key={key}/>);
      else if (token.type === 'hr') result.push(<hr key={key}/>);
      else if (token.type === 'image') result.push(<span key={key}>[Imagen: {token.content || 'sin descripción'}]</span>);
    }
    return [result, items.length];
  };

  const source = unique.find(item => item.citation_id === opened);
  return <div className="fb-answer" aria-live="polite"><div className="fb-answer-content">{render(tokens)[0]}</div>
    {source && <SourceCard source={source}/>}</div>;
}

export function DocumentResults({sources, notice, answer}: {sources: DocumentSource[]; notice?: string | null; answer: string}) {
  return <section className="fb-document-results"><strong>Documentación recuperada · {sources.length} extractos</strong>
    {notice && <p role="status">{notice}</p>}{!sources.length && <p>No se encontraron extractos suficientes para esta búsqueda.</p>}
    {sources.map(source => <details key={source.citation_id}><summary>{answer.includes('[' + source.citation_id + ']') ? 'Citada' : 'Disponible en el contexto'} · {source.title} · {source.section}</summary><SourceCard source={source}/></details>)}
  </section>;
}
