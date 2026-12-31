import { CheckCircle2, ChartNoAxesCombined, Monitor, ShieldCheck, Wrench, BriefcaseBusiness } from 'lucide-react';
import type { ReportTemplate } from '../../types';

const icons = { executive: BriefcaseBusiness, security: ShieldCheck, patches: Wrench, agent: Monitor, trend: ChartNoAxesCombined };

export function TemplateSelector({ templates, active, onSelect }: {
  templates: ReportTemplate[];
  active: string;
  onSelect: (template: ReportTemplate) => void;
}) {
  return <section className="space-y-2">
    <h2 className="text-sm font-semibold text-surface-200">¿Qué necesitás comunicar?</h2>
    <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-5">
      {templates.map(template => {
        const Icon = icons[template.id as keyof typeof icons] ?? ShieldCheck;
        const selected = active === template.id;
        return <button type="button" key={template.id} aria-pressed={selected} onClick={() => onSelect(template)}
          className={'rounded-xl border p-3 text-left transition-colors ' + (selected
            ? 'border-cyan-500 bg-cyan-500/10' : 'border-surface-700 bg-surface-800/40 hover:border-surface-500')}>
          <span className="flex items-center justify-between text-cyan-300"><Icon size={18} />
            {selected && <CheckCircle2 size={15} />}</span>
          <strong className="block text-sm text-surface-100 mt-2">{template.name}</strong>
          <span className="block text-xs text-surface-400 mt-1">{template.description}</span>
        </button>;
      })}
    </div>
  </section>;
}
