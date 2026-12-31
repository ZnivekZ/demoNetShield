import { Link } from 'react-router-dom';
import { FileText } from 'lucide-react';
import type { ReportScope } from '../../types';

export function ReportLink({ scope, day }: { scope: ReportScope; day?: string }) {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(scope)) {
    if (value) params.set(key, String(value));
  }
  if (day) params.set('day', day);
  return <Link to={'/reports?' + params} className="inline-flex items-center gap-1 text-xs text-cyan-300 hover:underline">
    <FileText size={14} /> Crear informe
  </Link>;
}
