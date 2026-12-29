import type { ActionState } from './actionScenes';

export function turnState(status?: string): ActionState | undefined {
  switch (status) {
    case 'running': return 'proceso';
    case 'done': return 'exito';
    case 'failed': return 'error';
    case 'cancelled': return 'cancelado';
  }
}

type Mutation = { status: 'idle' | 'pending' | 'success' | 'error' };

export function mutationState(mutation: Mutation, valid = true) {
  switch (mutation.status) {
    case 'pending': return 'proceso';
    case 'error': return 'error';
    case 'success': return valid ? 'exito' : 'error';
  }
}

// MITRE y Diagnóstico devuelven el identificador antes de terminar el trabajo.
// Durante la primera recarga puede seguir visible el resultado de la ejecución anterior.
type Run = { id: number; status: 'running' | 'completed' | 'failed' };
type RunQuery = { data?: { data: Run | null }; isError: boolean; isFetching: boolean };

export function runState(
  start: Mutation & { data?: { data: { id: number } | null; success: boolean } },
  latest: RunQuery,
  historical?: RunQuery,
) {
  if (start.status === 'pending') return 'proceso';
  const query = historical ?? latest;
  const run = query.data?.data;
  if (!historical) {
    if (start.status === 'error' || (start.status === 'success' && !start.data?.success)) return 'error';
    const newId = start.data?.data?.id;
    if (newId && (!run || run.id < newId)) return query.isFetching ? 'proceso' : undefined;
  }
  if (query.isError) return;
  switch (run?.status) {
    case 'running': return 'proceso';
    case 'completed': return 'exito';
    case 'failed': return 'error';
  }
}
