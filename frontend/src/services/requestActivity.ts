let pending = 0;
const listeners = new Set<() => void>();

function emit() {
  listeners.forEach(listener => listener());
}

export function beginRequest() {
  pending += 1;
  emit();
}

export function endRequest() {
  pending = Math.max(0, pending - 1);
  emit();
}

export function subscribeRequestActivity(listener: () => void) {
  listeners.add(listener);
  return () => { listeners.delete(listener); };
}

export function getPendingRequests() {
  return pending;
}
