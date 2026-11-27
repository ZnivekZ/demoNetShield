import { useEffect, useRef, useState } from 'react';
import axios from 'axios';
import { api } from '../../services/api';

const MAX_SECONDS = 60;
const formats = ['audio/webm;codecs=opus', 'audio/mp4', 'audio/ogg;codecs=opus', 'audio/webm'];
type Phase = 'idle' | 'permission' | 'recording' | 'transcribing';
type Session = {
  controller: AbortController;
  stream?: MediaStream;
  recorder?: MediaRecorder;
  clock?: number;
  deadline?: number;
};

function release(session: Session) {
  window.clearInterval(session.clock);
  window.clearTimeout(session.deadline);
  if (session.recorder?.state === 'recording') session.recorder.stop();
  session.stream?.getTracks().forEach(track => track.stop());
}

function errorMessage(error: unknown) {
  if (axios.isAxiosError(error)) {
    const retry = error.response?.headers['retry-after'];
    if (error.response?.status === 429 && retry) {
      const wait = /^\d+$/.test(retry) ? `en ${retry} s` : `a partir de ${retry}`;
      return `Se alcanzó la cuota de Groq. Podés volver a dictar ${wait}.`;
    }
    return typeof error.response?.data?.detail === 'string' ? error.response.data.detail
      : 'No se pudo transcribir el audio. Volvé a intentar.';
  }
  if (error instanceof DOMException && error.name === 'NotAllowedError') {
    return 'Habilitá el permiso de micrófono en el navegador para dictar.';
  }
  return 'No se pudo grabar. Comprobá que el micrófono esté disponible.';
}

export function useDictation(append: (text: string) => void) {
  const [phase, setPhase] = useState<Phase>('idle');
  const [seconds, setSeconds] = useState(0);
  const [error, setError] = useState('');
  const current = useRef<Session | null>(null);
  const format = typeof MediaRecorder !== 'undefined' && formats.find(type => MediaRecorder.isTypeSupported(type));
  const unavailable = !window.isSecureContext ? 'Para dictar, abrí NetShield por HTTPS o en localhost.'
    : !navigator.mediaDevices?.getUserMedia || !format ? 'Este navegador no admite la grabación de audio.' : '';

  useEffect(() => () => {
    if (current.current) {
      current.current.controller.abort();
      release(current.current);
      current.current = null;
    }
  }, []);

  function cancel() {
    const session = current.current;
    current.current = null;
    if (session) {
      session.controller.abort();
      release(session);
    }
    setPhase('idle');
  }

  function stop() {
    const recorder = current.current?.recorder;
    if (recorder?.state === 'recording') recorder.stop();
  }

  async function start() {
    if (current.current || !format || unavailable) return;
    const session: Session = {controller: new AbortController()};
    current.current = session;
    setError('');
    setSeconds(0);
    setPhase('permission');
    try {
      session.stream = await navigator.mediaDevices.getUserMedia({audio: true});
      if (current.current !== session) {
        release(session);
        return;
      }
      const recorder = new MediaRecorder(session.stream, {mimeType: format, audioBitsPerSecond: 64000});
      session.recorder = recorder;
      const chunks: Blob[] = [];
      recorder.ondataavailable = event => { if (event.data.size) chunks.push(event.data); };
      recorder.onerror = () => {
        if (current.current !== session) return;
        cancel();
        setError('Se interrumpió la grabación. Comprobá el micrófono y volvé a intentar.');
      };
      recorder.onstop = async () => {
        if (current.current !== session) return;
        release(session);
        setPhase('transcribing');
        try {
          const mime = recorder.mimeType.split(';')[0];
          const audio = new Blob(chunks, {type: mime});
          if (!audio.size) {
            setError('La grabación está vacía. Probá dictar de nuevo.');
            return;
          }
          const response = await api.post<{text: string}>('/fibot/transcriptions', audio, {
            headers: {'Content-Type': mime}, timeout: 45000, signal: session.controller.signal,
          });
          if (current.current === session) append(response.data.text);
        } catch (cause) {
          if (current.current === session) setError(errorMessage(cause));
        } finally {
          if (current.current === session) {
            current.current = null;
            setPhase('idle');
          }
        }
      };
      recorder.start();
      const started = Date.now();
      session.clock = window.setInterval(() => setSeconds(Math.min(MAX_SECONDS, Math.floor((Date.now() - started) / 1000))), 250);
      session.deadline = window.setTimeout(stop, MAX_SECONDS * 1000);
      setPhase('recording');
    } catch (cause) {
      if (current.current === session) {
        cancel();
        setError(errorMessage(cause));
      }
    }
  }
  return {phase, seconds, unavailable, error, start, stop, cancel, maxSeconds: MAX_SECONDS};
}
