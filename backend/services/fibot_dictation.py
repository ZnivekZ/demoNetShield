"""Transcripción de clips del navegador. El audio solo vive durante la solicitud."""
import httpx
from fastapi import HTTPException, Request

from services.groq_service import GROQ_BASE_URL
from services.groq_usage import record_audio_request, record_quota_headers


MAX_AUDIO_BYTES = 1024 * 1024
AUDIO_TYPES = {"audio/webm": "webm", "audio/mp4": "mp4", "audio/ogg": "ogg"}


def matches_container(content: bytearray, extension: str) -> bool:
    if extension == "mp4":
        return content[4:8] == b"ftyp"
    if extension == "ogg":
        return content.startswith(b"OggS")
    return content.startswith(bytes.fromhex("1a45dfa3"))


async def transcribe_clip(request: Request, api_key: str) -> str:
    if not api_key:
        raise HTTPException(503, "Falta configurar Groq para usar el dictado.")
    mime = request.headers.get("content-type", "").partition(";")[0].strip().lower()
    extension = AUDIO_TYPES.get(mime)
    if not extension:
        raise HTTPException(415, "Formato de audio incompatible.")
    audio = bytearray()
    async for chunk in request.stream():
        if len(audio) + len(chunk) > MAX_AUDIO_BYTES:
            raise HTTPException(413, "El audio es demasiado grande. Probá un dictado más corto.")
        audio.extend(chunk)
    if not audio or not matches_container(audio, extension):
        raise HTTPException(422, "No se recibió una grabación válida.")
    try:
        async with httpx.AsyncClient(timeout=35) as client:
            response = await client.post(
                f"{GROQ_BASE_URL}/audio/transcriptions",
                headers={"Authorization": f"Bearer {api_key}"},
                data={"model": "whisper-large-v3", "language": "es", "response_format": "json"},
                files={"file": (f"dictado.{extension}", bytes(audio), mime)},
            )
    except httpx.TimeoutException:
        raise HTTPException(504, "Groq tardó demasiado en transcribir. Volvé a intentar.") from None
    except httpx.RequestError:
        raise HTTPException(502, "No se pudo conectar con Groq.") from None
    if response.status_code == 429:
        retry = response.headers.get("retry-after")
        raise HTTPException(429, "Se alcanzó la cuota de dictado de Groq.",
                            headers={"Retry-After": retry} if retry else {})
    if response.status_code in (400, 413, 415, 422):
        raise HTTPException(422, "Groq no pudo leer la grabación. Probá grabar de nuevo.")
    if not response.is_success:
        raise HTTPException(502, "Groq no pudo completar la transcripción.")
    await record_quota_headers("whisper-large-v3", response.headers)
    await record_audio_request("whisper-large-v3", len(audio))
    try:
        payload = response.json()
    except ValueError:
        raise HTTPException(502, "Groq devolvió una respuesta inválida.") from None
    text = payload.get("text") if isinstance(payload, dict) else None
    if not isinstance(text, str) or not text.strip():
        raise HTTPException(422, "No se reconoció voz en la grabación.")
    return text.strip()
