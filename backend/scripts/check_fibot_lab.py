"""Bounded integration check. No live calls unless --live; never executes console commands."""
import argparse
import asyncio
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


async def check(args):
    from config import get_settings
    from database import init_db, close_db
    from services import fibot_cloudflare as cf, rag
    from services.fibot import ask_groq
    import rag_database
    import httpx
    settings = get_settings()
    report = {'live': args.live, 'checks': [], 'note': 'No se comprueba la calidad técnica de las respuestas.'}
    configured = {'groq': bool(settings.groq_api_key), 'cloudflare': cf.configured(),
                  'postgres': settings.rag_enabled and bool(settings.rag_database_url),
                  'wazuh': bool(settings.wazuh_password)}
    report['configured'] = configured
    if not args.live:
        report['checks'] = [{'name': name, 'status': 'no_ejecutado'} for name in configured]
        return report
    await init_db()
    async def run(name, operation):
        try:
            detail = await operation()
            report['checks'].append({'name': name, 'status': 'aprobado', 'detail': detail})
        except Exception as exc:
            report['checks'].append({'name': name, 'status': 'fallido', 'error_type': type(exc).__name__})
    try:
        if configured['postgres']:
            async def postgres():
                data = await rag.status()
                if not data['available']:
                    raise ValueError('Base no disponible')
                return {'documents': data['documents']}
            await run('postgres', postgres)
        if configured['cloudflare']:
            async def embedding():
                vectors = await cf.embed(['Wazuh event logging'], 'consulta')
                return {'dimensions': len(vectors[0])}
            await run('bge-m3', embedding)
        for provider in ('groq', 'cloudflare'):
            if not configured[provider]:
                report['checks'].append({'name': provider, 'status': 'no_ejecutado'})
                continue
            async def chat(provider=provider):
                payload = {'model': ('openai/' if provider == 'groq' else '@cf/openai/') + 'gpt-oss-20b',
                    'messages': [{'role': 'user', 'content': 'Llamá comprobar con value=ok.'}],
                    'tools': [{'type': 'function', 'function': {'name': 'comprobar', 'description': 'Herramienta de prueba sin ejecución.',
                        'parameters': {'type': 'object', 'properties': {'value': {'type': 'string'}}, 'required': ['value'], 'additionalProperties': False}}}],
                    'tool_choice': 'required', 'reasoning_effort': 'low', 'max_completion_tokens': 256}
                reply, usage = await (ask_groq(payload, wait_for_quota=False) if provider == 'groq' else cf.chat(payload))
                calls = reply.get('tool_calls', [])
                if not calls or calls[0]['function']['name'] != 'comprobar' or json.loads(calls[0]['function']['arguments']).get('value') != 'ok':
                    raise ValueError('Contrato de herramienta inválido')
                return {'tool_call_valid': True, 'tokens': usage.get('tokens'), 'executed_tools': 0}
            await run(provider, chat)
        if args.wazuh and configured['wazuh']:
            async def wazuh():
                # Same TLS behavior as the existing Manager client, no mock data.
                async with httpx.AsyncClient(verify=False, timeout=20) as client:
                    auth = await client.post(settings.wazuh_base_url + '/security/user/authenticate',
                        auth=(settings.wazuh_user, settings.wazuh_password))
                    auth.raise_for_status()
                    token = auth.json()['data']['token']
                    response = await client.get(settings.wazuh_base_url + '/manager/info', headers={'Authorization': 'Bearer ' + token})
                    response.raise_for_status()
                    info = response.json()['data']['affected_items']
                    return {'versions': [i.get('version') for i in info]}
            await run('wazuh-manager', wazuh)
        return report
    finally:
        await rag_database.close()
        await close_db()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--live', action='store_true')
    parser.add_argument('--wazuh', action='store_true', help='También leer versión instalada mediante API Manager')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = asyncio.run(check(args))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, ensure_ascii=False) + '\n')
    print(f'Informe guardado en {args.output}; sin claves ni tokens de autenticación.')
    return 1 if any(c['status'] == 'fallido' for c in result['checks']) else 0


if __name__ == '__main__':
    raise SystemExit(main())
