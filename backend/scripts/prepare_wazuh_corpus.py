"""Explicit one-shot download of a small official corpus; never runs in the API.

Preparation dependencies: pip install -r scripts/requirements-rag-tools.txt
Run from backend: python scripts/prepare_wazuh_corpus.py --output ../corpus/wazuh/evaluation
"""
import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import re
import sys
from urllib.parse import urljoin

import httpx
import yaml
from bs4 import BeautifulSoup
from markdownify import markdownify

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from services.rag_documents import parse

SOURCES = {
    "event_logging": "user-manual/manager/event-logging.html",
    "alert_management": "user-manual/manager/alert-management.html",
    "log_collection": "user-manual/capabilities/log-data-collection/monitoring-log-files.html",
    "decoders": "user-manual/ruleset/decoders/index.html",
    "rules": "user-manual/ruleset/rules/index.html",
    "manager_api": "user-manual/api/index.html",
    "indexer_api": "user-manual/indexer-api/index.html",
    "inventory": "user-manual/capabilities/system-inventory/index.html",
    "vulnerabilities": "user-manual/capabilities/vulnerability-detection/index.html",
}

EXTRA_SOURCES = {
    "rules_syntax": "user-manual/ruleset/ruleset-xml-syntax/rules.html",
    "decoders_syntax": "user-manual/ruleset/ruleset-xml-syntax/decoders.html",
    "rules_testing": "user-manual/ruleset/testing.html",
    "localfile_reference": "user-manual/reference/ossec-conf/localfile.html",
    "default_rules": "user-manual/ruleset/rules/default.html",
    "ruleset_overview": "user-manual/ruleset/index.html",
    "rules_classification": "user-manual/ruleset/rules/rules-classification.html",
    "regex_syntax": "user-manual/ruleset/ruleset-xml-syntax/regex.html",
    "pcre2_syntax": "user-manual/ruleset/ruleset-xml-syntax/pcre2.html",
    "json_decoder": "user-manual/ruleset/decoders/json-decoder.html",
    "fim_overview": "user-manual/capabilities/file-integrity/index.html",
    "sca_overview": "user-manual/capabilities/sec-config-assessment/index.html",
    "active_response_overview": "user-manual/capabilities/active-response/index.html",
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--documentation-version", default="current", help="Versión del sitio oficial, no del lab")
    parser.add_argument("--from-cache", action="store_true", help="Reconvertir los HTML originales sin descargarlos")
    parser.add_argument("--only", nargs="+", choices=sorted(SOURCES | EXTRA_SOURCES),
                        help="Preparar solo estas fuentes; por defecto se usan las nueve fuentes iniciales")
    args = parser.parse_args()
    if not re.fullmatch(r"current|\d+\.\d+(?:\.\d+)?", args.documentation_version):
        parser.error("Versión de documentación inválida")
    output = args.output
    (output / "originals").mkdir(parents=True, exist_ok=True)
    manifest = []
    with httpx.Client(timeout=40, follow_redirects=True) as client:
        selected = {name: (SOURCES | EXTRA_SOURCES)[name] for name in args.only} if args.only else SOURCES
        for slug, path in selected.items():
            url = f"https://documentation.wazuh.com/{args.documentation_version}/{path}"
            original = output / "originals" / f"{slug}.html"
            if args.from_cache:
                html = original.read_text()
            else:
                response = client.get(url); response.raise_for_status()
                url = str(response.url)
                html = response.text
                original.write_text(html)
            soup = BeautifulSoup(html, "html.parser")
            article = soup.select_one('[role="main"]') or soup.select_one('article')
            if article is None or article.find('h1') is None:
                raise ValueError(f"No se pudo identificar el artículo: {url}")
            for unwanted in article.select('.headerlink, script, style, nav, .toctree-wrapper, .related, .navigation-buttons'):
                unwanted.decompose()
            # This first corpus covers collection/archiving, not attack emulation.
            # Preserve the entire original separately and explicitly record the selection.
            if slug == 'event_logging':
                example = article.select_one('#use-case-detecting-signed-binary-proxy-execution')
                if example:
                    example.decompose()
            # Long procedures become explicit step subsections. Each step retains
            # its code, notes and sublists; never split a command or JSON example.
            for ordered in list(article.find_all('ol')):
                if ordered.find_parent('ol') or len(ordered.get_text()) < 1800:
                    continue
                previous = ordered.find_previous(re.compile(r'^h[1-6]$'))
                level = min(6, int(previous.name[1]) + 1) if previous else 3
                for number, item in enumerate(ordered.find_all('li', recursive=False), int(ordered.get('start', 1))):
                    heading = soup.new_tag(f'h{level}')
                    heading.string = f'Step {number}'
                    ordered.insert_before(heading)
                    for child in list(item.contents):
                        ordered.insert_before(child.extract())
                ordered.decompose()
            for anchor in article.find_all('a', href=True):
                anchor['href'] = urljoin(url, anchor['href'])
            title = article.find('h1').get_text(' ', strip=True)
            images = [img.get('alt', '') for img in article.find_all('img')]
            issues = ["Versión instalada del lab pendiente de verificación; fuente descargada de " + args.documentation_version + "."]
            if slug == 'event_logging':
                issues.append("Selección de las secciones de registro, rotación y archivos; se omite el ejemplo de emulación de ataques.")
            if images:
                issues.append("Imágenes conservadas como referencias, sin interpretar su contenido: " + ", ".join(images)[:300])
            for img in article.find_all('img', src=True):
                img['src'] = urljoin(url, img['src'])
            body = markdownify(str(article), heading_style="ATX", bullets="-", escape_underscores=False)
            metadata = {"schema_version": 1, "normalization_prompt_version": 1, "titulo": title,
                        "producto": "wazuh", "tema": slug, "tipo_documento": "referencia", "idioma": "en",
                        "referencia_origen": "Wazuh documentation · " + title,
                        "version_producto": None if args.documentation_version == 'current' else args.documentation_version,
                        "url_origen": url, "fecha_revision": None, "incidencias_conversion": issues}
            document = "---\n" + yaml.safe_dump(metadata, allow_unicode=True, sort_keys=False) + "---\n\n" + body.strip() + "\n"
            (output / f"{slug}.md").write_text(document)
            try:
                parsed = parse(document)
                validation = {"format_valid": True, "chunks": len(parsed['chunks'])}
            except ValueError as exc:
                validation = {"format_valid": False, "error": str(exc)[:500]}
            manifest.append({"file": f"{slug}.md", "url": url,
                             "retrieved_at": datetime.fromtimestamp(original.stat().st_mtime, timezone.utc).isoformat(),
                             "prepared_at": datetime.now(timezone.utc).isoformat(),
                             "sha256_original": sha256(original.read_bytes()).hexdigest(), "review_required": True, **validation})
            print(f"{slug}: {'formato válido' if validation['format_valid'] else 'revisar división'}")
    (output / 'manifest.json').write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + '\n')
    print('Preparación terminada. Revisá versión, incidencias y fidelidad antes de cargar en Fibot.')


if __name__ == '__main__':
    main()
