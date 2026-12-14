"""Convert a pinned Wazuh ruleset into reviewed-ready Fibot RAG Markdown.

Example (from the repository root):
  .venv/bin/python backend/scripts/prepare_wazuh_rules_catalog.py \
    --source-dir /tmp/wazuh-rag-source/wazuh-4.14.11 \
    --version 4.14.11 --output corpus/wazuh/ruleset-4.14.11 \
    --archive-sha256 d5367237149c42c3fcf8d182dd5205fcadc9e5eab682cf24711e608490263f53

This script only prepares files. It does not publish documents or contact Wazuh.
"""

import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import re
import shutil
import sys

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from services.rag_documents import parse


COMMENTS = re.compile(r"<!--.*?-->", re.S)
RULE = re.compile(r'<rule\b[^>]*\bid="(\d+)"[^>]*>.*?</rule>', re.S)
DESCRIPTION = re.compile(r"<description>(.*?)</description>", re.S)
LEVEL = re.compile(r'\blevel="([^"]+)"')
PARENTS = re.compile(r"<(if_sid|if_matched_sid)>(.*?)</\1>", re.S)
VARIABLE = re.compile(r'<var\s+name="([^"]+)">(.*?)</var>', re.S)


def compact(value: str) -> str:
    return re.sub(r"\s+", " ", value).strip()


def build(source: Path, version: str, output: Path, archive_sha256: str | None) -> dict:
    rules_dir = source / "ruleset" / "rules"
    files = sorted(rules_dir.glob("*.xml"))
    if not files:
        raise ValueError(f"No se encontraron reglas XML en {rules_dir}")
    output.mkdir(parents=True, exist_ok=True)
    manifest = []
    index = {}
    for xml_file in files:
        original = xml_file.read_bytes()
        clean = COMMENTS.sub("", original.decode("utf-8-sig"))
        matches = list(RULE.finditer(clean))
        all_starts = len(re.findall(r"<rule\b", clean))
        if len(matches) != all_starts:
            raise ValueError(f"Reglas omitidas o incompletas en {xml_file.name}: {len(matches)}/{all_starts}")
        if not matches:
            continue
        url = f"https://github.com/wazuh/wazuh/blob/v{version}/ruleset/rules/{xml_file.name}"
        metadata = {
            "schema_version": 1,
            "normalization_prompt_version": 1,
            "titulo": f"Reglas predeterminadas: {xml_file.name}",
            "producto": "wazuh",
            "tema": "reglas_predeterminadas",
            "tipo_documento": "referencia",
            "idioma": "en",
            "referencia_origen": f"Wazuh v{version} · ruleset/rules/{xml_file.name}",
            "version_producto": version,
            "url_origen": url,
            "fecha_revision": None,
            "incidencias_conversion": [
                "Copia de la versión oficial; no se verificó que sea la versión ni el conjunto activo del laboratorio.",
                "Los comentarios XML se omiten; las definiciones de reglas se conservan literalmente.",
            ],
        }
        variables = {name: compact(value) for name, value in VARIABLE.findall(clean)}
        body = [
            f"# Reglas predeterminadas de Wazuh: {xml_file.name}",
            "",
            f"Fuente: Wazuh v{version}, `{xml_file.name}`. Esta es una referencia de código fuente, no una comprobación de reglas activas ni de alertas ocurridas.",
            "",
        ]
        if variables:
            body.extend(["## Variables del archivo", ""])
            body.extend(f"- `${name}` = `{value}`" for name, value in variables.items())
            body.append("")
        for match in matches:
            rule_id = match.group(1)
            xml = match.group(0).strip()
            description_match = DESCRIPTION.search(xml)
            description = compact(description_match.group(1)) if description_match else "Sin descripción explícita"
            level_match = LEVEL.search(xml.split(">", 1)[0])
            level = level_match.group(1) if level_match else "no especificado"
            parents = [{"kind": kind, "ids": compact(value)} for kind, value in PARENTS.findall(xml)]
            if rule_id in index:
                raise ValueError(f"ID duplicado: {rule_id} ({index[rule_id]['file']}, {xml_file.name})")
            index[rule_id] = {"file": xml_file.name.removesuffix(".xml") + ".md", "description": description,
                              "level": level, "parents": parents}
            # One heading per exact ID lets the Markdown chunker keep a rule and
            # its entire XML together, including match conditions and thresholds.
            body.extend([
                f"## Regla {rule_id}: {description}",
                "",
                f"ID exacto: `{rule_id}`. Nivel: `{level}`. Archivo: `{xml_file.name}`.",
                "",
                "```xml",
                xml,
                "```",
                "",
            ])
        document = "---\n" + yaml.safe_dump(metadata, allow_unicode=True, sort_keys=False) + "---\n\n" + "\n".join(body)
        parsed = parse(document)
        target = output / (xml_file.stem + ".md")
        target.write_text(document, encoding="utf-8")
        manifest.append({"file": target.name, "source": url, "sha256_xml": sha256(original).hexdigest(),
                         "rules": len(matches), "chunks": len(parsed["chunks"]), "bytes": target.stat().st_size})
    license_source = source / "LICENSE"
    if license_source.exists():
        shutil.copyfile(license_source, output / "LICENSE-WAZUH.txt")
    info = {"source_version": version, "source_repository": "https://github.com/wazuh/wazuh",
            "archive_sha256": archive_sha256, "generated_at": datetime.now(timezone.utc).isoformat(),
            "rule_count": len(index), "file_count": len(manifest), "files": manifest}
    (output / "manifest.json").write_text(json.dumps(info, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (output / "rule_index.json").write_text(json.dumps(index, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return {"files": len(manifest), "rules": len(index), "chunks": sum(item["chunks"] for item in manifest)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-dir", type=Path, required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--archive-sha256")
    args = parser.parse_args()
    if not re.fullmatch(r"\d+\.\d+\.\d+", args.version):
        parser.error("Se requiere una versión exacta, por ejemplo 4.14.11")
    print(json.dumps(build(args.source_dir, args.version, args.output, args.archive_sha256), ensure_ascii=False))
