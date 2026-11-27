"""Strict Markdown contract and deterministic, structure-preserving chunks."""
from datetime import date
from hashlib import sha256
import json
import re
from typing import Literal

from markdown_it import MarkdownIt
from pydantic import BaseModel, ConfigDict, Field, HttpUrl, field_validator
import yaml

CHUNK_VERSION = "markdown-sections-v1"
EMBED_MODEL = "@cf/baai/bge-m3"
DIMENSIONS = 1024


class Metadata(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    schema_version: Literal[1]
    normalization_prompt_version: Literal[1]
    titulo: str = Field(min_length=3, max_length=200)
    producto: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]{0,59}$")
    tema: str = Field(min_length=2, max_length=120)
    tipo_documento: Literal["procedimiento", "referencia", "explicacion"]
    idioma: Literal["es", "en"]
    referencia_origen: str = Field(min_length=3, max_length=500)
    version_producto: str | None = Field(default=None, max_length=80)
    url_origen: HttpUrl | None = None
    fecha_revision: date | None = None
    incidencias_conversion: list[str] = Field(default_factory=list, max_length=30)

    @field_validator("url_origen")
    @classmethod
    def no_url_credentials(cls, value):
        if value and (value.username or value.password):
            raise ValueError("La URL de origen no debe contener credenciales.")
        return value


def digest(value: str) -> str:
    return sha256(value.encode("utf-8")).hexdigest()


def tokens(text: str) -> int:
    # Conservative estimate for context budgeting; displayed explicitly as estimated.
    return max(1, (len(text.encode("utf-8")) + 2) // 3)


def parse(markdown: str, max_bytes=524288) -> dict:
    if len(markdown.encode("utf-8")) > max_bytes:
        raise ValueError("El documento supera el límite de carga.")
    markdown = markdown.removeprefix("\ufeff").replace("\r\n", "\n")
    match = re.match(r"\A---\n(.*?)\n---\s*\n(.*)\Z", markdown, re.S)
    if not match:
        raise ValueError("Se requiere encabezado YAML entre --- y contenido Markdown.")
    header, body = match.groups()
    if len(header) > 16000:
        raise ValueError("El encabezado es demasiado extenso.")
    # Reject aliases/anchors and duplicate keys, not merely unsafe YAML constructors.
    class Loader(yaml.SafeLoader):
        def compose_node(self, parent, index):
            if self.check_event(yaml.AliasEvent) or getattr(self.peek_event(), "anchor", None):
                raise ValueError("No se permiten referencias YAML.")
            return super().compose_node(parent, index)
        def construct_mapping(self, node, deep=False):
            result = {}
            for key_node, value_node in node.value:
                key = self.construct_object(key_node, deep=deep)
                if not isinstance(key, str) or key in result:
                    raise ValueError("El encabezado tiene claves inválidas o repetidas.")
                result[key] = self.construct_object(value_node, deep=deep)
            return result
    try:
        meta = Metadata.model_validate(yaml.load(header, Loader=Loader)).model_dump(mode="json")
    except yaml.YAMLError as exc:
        raise ValueError("Encabezado YAML inválido.") from exc
    if not body.strip():
        raise ValueError("Falta el contenido del documento.")
    if "\x00" in markdown:
        raise ValueError("El documento contiene caracteres binarios.")
    chunks = chunk(body, meta)
    fingerprint = digest(json.dumps(meta, sort_keys=True, ensure_ascii=False) + "\n" + body)
    return {"metadata": meta, "body": body, "markdown": markdown, "hash": fingerprint,
            "chunks": chunks, "estimated_tokens": sum(c["tokens"] for c in chunks),
            "token_count_is_estimate": True, "chunk_version": CHUNK_VERSION}


def chunk(body: str, meta: dict) -> list[dict]:
    lines = body.splitlines(keepends=True)
    parsed = MarkdownIt("commonmark").enable("table").parse(body)
    headings: list[tuple[int, str]] = []
    sections: list[tuple[str, list[str]]] = []
    blocks: list[str] = []
    section = meta["titulo"]
    i = 0
    while i < len(parsed):
        item = parsed[i]
        if item.type == "heading_open":
            if blocks:
                sections.append((section, blocks)); blocks = []
            level = int(item.tag[1:])
            title = parsed[i + 1].content
            headings = [(n, h) for n, h in headings if n < level] + [(level, title)]
            section = " / ".join(h for _, h in headings)
        elif item.level == 0 and item.map and item.type != "heading_close":
            start, end = item.map
            block = "".join(lines[start:end]).strip()
            if block:
                # Tables can be split only at rows, keeping header. Other atomic blocks
                # (lists/procedures, code, paragraphs) remain intact or require review.
                if item.type == "table_open" and tokens(block) > 700:
                    rows = block.splitlines()
                    header, batch = rows[:2], []
                    for row in rows[2:]:
                        if batch and tokens("\n".join(header + batch + [row])) > 650:
                            blocks.append("\n".join(header + batch)); batch = []
                        batch.append(row)
                    if batch:
                        blocks.append("\n".join(header + batch))
                else:
                    blocks.append(block)
        i += 1
    if blocks:
        sections.append((section, blocks))
    result = []
    for section, blocks in sections:
        batch = []
        def emit(parts):
            text = "\n\n".join(parts)
            # Section prerequisites remain recoverable via section references; include
            # a short leading paragraph on continuations when it fits.
            prefix = f"{meta['producto']} | {meta['titulo']} | {section}\n"
            if meta.get("version_producto"):
                prefix += f"Versión: {meta['version_producto']}\n"
            entry = prefix + text
            result.append({"position": len(result), "section": section, "text": text,
                           "input": entry, "hash": digest(entry), "tokens": tokens(entry)})
        for block in blocks:
            if tokens(block) > 1000:
                raise ValueError(f"Revisá la sección '{section[:100]}': un bloque supera 1000 tokens estimados. Dividilo conservando requisitos y comandos.")
            if batch and tokens("\n\n".join(batch + [block])) > 700:
                emit(batch)
                batch = [blocks[0]] if tokens(blocks[0]) <= 100 and batch[0] != block else []
            batch.append(block)
        if batch:
            emit(batch)
    if not result or len(result) > 500:
        raise ValueError("El documento debe producir entre 1 y 500 fragmentos.")
    return result
