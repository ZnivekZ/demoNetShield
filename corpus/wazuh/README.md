# Corpus inicial de Wazuh

Nueve páginas oficiales seleccionadas y descargadas el 26 de noviembre de 2026 desde `documentation.wazuh.com/current`. Los `.md` son entradas preparadas para Fibot; `originals/` conserva los HTML completos y `manifest.json` registra URL, fecha de obtención y SHA-256. No se descargaron imágenes ni se interpretó su contenido.

Se mantienen en inglés para preservar los comandos y la redacción técnica de origen. BGE-M3 permite recuperar este corpus desde preguntas en castellano; su calidad debe medirse con las consultas reales. Las incidencias declaran que la versión instalada del lab sigue sin verificar. `current` no es una versión de producto: no se reemplazó ese desconocimiento por una versión inventada.

| Archivo | Contenido seleccionado |
| --- | --- |
| `event_logging.md` | Logs internos, archivos, rotación, habilitación de Archives y visualización. |
| `alert_management.md` | Alertas, umbrales y opciones de envío. |
| `log_collection.md` | Recolección local/centralizada, rutas, formatos y restricciones por sistema. |
| `decoders.md`, `rules.md` | Introducción oficial a decoders y reglas. |
| `manager_api.md`, `indexer_api.md` | Introducción a las dos APIs. No incluyen todas sus referencias de endpoints. |
| `inventory.md`, `vulnerabilities.md` | Introducción a inventario y detección de vulnerabilidades. |

Preparación: se retiró navegación, se absolutizaron enlaces y se convirtieron procedimientos largos en subsecciones por paso, preservando cada bloque de comandos y sus notas. En `event_logging.md` se seleccionaron las secciones de registro y archivo; se omitió el ejemplo de emulación de ataques, conservado en el original y declarado como selección en metadatos. Los Markdown pasan el validador de Fibot. La comprobación de aplicabilidad al laboratorio y la publicación mediante la interfaz quedan pendientes.

Para ampliar este corpus conviene sumar referencias concretas de `localfile`, reglas personalizadas, pruebas con `wazuh-logtest`, consultas del Indexer y diagnósticos de ingestión para las versiones verificadas. Una URL en un documento no hace que Fibot descargue automáticamente su destino.

## Regeneración explícita

Desde `backend/`:

```bash
../.venv/bin/python -m pip install -r scripts/requirements-rag-tools.txt
../.venv/bin/python scripts/prepare_wazuh_corpus.py --output ../corpus/wazuh --from-cache
```

Omitir `--from-cache` descarga nuevamente las nueve fuentes. `--documentation-version 4.14` es un ejemplo de selección explícita de versión del sitio; reemplazarlo por la versión cuya compatibilidad se haya comprobado. Preparar nuevas descargas en otra carpeta permite compararlas antes de reemplazar documentos publicados. El script no genera embeddings ni sube documentos.

## Atribución y licencia

Material de Wazuh, Inc. y colaboradores, obtenido de la [documentación oficial](https://documentation.wazuh.com/current/index.html). El [repositorio de documentación de Wazuh](https://github.com/wazuh/wazuh-documentation) distribuye sus fuentes bajo **GPL versión 2 o posterior**. Se incluye [la licencia GPL-2.0](LICENSE-GPL-2.0.txt). Los Markdown son conversiones realizadas para este proyecto; no son publicaciones oficiales ni una certificación de compatibilidad del laboratorio. Los enlaces y marcas de terceros conservan su atribución original.
