# Fibot RAG: activación y operación

La implementación agrega **Chat, Cargar información, Documentos e Historial**. PostgreSQL guarda documentos, trabajos y vectores; SQLite conserva usuarios, conversaciones, extractos y feedback. Las herramientas de consola siguen limitadas a sugerencias: no hay ejecutor remoto.

## Estado de entrega

El código y las migraciones están preparados. Las pruebas locales usan SQLite temporal, PostgreSQL real descartable y respuestas de proveedores simuladas. El corpus inicial contiene nueve fuentes oficiales de Wazuh y 32 preguntas de evaluación. La versión instalada del laboratorio, las credenciales reales, la calidad de respuestas y la restauración de backups necesitan validación en el lab. No se desplegó ni se cargaron vectores sintéticos en la biblioteca de producción.

Resultado local: **105 pruebas del backend aprobadas**, con PostgreSQL real descartable; compilación de producción y revisión visual con datos ficticios aprobadas. TypeScript global conserva 26 errores en 20 archivos previos ajenos a Fibot. Detalle: [informe local](backend/evaluation/local_validation.json).

## 1. Configuración del laboratorio

Añadir estas variables a `backend/.env` y al secreto **ENV_FILE_CONTENT** de GitHub Actions antes del primer despliegue. La contraseña también puede configurarse como secreto independiente **RAG_POSTGRES_PASSWORD** en GitHub Actions; ese secreto tiene prioridad y evita editar el contenido completo de `ENV_FILE_CONTENT`:

```dotenv
RAG_POSTGRES_PASSWORD=<contraseña hexadecimal estable>
RAG_ENABLED=true
CLOUDFLARE_ACCOUNT_ID=<cuenta>
CLOUDFLARE_API_TOKEN=<token con permiso Workers AI>
CLOUDFLARE_FREE_CONFIRMED=true
CLOUDFLARE_DAILY_NEURONS=9000
CLOUDFLARE_CHAT_RESERVE=3000
FIBOT_AUTO_MODEL=true
```

Generar la contraseña una vez con `openssl rand -hex 24`. Copiar los 48 caracteres a **Settings → Secrets and variables → Actions → New repository secret**, nombre `RAG_POSTGRES_PASSWORD`, valor generado. Mantener el mismo valor en despliegues siguientes. El workflow valida su presencia antes de construir imágenes y acepta caracteres alfanuméricos, `-` y `_` (16 a 128 caracteres). Cambiar esta variable después de inicializar el volumen **no cambia** la contraseña del usuario de PostgreSQL: una rotación posterior requiere actualizar ambos lados de forma coordinada.

`CLOUDFLARE_FREE_CONFIRMED=true` declara que se verificó **Workers Free**, sin desborde de pago. El cliente no contrata ni habilita pago; tampoco puede convertir una cuenta Paid en Free. La reserva local no incluye consumo de otras aplicaciones de la cuenta. Se reserva conservadoramente entrada y salida antes de cada llamada, incluso si una respuesta falla y no se conoce su consumo. Las preguntas tienen prioridad sobre la indexación. La cuota reinicia a las 00:00 UTC según [Cloudflare](https://developers.cloudflare.com/workers-ai/platform/pricing/).

Groq continúa utilizando `GROQ_API_KEY` y sus límites existentes. La elección automática inicial usa 20B en preguntas sencillas y 120B ante indicadores de diagnóstico, comparación o investigación; es una heurística que se ajustará con evaluación. Si las primeras herramientas devuelven evidencia de varias fuentes, admite un único escalamiento de 20B a 120B conservando esos resultados y el presupuesto del turno. Primero se intenta Groq y sus modelos alternativos, después Cloudflare si está configurado. `FIBOT_AUTO_MODEL=false` conserva `FIBOT_MODEL` como primera opción.

Compose construye `RAG_DATABASE_URL` para `rag-postgres`. Para ejecutar el backend fuera de Docker, configurar explícitamente una URL `postgresql+asyncpg://usuario:contraseña@host:puerto/base`. No cambiar `DATABASE_URL`: la aplicación principal sigue en SQLite.

## 2. Despliegue

GitHub Actions valida Compose, construye las imágenes, inicia PostgreSQL, aplica las migraciones y actualiza backend/frontend comprobando salud. Ya no detiene todo el Compose en cada actualización. Para realizar ese mismo flujo manual desde la raíz del repositorio:

Si el paso de actualización informa `netshield-frontend is unhealthy`, el workflow imprime los últimos resultados del healthcheck y los logs de Nginx. Esos contenedores están en el **LXC Debian que ejecuta el runner de GitHub Actions**, no en la computadora desde la que se consulta el repositorio. Entrar primero a la consola del LXC desde Proxmox o mediante `ssh usuario@IP_DEL_LXC`; allí se puede inspeccionar el contenedor antes de reintentar:

```bash
sudo docker inspect --format '{{range .State.Health.Log}}{{println .Output}}{{end}}' netshield-frontend
sudo docker logs --tail 80 netshield-frontend
sudo docker exec netshield-frontend sh -c 'wget -S -O /dev/null http://127.0.0.1:80/ 2>&1'
```

La prueba de salud de la imagen consulta IPv4 (`127.0.0.1`) y descarga `/` sin guardar contenido. Si este comando devuelve HTTP 200 pero el contenedor continúa unhealthy, comparar la imagen en ejecución con la última compilación y revisar el historial de salud; si falla, los logs indican si Nginx arrancó y si existe `index.html`.

```bash
docker compose --env-file backend/.env --profile prod config --quiet
docker compose --env-file backend/.env --profile prod build backend frontend
docker compose --env-file backend/.env --profile prod up -d --wait rag-postgres
docker compose --env-file backend/.env --profile prod run --rm --no-deps backend python -m rag_database
docker compose --env-file backend/.env --profile prod up -d --wait backend frontend
```

Usar siempre `--env-file backend/.env` para resolver las variables de Compose. El puerto de PostgreSQL no se publica en el host. Su volumen `netshield-rag` persiste al recrear contenedores. No usar `down -v` para actualizar. Mantener el nombre de proyecto Compose usado anteriormente para conservar los volúmenes existentes.

Comprobar capacidad antes de indexar: `df -h`, `docker stats --no-stream` y `docker system df`. El tamaño de PostgreSQL se consulta con:

```bash
docker compose --env-file backend/.env --profile prod exec -T rag-postgres psql -U netshield_rag -d netshield_rag -c "SELECT pg_size_pretty(pg_database_size(current_database()));"
```

## 3. Comprobación acotada con claves del lab

El siguiente comando usa las credenciales ya configuradas en el contenedor. Hace una prueba de BGE-M3, una llamada de herramienta ficticia con 20B por proveedor configurado y una lectura de la versión del Manager. No ejecuta la herramienta ficticia ni comandos de consola, ni modifica Wazuh. Consume una pequeña cantidad de cuota gratuita. Los informes no incluyen credenciales.

```bash
docker compose --env-file backend/.env --profile prod exec -T backend python scripts/check_fibot_lab.py --live --wazuh --output /app/data/db/fibot-lab-check.json
docker compose --env-file backend/.env --profile prod cp backend:/app/data/db/fibot-lab-check.json ./fibot-lab-check.json
```

Sin `--live` solo revisa presencia de configuración y marca las llamadas como **no ejecutadas**. Un proveedor ausente no cuenta como aprobado. La prueba de Manager obtiene su versión; confirmar también versiones de agentes, Indexer y Dashboard cuando el procedimiento elegido dependa de ellas. La comprobación de TLS del Manager conserva la configuración del cliente existente.

## 4. Primera carga y documentos futuros

1. Revisar [el corpus preparado](corpus/wazuh/README.md) y comparar su aplicabilidad con las versiones verificadas. Los documentos de `current` tienen `version_producto: null`, nunca la versión del lab inferida.
2. En **Fibot → Cargar información**, copiar o descargar el prompt. Preparar nuevas fuentes en Codex o Claude. La salida es Markdown UTF-8 con YAML; aún no contiene embeddings.
3. Subir el `.md` o pegarlo en el editor. Corregir `producto`, `tema`, procedencia o versión en el encabezado. Wazuh, NetBox y otros productos usan el mismo formato.
4. Seleccionar **Validar y ver extractos**. Revisar incidencias, comandos, advertencias, secciones y fragmentos. La vista muestra texto sin ejecutar HTML ni cargar imágenes remotas.
5. Marcar la revisión y pulsar **Indexar documento**. La carga queda registrada antes de llamar a Cloudflare. Una vez recibida, puede cerrarse el navegador.
6. Seguir el progreso desde **Documentos**. Los estados son pendiente, procesando, esperando_cuota, listo, fallido e interrumpido. La espera por cuota reintenta cada 15 minutos; el backend apagado no procesa. Tras un reinicio, los trabajos que estaban procesando se marcan interrumpidos y permiten reintento.
7. Para actualizar, elegir **Ver o reemplazar** en el documento existente. Una carga idéntica no vectoriza otra vez; las secciones sin cambios reutilizan embeddings. La versión vigente sigue disponible hasta publicar íntegramente la nueva.
8. **Retirar del corpus** excluye el documento de búsquedas nuevas. Sus extractos históricos permanecen en las respuestas guardadas. Volver a cargarlo sobre el mismo documento permite republicarlo.

Límites iniciales: 512 KiB de Markdown, máximo 500 fragmentos, objetivo aproximado de 700 tokens por fragmento y rechazo de bloques indivisibles que excedan 1000 tokens estimados. Las tablas largas repiten encabezados. Se conserva un inicio breve para continuidad y pueden recuperarse hasta dos vecinos de la misma sección bajo el presupuesto total. Es una estimación conservadora, no un tokenizador del proveedor.

La búsqueda combina texto/identificadores exactos y vectores mediante RRF. Usa cinco candidatos principales por defecto, hasta dos vecinos y 2800 tokens estimados de extractos. El umbral semántico inicial es provisional y debe evaluarse con BGE-M3 real. Si Cloudflare no está disponible se usa búsqueda textual y se informa la limitación. Un corpus vacío o un filtro sin documentos no consume embeddings de consulta.

## 5. Chat y feedback

Los agentes son opcionales en preguntas generales o documentales. Para datos operativos de Wazuh se exige selección explícita; selección vacía nunca significa todos. El modelo decide si necesita RAG. No se consulta la biblioteca para cada saludo o reformulación.

Cada cita abre el extracto suministrado al modelo con título, producto, sección, versión y procedencia. Los extractos quedan guardados en SQLite y no se recalculan al abrir respuestas antiguas. Un seguimiento que reutiliza una cita histórica conserva ese extracto y avisa que no verificó nuevamente su vigencia. El saneamiento existente de posibles secretos también se aplica al contexto y a las trazas.

Todos los usuarios autenticados comparten chats, documentos, trazas y revisiones. Cada usuario conserva su propio voto. 👎 admite fuente equivocada, dato incorrecto, faltó información y comentario. En **Historial → Respuestas valoradas** se revisan casos, se anotan correcciones y se exporta un JSON. Antes de incorporarlo a evaluación, completar `expected_sources` con los nombres de archivo sin extensión y `required_points` con lo que debe responder correctamente. El feedback no entrena automáticamente el modelo ni cambia los embeddings.

## 6. Evaluación

Validación local sin red ni claves, desde `backend/`:

```bash
../.venv/bin/python scripts/evaluate_fibot_rag.py --output /tmp/fibot-evaluacion-local.json
```

En el lab, después de publicar las fuentes, comenzar por tres preguntas:

```bash
docker compose --env-file backend/.env --profile prod exec -T backend python scripts/evaluate_fibot_rag.py --live --limit 3 --provider groq --output /app/data/db/fibot-evaluacion-groq.json
```

`--provider cloudflare` compara con ese proveedor; `--retrieval-only` evita las respuestas de chat. `--limit 32` amplía al conjunto completo cuando la primera muestra esté revisada y haya cuota disponible. Cada caso recupera una sola vez los extractos y entrega exactamente el mismo contexto a 20B y 120B. Registra cobertura de fuentes esperadas entre los cinco primeros resultados, latencia, tokens, citas inválidas y respuestas. Corrección técnica, suficiencia y fidelidad se revisan manualmente; no se consideran aprobadas por contener palabras clave.

El comparador aísla recuperación y generación: no evalúa por sí solo selección automática de herramientas ni toda la conversación. Para aceptación del chat probar además, desde la interfaz: una pregunta general sin agentes, una documental con cita, un seguimiento, una consulta de eventos con agentes, un intento operativo sin selección, un documento inexistente y un feedback. Las fuentes nuevas se suben primero por la interfaz; el evaluador no las publica.

Pruebas del backend desde `backend/`:

```bash
../.venv/bin/python -m unittest discover -s tests -p 'test_fibot*.py' -v
```

Para incluir PostgreSQL usar una base **descartable** cuyo nombre termine en `_test`; la prueba vacía sus tablas RAG:

```bash
TEST_RAG_DATABASE_URL=postgresql+asyncpg://fibot_test:fibot_test_local@127.0.0.1:55432/fibot_test ../.venv/bin/python -m unittest discover -s tests -p 'test_fibot*.py' -v
```

La vista `frontend/rag-preview.html`, servida por Vite, usa solo datos ficticios para revisar componentes. No forma parte del bundle de producción y no demuestra calidad de modelos ni conectividad.

## 7. Backup y restauración

Guardar PostgreSQL **y SQLite**: el primero contiene el corpus; el segundo conserva conversaciones, citas, feedback y reservas de consumo. Los backups contienen información del sistema y deben almacenarse fuera del LXC con acceso restringido.

Ejemplo de copia desde la raíz, en una carpeta nueva:

```bash
mkdir -m 700 backup-fibot
docker compose --env-file backend/.env --profile prod exec -T rag-postgres pg_dump -U netshield_rag -d netshield_rag -Fc > backup-fibot/rag.dump
docker compose --env-file backend/.env --profile prod exec -T backend python -c "import sqlite3; source=sqlite3.connect('/app/data/db/netshield.db'); target=sqlite3.connect('/app/data/db/netshield-backup.sqlite'); source.backup(target); target.close(); source.close()"
docker compose --env-file backend/.env --profile prod cp backend:/app/data/db/netshield-backup.sqlite backup-fibot/netshield.sqlite
```

La API de backup de SQLite incluye transacciones confirmadas aunque WAL esté activo. No copiar únicamente el `.db` mientras está escribiéndose. Para una foto coordinada de ambas bases, realizar la copia durante una ventana sin cargas ni consultas nuevas; no existen transacciones distribuidas entre ellas.

Comprobar primero la restauración de PostgreSQL en una **base nueva**, sin reemplazar producción:

```bash
docker compose --env-file backend/.env --profile prod exec -T rag-postgres createdb -U netshield_rag netshield_rag_restore_test
docker compose --env-file backend/.env --profile prod exec -T rag-postgres pg_restore -U netshield_rag -d netshield_rag_restore_test --no-owner --exit-on-error < backup-fibot/rag.dump
docker compose --env-file backend/.env --profile prod exec -T rag-postgres psql -U netshield_rag -d netshield_rag_restore_test -c "SELECT count(*) FROM rag_documents; SELECT count(*) FROM rag_chunks;"
```

Verificar `PRAGMA integrity_check` sobre la copia de SQLite, luego arrancar una instancia de prueba apuntando a ambas copias y comprobar chats, extractos, corpus y búsqueda. La aceptación de recuperación exige esta prueba en el lab; la existencia del dump por sí sola no alcanza.

Para una recuperación real: detener las escrituras del backend, conservar una copia del estado actual, restaurar primero en bases nuevas y conectar la aplicación a esas copias verificadas. Si se recupera SQLite de una fecha anterior, las reservas locales de cuota posteriores se pierden: mantener Cloudflare deshabilitado hasta el próximo reinicio UTC o reconciliar el consumo del día antes de habilitarlo.

## 8. Deshabilitar, revertir y trasladar PostgreSQL

`RAG_ENABLED=false` deshabilita el procesador y el acceso documental sin borrar datos. Recrear el backend para tomar el cambio. `CLOUDFLARE_FREE_CONFIRMED=false` deshabilita las llamadas de Cloudflare; el corpus publicado mantiene la búsqueda textual si RAG sigue activo. No hay cambios de esquema destructivos en esta primera migración.

Conservar la imagen/revisión anterior antes de desplegar. Para revertir la aplicación, desplegar esa revisión con los volúmenes existentes y comprobar salud. El modelo anterior de votos no muestra las nuevas valoraciones por usuario; su columna original se conserva, pero esa reversión no convierte automáticamente votos nuevos al formato antiguo.

Para trasladar PostgreSQL: realizar y verificar backup, restaurarlo en el nuevo servidor con pgvector y actualizar `RAG_DATABASE_URL` tanto en el entorno como en el override de Compose, que actualmente construye la URL local. Mantener SQLite en su volumen. Para cambiar el modelo/dimensiones de embeddings se requiere una migración y reconstrucción compatible; no se mezclan vectores de modelos diferentes.

## Referencias de los adaptadores

- [API compatible de Cloudflare](https://developers.cloudflare.com/workers-ai/configuration/open-ai-compatibility/).
- [BGE-M3](https://developers.cloudflare.com/workers-ai/models/bge-m3/).
- [Cuotas y costes por modelo](https://developers.cloudflare.com/workers-ai/platform/pricing/).
- [Fuentes oficiales y licencia del corpus](corpus/wazuh/README.md).
