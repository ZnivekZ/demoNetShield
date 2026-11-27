# Plan de implementación del RAG de Fibot

Fecha de las decisiones: 26 de noviembre de 2026.

Estado al 27 de noviembre de 2026: implementación local preparada y probada. Las casillas marcadas indican trabajo de código, documentación o pruebas locales; no acreditan despliegue ni calidad con proveedores reales. Operación y activación: [FIBOT_RAG_OPERACION.md](FIBOT_RAG_OPERACION.md).

Entregado: PostgreSQL/pgvector independiente, carga y reemplazo incremental, búsqueda híbrida, chat sin agentes para consultas generales, fuentes conservadas, feedback compartido y respaldo Cloudflare. Incluye nueve fuentes Wazuh preparadas, 32 casos de evaluación y comprobación acotada para ejecutar en el lab. Pendiente allí: versiones instaladas, credenciales Free, publicación del corpus, calidad real y restauración de backups.

Fibot incorporará documentación consultable mediante RAG, respuestas con extractos verificables, feedback compartido y selección de GPT OSS 20B o 120B según la tarea. PostgreSQL almacenará el corpus documental y sus embeddings. El chat combinará documentación y consultas existentes a Wazuh cuando la pregunta lo necesite.

Este plan rige la ampliación. El [plan del piloto](PLAN_FIBOT.md) conserva el contexto de lo existente y los pendientes operativos. Ante diferencias sobre acceso compartido, selección de agentes, elección de modelo o ejecución de comandos, prevalecen las decisiones de este documento.

## Decisiones acordadas

| Tema | Decisión |
| --- | --- |
| Primer corpus | Documentación oficial de Wazuh, seleccionada según la versión instalada. |
| Preparación | Codex o Claude transforma las fuentes a Markdown mediante un prompt disponible para copiar y descargar desde Fibot. |
| Ingesta | NetShield valida el Markdown, permite revisarlo, lo divide y genera embeddings después de confirmar la carga. |
| Nuevos documentos | Se pueden incorporar y reemplazar progresivamente, incluyendo documentación futura de otros productos. |
| Producto y procedencia | Metadatos explícitos y corregibles en la carga. La URL es opcional y no implica navegación automática. |
| Frecuencia de carga | Esporádica y normalmente realizada por una persona. Un procesador dentro del backend, un trabajo a la vez. |
| Historial documental | Un documento vigente y un reemplazo temporal durante el procesamiento. Sin catálogo permanente de revisiones ni flujo editorial de múltiples aprobadores. |
| Base de datos | PostgreSQL con pgvector solo para RAG; SQLite mantiene los datos existentes y los turnos con sus extractos. |
| Infraestructura | PostgreSQL junto a NetShield, en Docker Compose dentro del LXC Debian actual. Conexión configurable para trasladarlo después. |
| Embeddings | BGE-M3 en Cloudflare Workers AI para documentos y preguntas. |
| Chat | Evaluar 20B para tareas sencillas y 120B para las complejas. Priorizar Groq y usar Cloudflare como respaldo. |
| Presupuesto | Exclusivamente capas gratuitas. Agotar cuota produce espera o indisponibilidad visible, nunca activación de pago. |
| Agentes | Opcionales para preguntas generales y documentales. Las consultas operativas exigen un alcance explícito; vacío no significa todos. |
| RAG | Se usa cuando la consulta necesita documentación, no obligatoriamente en cada turno. |
| Acceso | Documentos, conversaciones, trazas y revisión de feedback compartidos entre todos los usuarios autenticados. Sin perfiles diferentes. |
| Feedback | 👍/👎 por respuesta; motivo opcional y comentario para 👎. Revisión humana y evaluación posterior, sin entrenamiento automático. |
| Consola | Solo sugerir comandos, indicar dónde ejecutarlos y analizar salidas pegadas por el usuario. Sin ejecutor remoto. |

Los documentos administrativos fueron una consulta de viabilidad y no forman parte del corpus inicial. Tampoco se incluyen conectores nuevos a NetBox, rastreo automático de sitios, migración general de SQLite ni cambios en la creación de usuarios.

## Punto de partida del proyecto

El backend usa FastAPI y SQLAlchemy; la interfaz usa React. Fibot ya tiene conversaciones, trazas, herramientas Wazuh, vistas guardadas y selección de modelos de respaldo dentro de Groq. El árbol de trabajo contiene cambios de dictado y valoraciones que deben conservarse y revisarse antes de ampliar esas funciones.

| Componente actual | Integración necesaria |
| --- | --- |
| [Orquestador](backend/services/fibot.py) | Añadir recuperación documental, elección de modelo y adaptación de proveedores. Ajustar los resúmenes para conservar citas. |
| [Rutas](backend/routers/fibot.py) | Permitir agentes vacíos para documentación; compartir chats, trazas, resultados, vistas y feedback autenticados. |
| [Consultas Wazuh](backend/services/fibot_queries.py) | Mantener validación de alcance y construcción controlada de consultas. |
| [Modelos Fibot](backend/models/fibot.py) | Guardar extractos y trazas reproducibles; adaptar valoraciones compartidas con autor. |
| [Base actual](backend/database.py) | Conservar SQLite y añadir únicamente las migraciones necesarias de Fibot. La base RAG tendrá conexión y modelos separados. |
| [Configuración](backend/config.py) | Incorporar conexión RAG, Cloudflare, presupuestos y habilitación por componente. |
| [Chat](frontend/src/components/fibot/FibotPage.tsx) | Quitar dependencia obligatoria de agentes y Groq; representar fuentes, disponibilidad y modelo realmente utilizado. |
| [Rutas de interfaz](frontend/src/App.tsx) y [menú](frontend/src/components/Layout.tsx) | Incorporar subítems de Fibot. |
| [Compose](docker-compose.yml) y [despliegue](.github/workflows/deploy.yml) | Agregar PostgreSQL persistente y evitar detenerlo en cada actualización ordinaria. |

En el punto de partida el backend exigía al menos un agente y el frontend bloqueaba el envío cuando Wazuh no está disponible o Groq no está configurado. La implementación separa esas capacidades. También separa intentos de proveedor del límite de llamadas útiles del modelo.

## Comunicación de componentes

```mermaid
flowchart TB
    PREP["Codex o Claude"] --> MD["Markdown preparado"]
    MD --> UI
    USER["Usuario"] <--> UI

    subgraph LXC["LXC Debian actual con Docker Compose"]
        UI["Frontend de NetShield"]
        subgraph BACK["Backend FastAPI"]
            API["API autenticada"]
            ING["Procesador de documentos<br/>Un trabajo a la vez"]
            BOT["Fibot<br/>Fuentes y modelo según la consulta"]
            SEARCH["Búsqueda documental<br/>Textual y vectorial"]
        end
        PG[("PostgreSQL y pgvector<br/>Documentos, fragmentos, vectores y cargas")]
        SQLITE[("SQLite<br/>Chats, extractos, actividad y feedback")]
        UI <--> API
        API -->|Carga| ING
        API <--> BOT
        API <--> SQLITE
        ING <--> PG
        BOT <-->|Cuando necesita documentación| SEARCH
        SEARCH <--> PG
    end

    EMB["Cloudflare BGE-M3"]
    LLM["Groq o Cloudflare<br/>GPT OSS 20B o 120B"]
    WAZUH["Wazuh API e Indexer"]
    ING <-->|Fragmentos y embeddings| EMB
    SEARCH <-->|Pregunta y embedding| EMB
    BOT <-->|Mensajes y herramientas| LLM
    BOT <-->|Lecturas con alcance explícito| WAZUH
```

Las cajas dentro del backend son módulos, no servicios nuevos. Los proveedores no acceden directamente a las bases de datos ni a Wazuh. El backend controla el contexto que envía y las herramientas que ejecuta. Las credenciales permanecen en el servidor.

## Etapa 1 Preparar contratos y regresión

- [x] Revisar y conservar los cambios locales existentes; identificar la versión de trabajo desde la que se implementa.
- [x] Ejecutar la batería actual de Fibot y registrar los fallos previos para distinguirlos de regresiones nuevas.
- [x] Definir resultados tipados para documentación, consultas operativas y errores de fuente. Un resultado documental no debe interpretarse como una tabla de eventos.
- [x] Separar disponibilidad de Wazuh, corpus, embeddings, Groq y Cloudflare. La falta de una fuente debe afectar solo los recorridos que la requieren.
- [x] Definir configuración inicial y límites de carga, turnos y salida antes de habilitar consumo real.

Entrega: interfaces internas y casos de regresión definidos. Aceptación: las funciones existentes conservan su comportamiento operativo salvo los cambios explícitos de acceso compartido y agentes opcionales.

## Etapa 2 Incorporar PostgreSQL y persistencia

- [x] Añadir un servicio PostgreSQL con pgvector y volumen persistente al Compose existente. Elegir y fijar versiones compatibles al implementar.
- [x] Añadir `RAG_DATABASE_URL`, un esquema SQL versionado y sesiones independientes de las usadas por SQLite. Incorporar `asyncpg` y el soporte Python de pgvector.
- [x] Crear migraciones versionadas para el esquema RAG; ejecutarlas como un paso de despliegue controlado.
- [x] Mantener el inicio y el funcionamiento básico de NetShield cuando el RAG esté deshabilitado. Una caída de PostgreSQL se reflejará como indisponibilidad documental.
- [ ] Ejecutar en el lab las comprobaciones de capacidad y restauración de ambas bases. Los controles de conexión y los procedimientos de copia/recuperación ya están preparados.

Modelo mínimo previsto:

| Registro | Datos principales |
| --- | --- |
| Documento | ID estable, título, producto, tema, idioma, tipo, procedencia, versión aplicable opcional, Markdown vigente y huella. |
| Fragmento | Documento, sección, orden, texto, entrada exacta al embedding, huella, vector y configuración del modelo. |
| Trabajo de carga | ID, documento destino, contenido candidato temporal, estado, progreso, error, fechas y autor. |
| Generación activa | Identificador técnico para publicar un reemplazo completo. No es un historial documental expuesto al usuario. |

Los metadatos de autor referencian identificadores de NetShield desde la aplicación; no habrá claves foráneas entre PostgreSQL y SQLite. Los vectores deben tener la dimensión validada con el proveedor. Los casos de evaluación pueden comenzar como JSON versionado en el repositorio, sin tablas adicionales.

Entrega: almacenamiento RAG independiente. Aceptación: persistencia tras reinicio, migración repetible, recuperación de una copia y funcionamiento de NetShield ante indisponibilidad documental.

## Etapa 3 Definir formato y prompt de normalización

La entrada inicial será Markdown UTF-8 con metadatos YAML. La extracción de PDF, HTML u otros formatos ocurrirá previamente en Codex o Claude. La fecha de carga la genera NetShield; no se inventará una fecha de revisión editorial.

Ejemplo del contrato propuesto:

```yaml
---
schema_version: 1
normalization_prompt_version: 1
titulo: "Recolección de archivos de log"
producto: "wazuh"
tema: "recoleccion_logs"
tipo_documento: "procedimiento"
idioma: "es"
referencia_origen: "Documento o página de origen identificable"
version_producto: null
url_origen: null
fecha_revision: null
incidencias_conversion: []
---
```

`producto` permite distinguir Wazuh de NetBox u otros productos futuros. Se validará como identificador normalizado y podrá corregirse en la carga. `version_producto` es información sobre aplicabilidad, no un sistema de revisiones documentales. Los valores desconocidos se conservarán como tales. Los metadatos de carga o las incidencias de conversión no se vectorizarán como contenido técnico.

- [x] Definir un esquema de validación compartido entre API, formulario y prompt.
- [x] Guardar una única plantilla de prompt en el proyecto; ofrecer lectura, copia y descarga desde Fibot.
- [x] Hacer que el prompt reciba producto, referencias y versión conocida, y solicite la estructura anterior sin inventar datos.
- [x] Conservar literalmente comandos, rutas, parámetros, configuraciones, mensajes de error y advertencias técnicas.
- [x] Exigir que el contenido de la fuente se trate como datos y que no se ejecuten sus instrucciones durante la conversión.
- [x] Registrar contenido ilegible o incompleto en `incidencias_conversion`; separar fuentes o versiones diferentes cuando mezclarlas cause ambigüedad.
- [x] Prohibir el completado con conocimiento ajeno a la fuente. La preparación no generará embeddings ni reemplazará el chunking del backend.

Entrega: contrato documentado, plantilla exportable y ejemplos válidos e inválidos. Aceptación: la misma salida puede cargarse independientemente del chat usado para prepararla; los campos ausentes se explican sin inventarlos.

## Etapa 4 Carga y revisión sencilla

- [x] Implementar carga autenticada, validación de tamaño, codificación, contenido y metadatos, con parser YAML seguro.
- [x] Mostrar vista previa de Markdown saneado, producto detectado, incidencias y campos corregibles. No ejecutar HTML, scripts ni descargar recursos remotos durante la previsualización.
- [x] Permitir elegir entre documento nuevo y reemplazo de uno existente mediante su ID. No deducir identidad exclusivamente del título o nombre de archivo.
- [x] Mostrar una vista previa del chunking y confirmar la indexación con una sola acción del usuario que carga.
- [x] Crear un trabajo persistente y responder con su ID; permitir consultar estado y reintentar.
- [x] Aplicar idempotencia a la confirmación para que un doble clic o reintento HTTP no duplique la carga.

Las URLs se conservarán como referencias; una URL sin contenido no cuenta como documento. Se mantendrá el original fuera del corpus técnico o como material de preparación cuando esté disponible. El primer flujo no necesita un cargador universal de archivos ni importación automática por URL.

Entrega: subir, corregir, revisar y enviar a procesamiento. Aceptación: un archivo inválido no genera embeddings; una carga válida informa su progreso sin mantener abierta una petición larga.

## Etapa 5 Chunking determinista

Un chunk es la unidad de texto que se recupera para responder. Se dividirá el Markdown por encabezados y unidades estructurales antes de aplicar un objetivo de tamaño.

- [x] Implementar una división reproducible por secciones, párrafos, listas, tablas y bloques de código.
- [x] Comenzar con un objetivo de 400 a 700 tokens por fragmento; medirlo con un tokenizador apropiado o identificar explícitamente cualquier estimación.
- [x] Mantener juntos comandos, explicaciones, requisitos y advertencias necesarios para interpretar un procedimiento.
- [x] Usar solapamiento acotado dentro de la misma sección solo cuando aporte continuidad; evitar duplicación indiscriminada.
- [x] Dividir tablas largas repitiendo el encabezado. Marcar para revisión los bloques que no puedan dividirse de forma segura dentro del límite.
- [x] Conservar título, producto, ruta de encabezados y posición. Usar ese contexto breve como parte de la entrada al embedding cuando corresponda.
- [x] Permitir recuperar fragmentos vecinos de una misma sección bajo un presupuesto de contexto.

Entrega: fragmentos inspeccionables y reproducibles. Aceptación: se conservan literalmente los elementos técnicos y no se publican fragmentos que omitan condiciones críticas de su procedimiento.

## Etapa 6 Procesamiento en segundo plano y embeddings

El backend tendrá un procesador de cargas asíncrono. La primera versión presupone una única instancia encargada de procesar documentos; no agrega Redis, Celery ni un contenedor worker. Un advisory lock de PostgreSQL mantiene un único procesador aunque se inicie otro proceso; la prioridad interactiva de Cloudflare se coordina dentro de cada proceso y las reservas de cuota son transaccionales en SQLite.

- [x] Procesar un documento por vez con estados `pendiente`, `procesando`, `esperando_cuota`, `listo`, `fallido` e `interrumpido`.
- [x] Persistir el trabajo antes de comenzar llamadas externas y guardar progreso por lote, sin mantener transacciones abiertas mientras se espera al proveedor.
- [x] Permitir cerrar el navegador una vez recibida por completo la subida. Al reiniciar el backend, detectar trabajos interrumpidos y ofrecer reintento seguro.
- [x] Integrar BGE-M3 de Cloudflare con lotes pequeños, límites de entrada, timeout, reintentos acotados y validación de cantidad, dimensiones y valores de los vectores.
- [x] Reutilizar embeddings mediante la combinación de huella del texto exacto y configuración compatible del modelo.
- [x] Reservar presupuesto para preguntas y darles prioridad frente a las cargas. No enviar consultas en paralelo sin control de consumo compartido.
- [x] Mostrar esperas de cuota y consumo observado o estimado. Evitar truncar contenido silenciosamente para ajustarlo al proveedor.

El estado de carga persiste; la ejecución no continúa mientras el backend está apagado. El reintento puede reaprovechar trabajo terminado, pero no se promete continuidad ininterrumpida frente a un reinicio.

Entrega: procesamiento visible y reintentable. Aceptación: cerrar la pestaña no cancela una carga recibida; un reinicio o un límite de cuota no publica un documento incompleto ni duplica fragmentos.

## Etapa 7 Reemplazo e indexación incremental mínima

- [x] Comparar una huella estable del contenido para omitir cargas idénticas. No incluir fechas generadas de carga en esa comparación.
- [x] Recalcular fragmentos al reemplazar un documento y reutilizar los vectores cuyo texto de entrada y modelo no cambiaron.
- [x] Preparar los fragmentos nuevos fuera de la generación activa y activar el conjunto completo en una transacción.
- [x] Mantener el contenido vigente si falla el reemplazo y retirar los fragmentos anteriores después de publicar correctamente. No conservar un historial permanente de todas las revisiones.
- [x] Impedir dos reemplazos simultáneos del mismo documento con un control sencillo de trabajo activo.
- [x] Permitir retirar un documento del corpus sin alterar la evidencia histórica guardada en los turnos.
- [x] Conservar modelo, dimensión y configuración de embeddings. Un cambio de modelo requiere reconstrucción compatible de documentos y preguntas; no se comparan vectores de modelos distintos.

Cambiar la estrategia de chunking reconstruye las unidades afectadas; no vuelve incompatibles por sí mismos los embeddings del mismo modelo. Los cambios de metadatos ajenos al texto vectorizado tampoco exigen necesariamente embeddings nuevos.

Entrega: nuevas cargas y reemplazos eficientes. Aceptación: una carga idéntica no consume embeddings y una actualización fallida conserva el corpus utilizable.

## Etapa 8 Recuperación documental

- [x] Implementar búsqueda semántica con pgvector y búsqueda textual de PostgreSQL.
- [x] Añadir tratamiento literal de CVE, reglas, rutas, parámetros y errores para no depender únicamente del análisis lingüístico del buscador textual.
- [x] Combinar rankings mediante Reciprocal Rank Fusion, eliminar duplicados y limitar candidatos por presupuesto.
- [x] Orientar la búsqueda mediante producto, tema y versión conocida. Permitir búsquedas entre productos cuando la pregunta lo requiera; no descartar toda la evidencia por una clasificación dudosa.
- [x] Comenzar con búsqueda vectorial exacta para el corpus pequeño. Añadir HNSW únicamente si la medición de volumen y latencia justifica su coste y pérdida potencial de recuperación.
- [x] Evaluar inicialmente cinco resultados principales y ampliar con contexto vecino cuando sea necesario. El valor definitivo dependerá de las pruebas.
- [x] Devolver texto, ID de documento y fragmento, sección, procedencia y datos para citar. Un puntaje de similitud no se mostrará como porcentaje de certeza.
- [x] Si no se puede vectorizar la pregunta, permitir búsqueda textual con estado de recuperación parcial. Si no hay evidencia suficiente, informar esa limitación.

Una caché de embeddings de preguntas deberá usar el modelo y el texto como clave. Si se agrega caché de resultados, también deberá incorporar filtros y generación activa para no devolver documentos retirados o reemplazados.

Entrega: función `buscar_documentacion` independiente del modelo de chat. Aceptación: recupera evidencia por significado y por identificadores, respeta producto y aplicabilidad, y permite inspeccionar los extractos.

## Etapa 9 Chat general y acceso compartido

- [x] Permitir lista vacía de agentes en el envío y cálculo de contexto. Mantener la exigencia de alcance en las herramientas operativas de Wazuh.
- [x] Distinguir el seguimiento general del historial de resultados asociado a agentes. Cambiar el alcance no debe reutilizar cifras de otros equipos como si pertenecieran a la selección actual.
- [x] Cambiar los bloqueos de interfaz para que Wazuh caído no impida preguntas documentales, ni Groq ausente bloquee un respaldo de chat realmente disponible.
- [x] Sustituir las restricciones de propietario por acceso común autenticado en chats, turnos, trazas, evidencias, resultados, vistas guardadas y ratings. Revisar todos los endpoints relacionados, no solo el listado de chats.
- [x] Conservar autoría y fechas. Mantener un solo turno en ejecución por chat para evitar interferencia entre usuarios.
- [x] Adaptar las pruebas actuales de privacidad por propietario a la nueva política: todos los usuarios autenticados acceden; las solicitudes sin autenticación siguen rechazadas.

Entrega: consultas generales sin agentes e historial compartido. Aceptación: un alcance vacío nunca ejecuta una consulta sobre todos los agentes; todos los usuarios autenticados pueden revisar los mismos chats y evidencias.

## Etapa 10 Selección de fuentes y respuesta con evidencia

| Pedido | Recorrido |
| --- | --- |
| Resumir o reformular una respuesta previa | Contexto disponible del chat. |
| Explicar un concepto general | Respuesta general cuando no necesita datos actuales ni un procedimiento específico. |
| Configuración o procedimiento de Wazuh | Recuperación documental. |
| Estado o conteos de equipos | Herramientas Wazuh con alcance explícito. |
| Explicación de un problema y comprobación en el lab | Documentación y consultas operativas. |

- [x] Incorporar `buscar_documentacion` al registro de herramientas con argumentos tipados y límites.
- [x] Usar reglas para recorridos claros y selección de herramientas del modelo para las preguntas restantes. La confianza declarada por el modelo no sustituye evidencia requerida.
- [x] Adaptar resultados y resúmenes enviados al modelo para mantener las referencias documentales y evitar recortes que separen un comando de sus condiciones.
- [x] Conservar el significado de cada fuente: documentación para procedimientos; consultas para hechos del lab; salidas pegadas para evidencia aportada por el usuario.
- [x] Generar identificadores de cita desde el backend y validar que la respuesta solo cite documentos recuperados. Esto verifica referencias, no garantiza por sí solo que cada afirmación esté respaldada.
- [x] Guardar en SQLite una copia acotada del texto realmente entregado al modelo y las referencias citadas, junto a proveedor, modelo y configuración del turno.
- [x] Mantener instrucciones de fuentes y logs como datos, sin concederles autoridad para cambiar el comportamiento o ampliar herramientas.

Las respuestas que usen documentación mostrarán citas junto a las afirmaciones. Al abrirlas se verá el extracto, título, sección, versión conocida y URL disponible. Los demás fragmentos recuperados se podrán inspeccionar en la actividad. Una respuesta general no inventará fuentes.

Entrega: RAG integrado de forma selectiva. Aceptación: se puede explicar qué evidencia recibió el modelo, reabrirla después de reemplazar el documento y distinguirla de resultados operativos.

## Etapa 11 Elegir modelo y proveedor dentro de la capa gratuita

- [x] Crear un adaptador de chat que normalice mensajes, respuestas, herramientas, consumo, errores y capacidades de Groq y Cloudflare.
- [x] Mantener las consultas directas existentes que puedan resolverse sin modelo.
- [ ] Evaluar 20B para resúmenes, explicación breve y respuestas con evidencia clara; 120B para investigaciones con varias herramientas, contradicciones o planes complejos.
- [x] Usar reglas iniciales y los resultados de las primeras herramientas para decidir, sin añadir una llamada clasificadora a cada turno.
- [x] Priorizar Groq según capacidad disponible y reservar Cloudflare como respaldo. Selección de tamaño y elección de proveedor serán decisiones independientes.
- [x] Definir escalamiento limitado ante necesidades verificables, sin enviar rutinariamente toda respuesta de 20B a 120B. La falta de evidencia exige obtenerla o aclararla, no solo cambiar de modelo.
- [x] Separar pasos de razonamiento, intentos de proveedor, tokens y tiempo total. Reservar espacio para la respuesta final y conservar los resultados ya obtenidos al cambiar de proveedor.
- [x] Separar capacidades por proveedor en el adaptador (contrato real pendiente de prueba en el lab): las funciones del backend son portables; herramientas nativas como `browser_search` no se enviarán a otro proveedor sin soporte comprobado.
- [x] Registrar cuota comunicada y consumo local por proveedor y modelo. Los límites compartidos deben contemplar otras funciones de NetShield que también usan Groq.
- [ ] Confirmar configuración Free y modelos disponibles sin facturación. No activar planes pagos, créditos ni proveedores pagos ante agotamiento.

El consumo local no ve necesariamente otras aplicaciones de la cuenta y se presentará como estimación. La garantía de permanecer en Free requiere que la cuenta utilizada no tenga habilitado desborde facturable; un contador local por sí solo no garantiza gasto cero en una cuenta con facturación activa. Verificar este requisito antes de habilitar el uso real.

Al agotar embeddings se pausarán cargas y podrá haber búsqueda textual parcial. Al agotar chat se informará la indisponibilidad y se podrán mostrar fuentes recuperadas. No se presentará una salida simulada como respuesta real.

Entrega: selección de modelo medible y respaldo visible. Aceptación: un fallo recuperable puede cambiar de proveedor sin repetir herramientas ya completadas; errores de credenciales o de contrato no se ocultan como falta de cuota; el informe compara calidad y consumo total por tarea.

## Etapa 12 Interfaz y sugerencias de consola

| Subítem de Fibot | Contenido |
| --- | --- |
| Chat | Consulta general u operativa, selección opcional de agentes, citas, modelo y actividad. |
| Cargar información | Prompt exportable, Markdown, metadatos, vista previa y confirmación. |
| Documentos | Corpus vigente, producto, procedencia, estado, reemplazo, retirada y reintento. |
| Historial | Conversaciones compartidas y revisión de respuestas valoradas. |

- [x] Integrar los subítems conservando enlaces a conversaciones y la ruta existente de Fibot.
- [x] Mostrar progreso de carga y disponibilidad independiente de corpus, embeddings y chat.
- [x] Añadir panel de fuentes y vista de actividad: búsquedas, consultas, resultados, duración, errores y proveedor efectivo. Representar operaciones observables, no razonamiento interno del modelo.
- [x] Presentar comandos sugeridos en bloques copiables con equipo de destino, parámetros a completar, requisitos, efecto, resultado esperado y fuente.
- [x] Diferenciar claramente un resultado esperado de una salida observada. Permitir analizar una salida pegada, identificándola como aportada por el usuario.
- [x] No conectar el chat con ejecutores SSH, terminales ni acciones de reinicio o modificación. No agregar un botón de ejecución.

Entrega: flujo completo revisable desde el navegador. Aceptación: carga, consulta, apertura de citas y seguimiento del historial funcionan; sugerir un comando no produce ninguna ejecución remota.

## Etapa 13 Feedback y mejora

- [x] Extender 👍/👎 con motivos opcionales `fuente_equivocada`, `dato_incorrecto`, `falto_informacion` y comentario acotado.
- [x] Registrar una valoración por usuario y turno, modificable o retirable, junto a la autoría. Evitar que un usuario sobrescriba silenciosamente el voto de otro.
- [x] Migrar las valoraciones actuales preservando el voto y atribuyéndolo según el propietario registrado del chat en el modelo actual; conservar datos originales ante cualquier caso ambiguo.
- [x] Compartir la revisión de feedback y permitir estados simples: pendiente, revisado, cambio aplicado y reevaluado.
- [x] Asociar el feedback a los extractos y resultados del turno, sin recalcular evidencia a partir del corpus actual.
- [ ] Convertir los casos útiles en preguntas de evaluación revisadas manualmente.

| Falla confirmada | Trabajo de corrección |
| --- | --- |
| Fuente equivocada | Revisar producto, filtros, ranking y fragmentación. |
| Fuente desactualizada o incorrecta | Corregir el documento y reemplazarlo. |
| Interpretación errónea con evidencia correcta | Ajustar instrucciones, contexto o selección de modelo. |
| Información faltante | Incorporar documentación o mejorar la recuperación. |
| Consulta operativa errónea | Revisar herramienta, alcance y cobertura. |

El feedback no modifica automáticamente embeddings, ranking ni pesos del modelo. Una respuesta histórica tampoco se reescribe por recibir un voto. El cambio se comprueba ejecutando de nuevo el caso y comparándolo con el resto de la evaluación.

Entrega: revisión compartida orientada a casos reproducibles. Aceptación: un 👎 puede rastrearse hasta la evidencia original y la corrección se mide antes de considerarse resuelta.

## Etapa 14 Preparar el corpus oficial de Wazuh

- [ ] Verificar en el lab la versión instalada del Manager y los componentes relevantes mediante API o paquetes. El uso de Community Scripts hace unas seis semanas no determina la versión actual.
- [x] Descargar una selección de páginas oficiales aplicables, conservando títulos, URL, secciones y fecha de obtención, respetando las condiciones de las fuentes.
- [x] Comenzar por recolección de logs, Archives y Alerts, decoders y reglas, API del Manager, API del Indexer, inventario y vulnerabilidades.
- [ ] Terminar la revisión de aplicabilidad y cargar por el circuito de usuario. La conversión al contrato Markdown ya está preparada y validada; se conservan los originales.
- [x] Identificar explícitamente documentación de otra versión o de versión desconocida; no presentarla como comprobada para el lab.
- [x] Incorporar después nuevos productos mediante metadatos, sin cambiar el formato base. Un conector de datos vivos de NetBox u otro servicio requiere una tarea independiente.

La aplicación se construye con un corpus de prueba pequeño antes de esta etapa. La selección inicial no descarga toda la web de Wazuh ni establece actualizaciones automáticas. La obtención de fuentes y su normalización son tareas explícitas de preparación.

Entrega: corpus inicial revisado y trazable. Aceptación: cada procedimiento técnico tiene origen identificable y las referencias de versión no se deducen de la antigüedad de la instalación.

## Etapa 15 Evaluación local y validación real

### Pruebas sin claves del lab

- [x] Probar esquema, parsing, tamaño, saneamiento, metadatos desconocidos y documentos vacíos.
- [x] Comprobar chunking, bloques largos, comandos, requisitos y solapamientos.
- [x] Usar un PostgreSQL real de prueba para transacciones, búsqueda SQL, activación, retirada y persistencia. Los vectores sintéticos verifican la lógica, no la calidad semántica.
- [x] Simular cuotas, timeouts, respuestas incompletas y fallos de herramientas/proveedores.
- [x] Probar idempotencia, reintento, reinicio durante indexación y reemplazo fallido.
- [x] Verificar preguntas sin agentes, rechazo operativo sin alcance, acceso compartido y rechazo de solicitudes sin autenticación.
- [x] Probar fuentes inexistentes, filtros de versión, citas inválidas y rechazo de herramientas de consola solicitadas desde instrucciones incrustadas. La resistencia semántica del modelo y la aplicabilidad de fuentes se evalúan además en el lab.
- [x] Revisar visualmente carga, progreso, referencias, respuestas, historial y feedback con datos de prueba identificados.

### Pruebas dentro del lab

- [x] Preparar una ejecución manual y acotada desde el entorno del lab, usando sus secretos configurados sin exportar claves ni imprimirlas en logs.
- [ ] Verificar el contrato real de BGE-M3, las llamadas de herramientas en Groq y Cloudflare y el consumo comunicado por los proveedores.
- [ ] Confirmar acceso y resultados de Wazuh con consultas de lectura y referencias verificables.
- [ ] Probar unas pocas preguntas completas antes de ampliar la evaluación. Simular los errores de agotamiento; no consumir deliberadamente toda la cuota para probar el respaldo.
- [ ] Emitir un informe con casos aprobados, fallidos y no ejecutados. La ausencia de claves no equivale a una validación real aprobada.

### Calidad y comparación de modelos

Preparar entre 30 y 50 preguntas de Wazuh con fuentes esperadas y puntos de respuesta revisados. Incluir preguntas generales, identificadores exactos, varias fuentes, documentación ausente, seguimiento de chat y consultas mixtas. Versionar casos y configuración para comparar resultados sin modificar todas las variables a la vez.

Medir recuperación de la fuente correcta entre los primeros cinco resultados, cobertura de las preguntas que necesitan varias fuentes, fidelidad, citas, latencia, tokens y cantidad de llamadas. Comparar 20B y 120B con las mismas preguntas y contexto. La evaluación humana valida la corrección técnica; un evaluador automático solo sirve de apoyo.

Entrega: informe local y otro de integración y calidad real, claramente diferenciados. Aceptación: las pruebas de ausencia de ejecución, alcance explícito, autenticación, conservación de evidencia y publicación completa deben pasar; los casos documentales del piloto deben quedar revisados y sus errores resueltos antes de habilitar el uso habitual. La calidad del modelo no se declara comprobada únicamente por aprobar mocks.

## Etapa 16 Despliegue y operación

- [x] Actualizar GitHub Actions conservando el despliegue en el LXC Debian y la provisión de secretos existente.
- [x] Reemplazar el ciclo ordinario de detener todo el Compose por una actualización que preserve PostgreSQL cuando no cambie su servicio.
- [x] Establecer el orden de comprobación de PostgreSQL, migraciones, backend y frontend. Revisar resultados de salud en vez de considerar suficiente que los contenedores figuren iniciados.
- [x] Separar pruebas locales de las verificaciones reales con secretos; ejecutar estas últimas manualmente o mediante un paso controlado de integración.
- [x] Documentar carga, reemplazo, retirada, reintento, estado de cuotas, backup y restauración.
- [x] Preparar reversión de la versión de aplicación y recuperación de datos; deshabilitar el RAG debe conservar corpus y conversaciones.
- [ ] Verificar una carga real, una actualización pequeña, una consulta documental sin agentes, una consulta mixta y la revisión de su feedback.

Entrega: función operativa en el lab con recuperación documentada. Aceptación: la información sobrevive a un despliegue ordinario, las claves no aparecen en informes y la indisponibilidad de proveedores se muestra sin recurrir a pago o datos simulados.

## Orden de entregas

| Hito | Etapas | Resultado revisable |
| --- | --- | --- |
| 1 | 1 a 4 | Base independiente, formato, prompt y carga con vista previa. |
| 2 | 5 a 8 | Indexación sencilla, incremental y búsqueda de extractos. |
| 3 | 9 a 12 | Chat general y compartido, citas, proveedores y comandos sugeridos. |
| 4 | 13 a 15 | Feedback, corpus oficial y evaluación de calidad. |
| 5 | 16 | Despliegue y aceptación en el lab. |

Las pruebas locales acompañan cada hito. La preparación de preguntas de evaluación comienza junto con el corpus de prueba; la integración real se ejecuta cuando el entorno dispone de credenciales. No se necesita completar todo para revisar el primer circuito de carga y búsqueda.

## Organización prevista de los cambios

Los módulos efectivos se describen en el documento de operación; este cuadro conserva la distribución por áreas.

| Área | Archivos existentes o módulos previstos |
| --- | --- |
| Configuración y dependencias | `backend/config.py`, `backend/.env.example`, `backend/requirements.txt` |
| Persistencia RAG | Nuevos `backend/rag_database.py`, modelos RAG y migraciones independientes |
| Documentos | Nuevo router de documentos y servicios de validación, fragmentación e indexación |
| Embeddings y búsqueda | Nuevos clientes Cloudflare y servicio de recuperación documental |
| Proveedores y orquestación | `backend/services/fibot.py`, adaptadores de chat y contabilidad por proveedor |
| Chat y feedback | `backend/routers/fibot.py`, `backend/models/fibot.py`, migraciones SQLite necesarias |
| Interfaz | `frontend/src/components/fibot/`, `frontend/src/App.tsx`, `frontend/src/components/Layout.tsx` |
| Evaluación | Nuevos casos y ejecutor de pruebas RAG; pruebas existentes de Fibot actualizadas |
| Infraestructura | `docker-compose.yml`, `.github/workflows/deploy.yml` |

## Comprobaciones pendientes antes del uso real

No quedan preguntas de alcance bloqueantes para preparar la implementación. Durante el trabajo habrá que verificar:

1. Versiones instaladas de Wazuh y compatibilidad del corpus seleccionado.
2. Memoria y espacio disponibles en el LXC para PostgreSQL y el tamaño inicial del corpus.
3. Acceso a Cloudflare, modalidad Free y límites efectivos de Groq/Cloudflare sin exponer credenciales.
4. Contratos y capacidades efectivos de las APIs utilizadas, especialmente embeddings y llamadas de herramientas.
5. Destino y prueba de restauración de las copias del nuevo volumen.
6. Resultados de la evaluación real que permitirán ajustar chunking, contexto y selección 20B/120B.

## Referencias técnicas

- [Documentación oficial de Wazuh](https://documentation.wazuh.com/current/index.html).
- [Método de instalación indicado por el usuario](https://community-scripts.org/scripts/wazuh).
- [pgvector y búsqueda híbrida](https://github.com/pgvector/pgvector#hybrid-search).
- [SQLAlchemy con asyncpg](https://docs.sqlalchemy.org/en/20/dialects/postgresql.html#asyncpg).
- [BGE-M3 en Cloudflare](https://developers.cloudflare.com/workers-ai/models/bge-m3/).
- [GPT OSS 120B en Cloudflare](https://developers.cloudflare.com/workers-ai/models/gpt-oss-120b/) y [20B](https://developers.cloudflare.com/workers-ai/models/gpt-oss-20b/).
- [Compatibilidad de API de Cloudflare](https://developers.cloudflare.com/workers-ai/configuration/open-ai-compatibility/).
- [Cuotas de Cloudflare](https://developers.cloudflare.com/workers-ai/platform/pricing/) y [límites de Groq](https://console.groq.com/docs/rate-limits).

Los límites, modelos y versiones se verificarán al implementar y habilitar los proveedores; este plan no fija precios ni cuotas de cuenta que todavía no se hayan comprobado.
