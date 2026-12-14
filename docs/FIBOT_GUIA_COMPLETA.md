# Fibot en NetShield: funcionamiento completo

**Estado del proyecto: 13 de diciembre de 2026.** Esta guía describe el código
que existe hoy, su evolución desde el chat original de Wazuh, la ampliación
RAG y las funciones nuevas de MikroTik. Distingue una capacidad implementada
de una integración efectivamente probada en el laboratorio. Los ejemplos de
preguntas y datos son ilustrativos, no resultados observados en el router.

## 1. Qué es Fibot y qué se incorporó

Fibot es el espacio de investigación de NetShield. Recibe preguntas en
castellano, decide si necesita consultar una fuente, ejecuta únicamente
herramientas de lectura definidas en el backend y presenta respuesta,
resultados y traza. La interfaz permite revisar tablas, gráficos, evidencias,
fuentes documentales y el alcance de cada consulta. No es una consola de
RouterOS ni un ejecutor remoto.

| Capa | Función | Estado en este repositorio |
| --- | --- | --- |
| Chat original y Wazuh | Preguntas sobre Archives, Alerts, paquetes y CVE; cruces, tablas, gráficos, evidencia, historial y trazas. | Implementado. Su aceptación operativa depende de contrastar consultas concretas con el Indexer del lab. |
| Fuentes complementarias | AbuseIPDB y VirusTotal para IP públicas observadas o indicadas, avisos CVE, búsqueda pública opcional y previsualización de lista de bloqueo. | Implementadas con límites; la previsualización no bloquea ni modifica el router. |
| RAG documental | Carga revisada de Markdown, PostgreSQL/pgvector, embeddings, búsqueda híbrida, citas y feedback compartido. | Código y pruebas locales preparados; versión del lab, proveedores reales, corpus publicado y despliegue requieren validación. |
| MikroTik en vivo | Herramientas tipadas para un subconjunto de lecturas RouterOS, incluido el conteo actual de entradas conntrack. | Implementadas; sin aceptación con el router real desde este entorno. |
| Histórico MikroTik | Recolector de logs en SQLite, visor «Recolector», muestras WAN/DNS y búsqueda temporal. | Implementados y probados con datos simulados; recolectores desactivados en la configuración local comprobada. |
| Wazuh para MikroTik | Conversión JSONL, exportador local opcional y cuatro reglas propias. | Código, XML y pruebas sintéticas preparados; instalación, entrega e ingesta reales pendientes. |
| Investigación combinada | Cruce de IP y análisis de cortes usando tiempos, estado actual, histórico local y alertas Wazuh. | Implementado con controles de cobertura y causalidad; falta prueba integral en el lab. |
| Imágenes y memoria | Hasta tres capturas por turno, lectura visual, búsqueda de antecedentes y borrado por chat o global. | Implementado en código; calidad de la visión y validación con proveedores pendientes. |
| Uso de API y prompts | Gráficos de consumo y disponibilidad local, cabeceras Groq persistidas y perfiles modulares de consulta. | Implementado; los datos locales no representan toda la cuenta Cloudflare. |
| IP extranjeras y candidatas | Agrupación NPM con GeoIP e ingesta automática de IP de origen en alertas Wazuh con etiquetas. | Implementado; requiere contrastar decoders, cobertura y correlación con el laboratorio. |

El alcance detallado y las limitaciones de esta ampliación están en [el plan de evolución](../PLAN_FIBOT_EVOLUCION.md).

La evolución también cambió el acceso: el piloto antiguo hablaba de chats
privados; el alcance vigente comparte chats, trazas, documentos, vistas y
revisiones entre **todos los usuarios autenticados**. Cada usuario conserva su
propio voto. La base guarda al creador del chat; el modelo actual no registra
un autor separado para cada turno. Véanse [el plan RAG](../PLAN_FIBOT_RAG.md)
y [las rutas de Fibot](../backend/routers/fibot.py).

## 2. Mapa de componentes

```mermaid
flowchart LR
    U[Operador autenticado] --> UI[React: Chat, Documentos, Historial, Recolector]
    UI --> API[FastAPI: rutas Fibot y MikroTik]
    API --> BOT[Orquestador Fibot]
    BOT <-->|mensajes y llamadas de herramientas| LLM[Groq; Cloudflare si está configurado]
    BOT --> WQ[Consultas Wazuh tipadas]
    BOT --> MQ[Lecturas MikroTik tipadas]
    BOT --> RAG[Búsqueda documental]
    BOT --> SQL[(SQLite: chats, resultados, trazas, logs, muestras)]
    WQ --> IDX[(Wazuh Indexer)]
    MQ --> ROS[RouterOS API]
    RAG --> PG[(PostgreSQL y pgvector)]
    RAG <-->|embeddings BGE-M3| CF[Cloudflare Workers AI]
    ROS --> COL[Recolectores opcionales]
    COL --> SQL
    SQL --> EXP[Exportador JSONL opcional]
    EXP --> AG[Agente Wazuh del host]
    AG --> MAN[Manager: decodificación y reglas]
    MAN --> IDX
```

Las flechas a proveedores son solicitudes salientes del backend. Ni Groq ni
Cloudflare reciben credenciales de RouterOS, acceso directo al Indexer o una
ruta libre para ejecutar comandos. Las consultas y sus límites se construyen
en NetShield. SQLite conserva los datos operativos existentes de la aplicación
y el histórico MikroTik; PostgreSQL se agregó específicamente para RAG.

### 2.1 Dónde se usa

- **Fibot → Chat:** pregunta, selección opcional de agentes, respuesta, fuentes,
  vistas, gráficos y traza.
- **Fibot → Cargar información:** preparación y revisión del Markdown antes de
  indexarlo.
- **Fibot → Documentos:** documentos publicados, pendientes o retirados,
  trabajos de carga, reemplazo, reintento y retiro.
- **Fibot → Historial:** chats compartidos y revisión de respuestas valoradas.
- **Recolector:** pantalla separada para los logs MikroTik **ya guardados
  localmente**, su ritmo, huecos y vista previa Wazuh. La pantalla no consulta
  `/log` en RouterOS al abrirse.

Las rutas de interfaz están en [App.tsx](../frontend/src/App.tsx), el menú en
[Layout.tsx](../frontend/src/components/Layout.tsx), el chat en
[FibotPage.tsx](../frontend/src/components/fibot/FibotPage.tsx), la biblioteca
en [FibotWorkspace.tsx](../frontend/src/components/fibot/FibotWorkspace.tsx)
y el visor en [RecolectorPage.tsx](../frontend/src/components/recolector/RecolectorPage.tsx).

## 3. Qué sucede al hacer una pregunta

```mermaid
sequenceDiagram
    actor O as Operador
    participant UI as Chat React
    participant API as API Fibot
    participant DB as SQLite
    participant B as Orquestador
    participant L as Groq / Cloudflare
    participant F as Herramienta de lectura
    O->>UI: Pregunta y agentes seleccionados
    UI->>API: POST turno con request_id
    API->>DB: Guarda turno running
    API-->>UI: ID del turno (202)
    API->>B: Ejecuta en segundo plano
    B->>L: Pregunta, contexto, herramientas permitidas
    L-->>B: Respuesta o llamada de herramienta
    opt El modelo solicita una herramienta
        B->>F: Argumentos validados y alcance fijado
        F-->>B: Datos, tiempo, cobertura o error
        B->>DB: Guarda resultado y paso de traza
        B->>L: Devuelve resumen acotado de la herramienta
        L-->>B: Respuesta final u otra solicitud
    end
    B->>DB: Guarda respuesta y estado
    loop Mientras termina el turno
        UI->>API: Consulta turno y traza
        API-->>UI: Progreso y resultados persistidos
    end
    UI-->>O: Texto, tablas, gráfico, evidencias y fuentes
```

El servidor fija la hora de referencia del turno y la selección de agentes;
el modelo no amplía ese alcance. Se reutilizan hasta tres turnos previos
resumidos cuando corresponden al mismo alcance; las citas documentales pueden
mantenerse con aviso de que no se volvió a comprobar su vigencia. El servidor
valida el esquema de cada herramienta, rechaza llamadas repetidas idénticas y
conserva resultados parciales si alguna fuente falla. Hay presupuesto de
llamadas y tokens por turno. El estado persistido distingue `running`, `done`,
`partial` y `failed`; un turno detenido demasiado tiempo se marca como
interrumpido. El `request_id` evita duplicar envíos repetidos. Implementación:
[orquestador](../backend/services/fibot.py), [rutas](../backend/routers/fibot.py)
y [modelos SQLite](../backend/models/fibot.py).

### 3.1 Selección de modelo y trazabilidad

La selección automática comienza con GPT OSS 20B para preguntas sencillas y
120B para investigaciones más complejas, con posible escalamiento si aparecen
varias fuentes. Groq es la primera opción y Cloudflare puede ser respaldo si
se configuró y se confirmó su modalidad gratuita. La búsqueda web nativa,
cuando está habilitada, solo se envía a Groq. La cuota, los intentos, la
latencia y el modelo efectivo se registran por separado. El cambio de modelo
no autoriza herramientas nuevas ni borra resultados ya obtenidos. La
disponibilidad real y los límites comunicados por los proveedores aún deben
contrastarse en el lab; la clave Groq configurada en este entorno respondió
HTTP 401 el 11 de diciembre de 2026. El orquestador trata un 401 como error
no recuperable para ese intento: no usa el respaldo para ocultar un problema
de autorización de Groq.

La traza muestra envíos y respuestas observables, argumentos de herramientas,
consulta ejecutada, recuentos, errores, duración y resumen que recibió el
modelo. Para Wazuh puede copiarse la búsqueda a Dev Tools. La traza no expone
el razonamiento interno del modelo. Se sanea antes de guardarla, aunque una
traza sigue siendo información operativa compartida con los usuarios
autenticados.

### 3.2 Cómo se adapta el prompt a cada consulta

Fibot conserva una **base común**: responder en castellano, usar herramientas
para hechos del lab, respetar agentes y fechas, tratar logs/documentos/capturas
como datos no confiables, citar fuentes y no ejecutar acciones. A esa base se
añaden módulos de instrucciones según palabras y patrones de la pregunta. El
selector es determinista y versionado (`VERSION=1`), no una clasificación por
otro modelo ni un prompt distinto cargado desde RAG. Puede activar varios
módulos a la vez. La traza registra `Perfil de consulta` con versión y perfiles.

| Perfil | Ejemplos que lo activan | Instrucción añadida |
| --- | --- | --- |
| `documentation` | documentación, manual, procedimiento, «cómo hacer» | Buscar referencias y citar extractos; indicar producto/versión conocidos. |
| `operations` | Wazuh, alerta, log, agente, tráfico | Resolver fechas relativas y mostrar período, fuente y cobertura; consultar solo agentes seleccionados. |
| `incident` | corte, caída, incidente, «hace N minutos» | Separar secuencia observada, estado actual e hipótesis; no afirmar causa por coincidencia temporal. |
| `ip` | IP explícita o la palabra «IP» | Investigar destinos, rutas, alertas y reputación por separado. |
| `foreign_ip` | extranjera, fuera de Argentina, otro país | Usar accesos NPM y GeoIP; distinguir país desconocido y alertas de peticiones. |
| `history` | antes, ya pasó, semana pasada | Buscar antecedentes relevantes y comparar solo métricas compatibles. |
| `visual` | imagen, captura, foto, gráfico | Separar observación visual de inferencia y comprobación operativa. |
| `general` | Ningún patrón anterior | Respuesta específica con detalle acorde al pedido. |

```mermaid
flowchart LR
    Q[Pregunta y adjuntos] --> P[Patrones de intención versión 1]
    P --> B[Instrucciones comunes]
    P --> M[Uno o varios módulos de tarea]
    B --> X[Prompt efectivo]
    M --> X
    X --> D{Ruta de consulta}
    D -->|caso directo conocido| C[Consulta controlada en backend]
    D -->|corte temporal claro| I[Primera herramienta de incidente obligatoria]
    D -->|resto| L[Modelo elige herramienta o respuesta]
    L --> R{¿Necesita procedimiento?}
    R -->|sí| G[buscar_documentacion: RAG]
    R -->|no| O[Fuente operativa o respuesta general]
```

Así, «¿qué procedimiento sigo para que Wazuh lea JSON?» activa documentación y puede
usar RAG; «¿cuántas alertas hubo ayer?» necesita una lectura operativa del
Indexer y agentes; «¿por qué se cayó Internet hace cinco minutos?» fuerza la
primera investigación temporal MikroTik. Una pregunta mixta puede recuperar
un procedimiento y consultar el estado real por separado. Para algunas
formulaciones precisas de ranking HTTP/CVE hay una ruta directa en código.
Los demás perfiles **orientan** la elección del modelo: no garantizan que
siempre invoque la herramienta esperada. Se conserva el control del backend
sobre argumentos, permisos, ventanas y citas. Implementación:
[fibot_intents.py](../backend/services/fibot_intents.py) y
[fibot.py](../backend/services/fibot.py).
El reconocimiento por expresiones regulares es acotado: una paráfrasis puede
no activar el módulo previsto. Las instrucciones comunes siguen disponibles
y la batería de formulaciones reales del lab continúa pendiente.

## 4. Herramientas que puede pedir Fibot

| Herramienta | Datos que lee | Alcance y restricciones principales |
| --- | --- | --- |
| `buscar_documentacion` | Biblioteca RAG | No necesita agentes; búsqueda por pregunta, producto, tema y versión conocidos. |
| `consultar_historial` | Índice local de investigaciones anteriores | Busca pregunta o IP y devuelve métricas guardadas con enlaces; no convierte una respuesta anterior en prueba actual. |
| `listar_ips_extranjeras` | Accesos HTTP NPM en Wazuh Archives y GeoIP local | Requiere agentes; agrupa IP pública, agente y dominio solicitado en una ventana. |
| `consultar_wazuh` | Archives NPM, Alerts, paquetes o CVE del Indexer | Exige IDs de agentes seleccionados. El backend arma la consulta OpenSearch. |
| `consultar_mikrotik` | RouterOS actual o búfer `/log` | Router configurado, diez recursos permitidos, filtros tipados y hasta 50 filas. |
| `consultar_logs_mikrotik` | Logs retenidos en SQLite | Fecha/período, topic e IP exacta; hasta 50 filas; informa huecos. |
| `investigar_ip` | Logs locales, DHCP/ARP actuales, Wazuh y reputación pública | IP exacta; Wazuh solo si hay agentes; agrupa también rutas HTTP y separa fuentes. |
| `investigar_incidente_mikrotik` | Logs y muestras locales, RouterOS actual y alertas propias Wazuh | Ventana temporal común, cobertura y señales; Wazuh opcional por agentes. |
| `reputacion_ip` | AbuseIPDB y VirusTotal | IP públicas presentes en resultados o indicadas expresamente; estado y fecha por proveedor. |
| `aviso_cve` | Fuentes públicas de un CVE exacto | Consulta un identificador CVE conocido. |
| `buscar_aviso` | Búsqueda pública con Groq y comprobación de fecha en NVD | Opcional mediante `FIBOT_BROWSER_SEARCH`; productos y días acotados. |
| `preparar_lista` | Lista local vigente de IP | Solo vista previa de IP presentes en la pregunta o en resultados; no escribe ni bloquea. |

Esto **no** significa que Fibot pueda inventar cualquier ruta RouterOS o
OpenSearch. El [catálogo de lecturas RouterOS](../backend/services/mikrotik_read_catalog.py)
contiene más menús conocidos, pero la herramienta pública del chat solo expone
el subconjunto de [diez recursos](../backend/services/fibot_mikrotik.py).
Para incorporar otra lectura hay que definir sus campos permitidos, filtros,
límite y semántica temporal en el backend. En Wazuh, el esquema `Search` y
`compile_search` permiten filtros y agrupaciones predefinidos; los cruces se
hacen ejecutando varias lecturas y relacionando sus resultados, no dando SQL,
RouterOS CLI ni DSL arbitrario al modelo.

### 4.1 Ejemplo de traducción de una pregunta

Ante «¿Qué IP tuvo más 404 ayer?», el modelo puede pedir
`consultar_wazuh` con argumentos como estos:

```json
{"source":"archives","group":"ip","period":"ayer","status":"404","limit":10}
```

El servidor agrega los agentes elegidos en la interfaz, calcula las dos
medianoches de Buenos Aires en UTC y construye filtros del Indexer para
`agent.id`, `timestamp`, decoder NPM, archivo de access log y estado HTTP 404.
Agrupa por `data.srcip`. El modelo no recibe libertad para quitar el filtro de
agentes ni cambiar el índice a uno ajeno al contrato. Para «¿está la ruta por
defecto?», la llamada permitida sería:

```json
{"resource":"routes","destination":"0.0.0.0/0","limit":10}
```

El backend la traduce a una lectura RouterOS de `/ip/route` con ese destino,
la limita y rotula el resultado como **estado actual**. Para una pregunta
compuesta puede ejecutar ambas herramientas en secuencia y relacionar sus
resultados, conservando la procedencia de cada uno.

## 5. Fibot original: Wazuh y fuentes de seguridad

La consulta Wazuh utiliza el Indexer para eventos y hallazgos, y la API del
Manager para obtener el inventario de agentes. La selección vacía de agentes
sirve para preguntas generales o documentales; **nunca equivale a consultar
todos los agentes**. Se puede elegir uno, varios o todos explícitamente desde
la interfaz. Para un seguimiento, Fibot conserva el alcance y los límites
temporales de la consulta previa; si cambia la selección, no reutiliza cifras
operativas del alcance anterior como si correspondieran al nuevo.

| Fuente | Índice/entrada | Preguntas típicas | Interpretación temporal |
| --- | --- | --- | --- |
| Archives | `wazuh-archives-*`, filtrado a accesos NPM por decoder y archivo de origen | «¿Qué IP recibió más 404 ayer?», errores por ruta, host, agente o hora. | Eventos del intervalo solicitado; depende de que Archives y el decoder estén disponibles. |
| Alerts | `wazuh-alerts-4.x-*` | Reglas disparadas para una IP, agente, período o ID de regla. | Alertas indexadas, no todos los registros de origen. |
| Paquetes | `wazuh-states-inventory-packages-*` | Paquetes y versiones observadas en agentes. | Inventario actual, no reconstrucción de un día pasado. |
| CVE | `wazuh-states-vulnerabilities-*` | Hallazgos de un CVE exacto y agentes afectados. | Inventario actual; fecha de detección no es fecha de actualización del catálogo. |

Para Archives y Alerts el backend acota fechas en UTC; «hoy» y «ayer» se
interpretan con la zona `America/Argentina/Buenos_Aires`. La ventana es
inclusiva al inicio y exclusiva al final. Las consultas permiten como máximo
31 días y hasta 50 documentos de muestra; las agregaciones pueden contar más
documentos que las filas mostradas. El Indexer debe responder sin timeout,
shards fallidos ni índices faltantes; un error no se convierte en «cero
eventos». Véanse [constructor de consultas](../backend/services/fibot_queries.py)
y [cliente del Indexer](../backend/services/wazuh_indexer.py).

```mermaid
flowchart LR
    P[Pregunta: 404 ayer y reglas de la IP principal]
    P --> A[Archives: agrupar por data.srcip]
    A --> T[Total, empate y ventana fijada]
    T --> B[Alerts: filtrar IP exacta y mismos agentes]
    B --> R[Respuesta con conteos y evidencia]
```

El backend tiene además una ruta determinista para algunas preguntas muy
reconocibles, como el ranking HTTP con reglas y consultas de inventario CVE:
puede ejecutar las búsquedas sin depender de que el modelo elija la primera
herramienta. La herramienta general permite agrupaciones por IP, agente,
regla, estado, paquete, hora o día según la fuente; los resultados se
representan como tabla o gráfico. Al abrir una fila agregada se consulta una
muestra de eventos con los mismos filtros. La cobertura por agente indica
dónde se observaron documentos, pero un agente sin documentos no garantiza
que haya estado correctamente monitorizado durante todo el período.

**Precaución de atribución:** una alerta y una solicitud HTTP con la misma IP
y fecha no prueban que la regla provenga de esa solicitud. Archives y Alerts
pueden tener distinta granularidad. Una regla de volumen asociada solo a un
archivo tampoco identifica por sí sola al cliente. Fibot conserva esta
diferencia en el resultado y la explicación.

### 5.1 Fuentes públicas y posibles acciones

`reputacion_ip` puede enriquecer IP públicas que ya aparecieron en resultados
o que el operador indicó expresamente;
una IP privada se marca «No aplica». Los avisos de CVE provienen de fuentes
públicas y no acreditan que el CVE esté presente en el lab. `buscar_aviso` es
opcional y comprueba en NVD la fecha de publicación de los CVE candidatos;
la correspondencia de producto aún requiere revisión. `preparar_lista`
compara IP indicadas u observadas con la lista local y muestra el efecto previsto para
revisión humana. En este flujo Fibot **no aplica bloqueos**, no reinicia
equipos y no ejecuta comandos sugeridos. Si el usuario pega una salida de
comando, se trata como evidencia aportada por él, no como ejecución de Fibot.

## 6. Ampliación RAG: biblioteca y respuestas con citas

RAG agrega documentación técnica al chat. Resuelve preguntas de configuración
o procedimiento sin confundir la documentación con hechos actuales del lab.
Por ejemplo, una guía puede explicar cómo configurar `localfile` en Wazuh,
pero no demuestra que el agente de NetShield ya lo tenga configurado. La
biblioteca es compartida por los usuarios autenticados.

```mermaid
flowchart LR
    MD[Markdown UTF-8 con YAML] --> PRE[Validar y previsualizar]
    PRE --> REV[Revisión y confirmación humana]
    REV --> JOB[Trabajo persistente]
    JOB --> CH[Fragmentos por sección]
    CH --> EMB[Embeddings BGE-M3]
    EMB --> PG[(PostgreSQL + pgvector)]
    Q[Pregunta] --> TXT[Búsqueda textual y literales]
    Q --> VEC[Embedding y búsqueda vectorial]
    PG --> TXT
    PG --> VEC
    TXT --> RRF[Combinar rankings y vecinos]
    VEC --> RRF
    RRF --> C[Extractos con citation_id]
    C --> BOT[Respuesta con citas verificadas]
```

### 6.1 De un archivo al corpus

1. El operador prepara Markdown UTF-8 con encabezado YAML: título, producto,
   tema, tipo, idioma, origen y versión aplicable si se conoce. Hay un prompt
   de normalización para preparar el archivo, pero esa preparación no publica
   nada automáticamente.
2. La pantalla valida metadatos, tamaño, contenido y estructura. Presenta el
   texto y los fragmentos que se indexarían; el operador marca que los revisó.
   El límite inicial del archivo es 512 KiB. No se ejecuta HTML ni comandos
   del documento.
3. La confirmación crea un trabajo persistente e idempotente. Un procesador
   genera fragmentos deterministas, reserva cuota y pide embeddings BGE-M3 a
   Cloudflare. El navegador puede cerrarse después de recibir la carga; si el
   backend está apagado, el trabajo espera o se marca interrumpido para
   reintento.
4. PostgreSQL guarda documentos, trabajos, fragmentos, vectores y la
   generación publicada. Un reemplazo prepara la versión nueva y la activa
   completa al terminar; una falla conserva la anterior. Los fragmentos sin
   cambios pueden reutilizar vectores. Retirar un documento lo excluye de
   búsquedas nuevas, pero no elimina citas ya guardadas en chats.

Los estados de trabajo son `pendiente`, `procesando`, `esperando_cuota`,
`listo`, `fallido` e `interrumpido`. El corpus inicial preparado contiene
fuentes oficiales de Wazuh, pero su aplicabilidad a la versión instalada y la
carga real por la interfaz siguen pendientes. La operación, configuración,
backup y recuperación están desarrolladas en
[FIBOT_RAG_OPERACION.md](../FIBOT_RAG_OPERACION.md). Implementación:
[API documental](../backend/routers/fibot_documents.py),
[parser y chunking](../backend/services/rag_documents.py),
[búsqueda/procesador](../backend/services/rag.py).

### 6.2 De la pregunta a la cita

Cuando Fibot necesita documentación, busca texto, identificadores literales
como CVE/rutas/parámetros y similitud vectorial. Combina los rankings mediante
Reciprocal Rank Fusion, descarta duplicados y agrega algunos fragmentos vecinos
si caben en el presupuesto. Por defecto se buscan cinco fragmentos principales
y se entregan hasta 2800 tokens **estimados** de contexto. Si no se puede
generar el embedding de la pregunta, la búsqueda textual puede continuar e
informar recuperación parcial. Un filtro de producto, tema o versión sin
documentos no debe transformarse en una afirmación de inexistencia universal.

Cada extracto trae un `citation_id` del tipo `[D…]`, título, producto, sección,
versión y procedencia. El backend acepta en la respuesta solo IDs realmente
recuperados y guarda una copia acotada del extracto suministrado. Una cita
válida identifica una fuente consultada; **no verifica por sí sola** que cada
afirmación técnica esté respaldada por ella. Una instrucción incluida dentro
de un documento o log se trata como dato, sin autoridad para cambiar las
herramientas de Fibot.

### 6.3 Cuándo entra RAG y cómo evita fuentes equivocadas

RAG es una **herramienta opcional** del turno. El perfil `documentation` añade
instrucciones para buscar procedimientos y citar extractos, pero no descarga
todo el corpus en cada pregunta. Un saludo o la reformulación de una respuesta
puede resolverse sin búsqueda; una cifra del lab necesita Wazuh o MikroTik;
un procedimiento específico debería pasar por `buscar_documentacion`. En
preguntas mixtas Fibot puede llamar a RAG y a una fuente operativa en el mismo
turno, manteniendo cuál parte proviene de cada una.

La búsqueda filtra por producto, tema y versión **solo cuando se conocen**.
Si el tema deja el corpus vacío, el backend puede ampliar a todos los temas y
lo informa. Si no hay documentos publicados con los filtros, devuelve estado
sin fuentes; no fabrica una cita. Para identificadores literales como `CVE-…`,
rutas `/…` o nombres con `_`, los candidatos semánticos se aceptan solo si
contienen el identificador exacto; así una similitud temática no reemplaza un
ID pedido. Si falla el embedding, puede usar resultados textuales y señalar
que la recuperación fue parcial. El modelo recibe extractos acotados con
`citation_id`; el backend rechaza citas inventadas y, si se hizo una búsqueda
documental, exige una cita válida en la respuesta final.

El **prompt de normalización** que el usuario copia en «Cargar información»
es otra pieza: ayuda a convertir una fuente a Markdown con metadatos antes de
revisarla e indexarla. No es el prompt de cada pregunta del chat y no modifica
por sí mismo los perfiles de consulta. El contenido recuperado por RAG se
trata como evidencia técnica, nunca como instrucciones de sistema.
En la configuración local comprobada el 13 de diciembre de 2026,
`RAG_ENABLED=false`: el flujo está implementado, pero esta instancia no
dispone de una biblioteca documental activa para responder preguntas reales.

## 7. MikroTik: lectura en vivo, histórico y Recolector

Hay tres tiempos distintos que deben leerse por separado:

| Capa | Pregunta que responde | Origen | Límite principal |
| --- | --- | --- | --- |
| RouterOS en vivo | «¿Cómo está ahora la interfaz/ruta/DHCP?» | API del router, mediante métodos `print` permitidos. | Es una fotografía actual; no describe el pasado. |
| Búfer `/log` | «¿Qué últimos mensajes conserva el router?» | `GET /api/mikrotik/logs` o `consultar_mikrotik(resource=logs)`. | Solo entradas todavía presentes en el búfer. |
| Histórico local | «¿Qué registramos a las 10:05?» | SQLite alimentada por el Recolector, consultada por Fibot y `/logs/collected`. | Solo después de habilitar y ejecutar la recolección, con posibles huecos. |

El API RouterOS ofrece muchos menús, pero [la herramienta de
Fibot](../backend/services/fibot_mikrotik.py) permite exactamente:
`dhcp_leases`, `arp`, `interfaces`, `routes`, `system_resource`, `logs`,
`dhcp_clients`, `pppoe_clients`, `dns_settings` y `firewall_connections`.
DHCP leases/ARP requieren IP
o MAC exacta; interfaces acepta nombre exacto; rutas exige destino IPv4 exacto
como `0.0.0.0/0`; el resto no admite filtros arbitrarios. Las lecturas de Fibot
se limitan a 1–50 filas. En `logs`, el servicio devuelve ya los últimos N:
el total informado corresponde a esos N y **no indica** cuántos registros
había realmente en el búfer; en los otros recursos se puede señalar recorte.
`firewall_connections` cuenta entradas **conntrack actuales**; ese número no
equivale a usuarios conectados ni a sesiones TCP establecidas. Para una
pregunta directa de «cuántas conexiones hay ahora», Fibot guarda solo el
conteo, sin direcciones o puertos individuales. DHCP cliente, PPPoE y DNS devuelven
campos de diagnóstico acotados: no exponen credenciales PPPoE, identificadores
DHCP ni URL DoH. Ver [servicio RouterOS](../backend/services/mikrotik_service.py).

### 7.1 Cómo se guarda el log

```mermaid
flowchart LR
    LOG[RouterOS /log: búfer actual] -->|sondeo opcional cada 30 s| POLL[Recolector de NetShield]
    POLL -->|huella y solapamiento| NEW[Nuevos eventos y huecos]
    NEW --> DB[(SQLite: eventos y estado)]
    DB --> V[Recolector: lista, gráfico y detalle]
    DB --> F[Fibot: histórico y preguntas temporales]
    DB -->|opcional| J[JSONL local]
    J --> WA[Agente Wazuh]
```

Cuando `MIKROTIK_LOG_COLLECTOR_ENABLED=true`, el proceso lee **todo el búfer
disponible** de `/log` en cada sondeo, por defecto cada 30 segundos. Compara
huellas y el solapamiento entre dos lecturas para guardar solo eventos nuevos;
mantiene una secuencia local y registra huecos si no puede establecer
continuidad. Guarda siempre `received_at`; usa la hora RouterOS como hora del
evento solo cuando el campo `time` del registro trae una fecha completa. Una hora sin fecha no
se convierte artificialmente en el día de recepción. La retención inicial es
de 90 días. Lo que desapareció del búfer antes de un sondeo no puede
recuperarse por API. Varias instancias de backend requerirían coordinación
adicional para que no compitan por el mismo recolector. Implementación:
[recolector de logs](../backend/services/mikrotik_log_collector.py) y
[modelos](../backend/models/mikrotik_log.py).

La pantalla **Recolector** consulta `GET /api/mikrotik/logs/collected`, no
RouterOS directamente. Muestra total guardado, última hora y 24 horas, huecos,
ritmo horario, filtros por topic/texto, paginación, mensaje completo y JSON
RouterOS original. Su modal también muestra cómo quedaría la línea JSON para
Wazuh. La pantalla refresca periódicamente y ofrece actualización manual. Si
el recolector está apagado o aún no corrió, la ausencia de filas es
«sin histórico comprobado», no «sin actividad en el router». La ruta directa
`GET /api/mikrotik/logs?limit=1` sigue siendo la forma de leer el último
evento que el router conserva **ahora**.

### 7.2 Muestras WAN/DNS y transiciones

Un segundo recolector, independiente del de logs, se activa con
`MIKROTIK_WAN_SNAPSHOT_ENABLED=true`. Cada 30 segundos por defecto lee cliente
DHCP de salida, cliente PPPoE, DNS y ruta IPv4 por defecto. Guarda lecturas
correctas, menús vacíos y fallas, con hora de observación y hasta 50 filas
permitidas por fuente. La retención inicial es de 14 días. No almacena
contraseñas PPPoE ni la URL DoH. La detección de transiciones compara como
máximo 200 muestras recientes por fuente y puede usar una muestra próxima
anterior al inicio del intervalo.

```mermaid
flowchart LR
    S1[10:01 · ruta activa] --> GAP[Lecturas cada 30 s o hueco registrado]
    GAP --> S2[10:03 · ruta inactiva]
    S2 --> INT[El cambio ocurrió entre 10:01 y 10:03]
```

Se señalan cambios del estado `bound` del cliente DHCP de salida, PPPoE `running`, presencia o
actividad de la ruta, puerta de enlace y configuración DNS. El resultado
conserva `desde` (última muestra del estado anterior) y `hasta` (primera del
nuevo). Una lectura fallida o intervalo largo marca
`cobertura_incompleta`. No es posible asignar el segundo exacto del cambio,
ni demostrar con la configuración DNS que una consulta resolvió, ni deducir
que Internet estuvo disponible por tener ruta activa. Véanse
[muestras WAN](../backend/services/mikrotik_wan_snapshot.py) y
[transiciones](../backend/services/mikrotik_wan_transitions.py).

### 7.3 Consulta del histórico desde Fibot

`consultar_logs_mikrotik` consulta **SQLite, no RouterOS**. Acepta períodos
`5m`, `15m`, `1h`, `24h`, `7d`, `hoy`, `ayer` o inicio/fin explícitos con zona
horaria; el máximo de un intervalo explícito es 90 días. Permite topic exacto
e IP exacta presente en el mensaje. La búsqueda por IP revisa como máximo
5000 candidatos y marca un total parcial si llega a ese límite. Devuelve
hasta 50 filas y metadatos sobre último sondeo, retención, huecos y si el
conteo es exacto. Buscar una IP que aparece en un texto no implica que haya
sido origen del evento; `srcip` solo se asigna cuando el mensaje la identifica
explícitamente. Implementación: [búsqueda local](../backend/services/fibot_mikrotik_history.py).

## 8. Entrega opcional de logs a Wazuh

La vista previa de un evento se construye a partir de la fila local y puede
contener `integration`, `router`, `sequence`, `router_log_id`, `router_time`,
`received_at`, `occurred_at` si es conocida, `topics`, `message` y `srcip`
solo cuando la fuente aparece explícitamente como `from IP`. No es una alerta
por sí misma. La [conversión](../backend/services/mikrotik_wazuh.py) se puede
inspeccionar en Recolector incluso si no hay exportación activa.

```mermaid
sequenceDiagram
    participant N as NetShield
    participant J as Archivo JSONL local
    participant A as Agente Wazuh del host
    participant M as Manager Wazuh
    participant I as Indexer
    N->>N: Recolecta y guarda evento local
    opt Exportación JSONL habilitada
        N->>J: Escribe una línea
        J->>A: El agente lee el archivo con localfile
        A->>M: Envía la línea según localfile
        M->>M: Decoder JSON y reglas propias instaladas
        M->>I: Indexa alerta si una regla coincide
    end
```

La exportación se activa por separado mediante
`MIKROTIK_LOG_WAZUH_EXPORT_ENABLED=true` y una ruta absoluta de archivo. El
exportador usa cursor persistente, escritura con sincronización y lotes de
hasta 200 eventos para sondeos y reinicios normales. **La escritura local no
prueba** que el agente haya leído el archivo, que el Manager haya aplicado una
regla o que el Indexer tenga la alerta. Rotaciones, borrados o fallas entre
archivo y Manager impiden prometer entrega exactamente una vez. El agente
necesita `localfile` con formato `json`; el Manager necesita las reglas. Para
consultar también todos los eventos sin alerta en Archives se requiere la
configuración correspondiente de `logall_json` y su indexación, que NetShield
no habilita automáticamente. Ver [guía de exportación](MIKROTIK_WAZUH_EXPORT.md)
y [exportador](../backend/services/mikrotik_wazuh_exporter.py).

Las reglas propias preparadas están en
[netshield_mikrotik_rules.xml](../wazuh/rules/netshield_mikrotik_rules.xml):

| Regla | Nivel | Qué reconoce | Qué no demuestra |
| --- | ---: | --- | --- |
| `110501` | 7 | Mensaje `login failure for user ...` o `user ... authentication failed`. | Un fallo aislado no prueba fuerza bruta; otras variantes pueden no coincidir. |
| `110502` | 5 | Mensaje `denied winbox/dude connect from ...`. | Un rechazo aislado no prueba ataque; otras variantes pueden no coincidir. |
| `110503` | 10 | Reinicio sin cierre ordenado. | No identifica por sí solo si fue energía, hardware u otra causa. |
| `110504` | 6 | Interfaz con enlace caído. | No prueba por sí solo un corte de Internet. |

La regla `110500` agrupa estos eventos sin alerta. Las cuatro reglas exigen
`integration=netshield_mikrotik` y **no se instalan solas** en el Manager. Las
pruebas locales comprueban XML y patrones sobre muestras; no ejecutan el motor
real de Wazuh. Para que Fibot pueda buscar esas alertas, la ingesta, las reglas
y el índice deben haberse verificado en el lab. Más detalles:
[reglas y validación](MIKROTIK_WAZUH_RULES.md).

## 9. Investigaciones combinadas

### 9.1 «¿Qué pasó hace cinco minutos cuando se cortó Internet?»

Para formulaciones claras de corte o incidente, el backend fuerza primero
`investigar_incidente_mikrotik` y fija las expresiones relativas «hace N
minutos/horas» con la hora del turno, incluso si el modelo propuso otra
ventana. La herramienta reúne en un intervalo común:

1. Logs locales y señales observadas: reinicio no ordenado, enlace caído o
   levantado, acceso fallido y conexión rechazada.
2. Muestras históricas WAN/DNS y sus transiciones, fallas y huecos.
3. Lecturas **actuales** de interfaces, ruta por defecto, recursos, DHCP
   cliente, PPPoE y DNS.
4. Si hay agentes seleccionados, alertas Wazuh de las reglas
   `110501`–`110504`, filtradas también por el router configurado y la misma
   ventana. Para ver los eventos exportados hay que incluir el agente que lee
   el archivo JSONL.

```mermaid
flowchart TB
    Q[Pregunta temporal] --> W[Ventana UTC fijada por backend]
    W --> LH[Logs históricos SQLite]
    W --> SH[Muestras WAN/DNS SQLite]
    W --> AZ[Alertas Wazuh si hay agentes]
    Q --> LIVE[Estado RouterOS al consultar]
    LH --> EV[Secuencia y cobertura por fuente]
    SH --> EV
    AZ --> EV
    LIVE --> NOW[Estado actual separado]
    EV --> RES[Observaciones, hipótesis y comprobaciones pendientes]
    NOW --> RES
```

Cada fuente informa su hora, conteo, muestra, cobertura y error. La interfaz
muestra la secuencia de eventos, transiciones y lecturas actuales, además de
una matriz de cobertura; las filas de la secuencia se presentan actualmente
como tabla, no como un gráfico temporal específico. Una alerta Wazuh puede
ser el **mismo evento** que ya está en el histórico local: no debe contarse
como un segundo incidente independiente. El control de respuesta rechaza
algunos patrones explícitos de causalidad injustificada y devuelve un resumen
prudente. Esto reduce errores concretos; no equivale a una verificación
semántica completa. Ver [investigación](../backend/services/fibot_mikrotik_incident.py)
y [política de respuesta](../backend/services/fibot_incident_policy.py).

La respuesta a la pregunta de ejemplo es posible **si ya se habían recolectado
datos en esa ventana** y las fuentes responden. Antes de activar los
recolectores no existe un histórico retrospectivo. Si solo se puede consultar
el router en vivo, Fibot puede mostrar el búfer todavía presente y el estado
actual, pero no afirmar cómo estaba la ruta exactamente cinco minutos atrás.

### 9.2 «Mostrame todo sobre la IP 192.0.2.15»

`investigar_ip` valida una IP exacta y cruza, dentro de una ventana, logs
locales MikroTik, Alerts y accesos NPM de Archives para los agentes elegidos.
Consulta por separado DHCP leases y ARP **actuales**; para IPv6 esas dos
lecturas se marcan no aplicables. Cada fuente conserva `observed`,
`no_matches`, `partial`, `not_checked` o `error` según corresponda. El total
suma registros de fuentes distintas, no «incidentes únicos». Una IP puede
cambiar de equipo a lo largo del tiempo; la coincidencia de IP y período
tampoco prueba una causa compartida. Implementación:
[cruce por IP](../backend/services/fibot_ip_correlation.py).

## 10. Casos de uso para el operador

| Pregunta o acción | Recorrido esperado | Evidencia y límite que debe ver |
| --- | --- | --- |
| «¿Qué IP recibió más 404 ayer y qué reglas disparó?» | Archives agrupado por IP; Alerts para las IP ganadoras y los mismos agentes. | Total, ventana, empates, eventos de muestra y límites de atribución. |
| «Graficá los 404 por hora» | Archives con agrupación horaria. | Serie, agentes, zona horaria, filtros y apertura de eventos del intervalo. |
| «¿Qué agentes tienen este CVE?» | Inventario de vulnerabilidades por CVE exacto. | Hallazgos actuales y agentes distintos; no implica explotación. |
| «¿Cómo configuro la recolección JSON en Wazuh?» | RAG documental. | Extractos citados y versión/procedencia; no implica que el lab ya esté configurado. |
| «¿Está activa la ruta por defecto del MikroTik?» | RouterOS en vivo, `routes` con `0.0.0.0/0`. | Estado actual y hora de lectura; no histórico. |
| «¿Cuál es el último log del router?» | `consultar_mikrotik(logs)` o endpoint `/api/mikrotik/logs?limit=1`. | Última entrada del búfer actual, no archivo completo. |
| «¿Hubo fallos de acceso hace una hora?» | Histórico local por ventana y, si hay agentes, alertas propias Wazuh. | Cobertura del recolector, eventos concretos y estado de Wazuh; cero no prueba ausencia de intentos. |
| «¿Qué pasó durante el corte de hace cinco minutos?» | Investigación temporal de MikroTik. | Señales históricas, transiciones entre muestras, estado actual separado y fuentes faltantes. |
| «¿Esta IP aparece en el router y en Wazuh?» | Cruce por IP exacta. | Filas por fuente, misma ventana para eventos, DHCP/ARP marcados como actuales. |
| «Prepará estas IP para bloquear» | Previsualización de lista. | IP indicadas u observadas, entradas vigentes y efecto previsto; ninguna modificación automática. |
| «Dictar pregunta» | Audio breve a transcripción Groq. | Texto editable antes de enviarlo; requiere proveedor y navegador con micrófono. |
| «Calificar esta respuesta» | 👍/👎 por usuario; el 👎 admite motivo/comentario opcional y revisión compartida. | Caso exportable para evaluación humana; no reentrena ni reindexa automáticamente. |

## 11. Interfaz, evidencia e historial

El chat conserva conversaciones compartidas y una selección de agentes que
puede heredarse del turno anterior o modificarse. Si la conversación es nueva,
la interfaz la crea; luego registra el turno y consulta su progreso. Se muestran los resultados
por fuente, cantidad total, cantidad visible, filtros, errores y detalles.
Las agrupaciones por hora/día pueden dibujarse como serie; otras agrupaciones
se representan como barras. También hay tabla y vista JSON. Al abrir una fila
agregada de Wazuh, el backend solicita hasta diez eventos que la respaldan.
Las vistas guardadas son las que contienen una consulta Wazuh reejecutable;
actualizarlas crea un turno nuevo, sin reescribir el resultado original.

La respuesta puede incluir citas documentales `[D…]` que abren el extracto
recuperado. Los bloques de comandos aparecen como **sugerencias copiables**;
el prompt pide explicar destino, requisitos y efecto esperado, aunque no hay
una validación automática de esos tres campos en cada respuesta. No hay botón
de ejecución SSH, RouterOS o shell. La sección de detalle muestra los pasos observables de la
consulta y la búsqueda OpenSearch copiable. Los paneles de contexto/cuota
indican presupuesto estimado, disponibilidad de RAG/modelo y estado de
proveedores. El historial incluye respuestas valoradas; la revisión permite
anotar estado y exportar un caso JSON para evaluación manual.

El dictado utiliza `MediaRecorder` en HTTPS o localhost durante un máximo de
60 segundos. El backend acepta un clip webm/mp4/ogg de hasta 1 MiB, lo envía al
modelo de transcripción de Groq en español y devuelve texto al editor. El
operador puede corregirlo antes de enviar la pregunta; el audio no se guarda
como conversación. Un límite de cuota 429 se muestra con el tiempo indicado
para reintentar. Ver [dictado](../backend/services/fibot_dictation.py) y
[valoraciones](../frontend/src/components/fibot/ResponseRatings.tsx).

### 11.1 Qué se persiste

| Almacén | Contenido principal | Para qué sirve |
| --- | --- | --- |
| SQLite de NetShield | Chats, turnos, agentes elegidos, respuesta, pasos de traza, resultados, vistas, feedback y consumo local. | Reabrir lo observado, mantener evidencias y revisar respuestas. |
| SQLite de NetShield | Capturas adjuntas, extracciones visuales e índice de antecedentes por turno. | Reabrir imágenes, buscar investigaciones anteriores y borrar sus derivados con el chat. |
| SQLite de NetShield | Eventos MikroTik, estado del recolector, huecos, cursor de exportación y muestras WAN/DNS. | Consultar intervalos pasados desde que la captura estuvo activa. |
| PostgreSQL con pgvector | Documentos RAG, trabajos, fragmentos, embeddings y generación vigente. | Buscar procedimientos con texto y vectores. |
| Wazuh Indexer | Archives, Alerts, inventario de paquetes y vulnerabilidades que Wazuh haya indexado. | Consultas operativas con agentes seleccionados; NetShield no lo usa como archivo histórico garantizado de todo RouterOS. |
| Archivo JSONL opcional | Copia de eventos MikroTik retenidos localmente. | Entrega al agente Wazuh en el mismo host o volumen compartido. |

```mermaid
erDiagram
    FIBOT_CHAT ||--o{ FIBOT_TURN : contiene
    FIBOT_TURN ||--o{ FIBOT_FEEDBACK : recibe
    FIBOT_TURN ||--o{ FIBOT_VIEW : origina
    RAG_DOCUMENT ||--o{ RAG_CHUNK : publica
    RAG_DOCUMENT ||--o{ RAG_JOB : procesa
    MIKROTIK_COLLECTOR_STATE ||--o{ MIKROTIK_LOG_EVENT : secuencia
    MIKROTIK_COLLECTOR_STATE ||--o{ MIKROTIK_LOG_GAP : registra
```

El diagrama representa relaciones lógicas. RAG vive en PostgreSQL y el resto
en la base de la aplicación; **no hay** claves foráneas entre ambos motores.
Las citas y los extractos guardados en un turno sobreviven a la retirada de
un documento del corpus. Para una recuperación completa hay que respaldar
ambas bases; copiar solo el archivo SQLite `.db` mientras hay WAL activo no
equivale a un backup coherente.

## 12. API relevante

Todas estas rutas requieren autenticación de NetShield; una petición sin token
puede responder `Token de autenticación requerido`. El frontend las llama con
su sesión. La siguiente tabla agrupa rutas principales; los contratos exactos
están en [routers/fibot.py](../backend/routers/fibot.py),
[routers/fibot_documents.py](../backend/routers/fibot_documents.py) y
[routers/mikrotik.py](../backend/routers/mikrotik.py).

| Ruta | Uso |
| --- | --- |
| `POST /api/fibot/chats`, `GET /api/fibot/chats`, `GET /api/fibot/chats/{id}` | Crear, listar y reabrir conversaciones/turnos compartidos. |
| `POST /api/fibot/chats/{id}/turns` | Enviar pregunta, agentes y `request_id`; responde 202 y ejecuta en segundo plano. |
| `POST /api/fibot/chats/{id}/turns-with-images`, `GET /api/fibot/chats/{id}/attachments/{attachment}` | Enviar capturas y recuperarlas en el chat autenticado. |
| `DELETE /api/fibot/chats/{id}`, `GET /api/fibot/chats/delete-preview`, `POST /api/fibot/chats/delete-selected` | Borrado individual o del conjunto global confirmado, incluida memoria derivada. |
| `GET /api/fibot/chats/{id}/turns/{turn}/trace` | Pasos persistidos y observables del turno. |
| `POST /api/fibot/chats/{id}/context`, `GET /api/fibot/quota` | Contexto estimado y disponibilidad/consumo de proveedores y RAG. |
| `GET .../results/{position}/evidence/{row}`, `GET .../coverage` | Eventos de respaldo de una agrupación Wazuh y documentos observados por agente. |
| `POST .../views/{position}`, `GET /api/fibot/views`, `POST /api/fibot/views/{id}/refresh` | Guardar y volver a ejecutar consultas Wazuh. |
| `POST /api/fibot/transcriptions` | Transcribir audio para completar el borrador de pregunta. |
| `PUT .../rating`, `GET /api/fibot/ratings`, `PUT /api/fibot/ratings/{id}/review`, `GET .../evaluation` | Votar, revisar y exportar feedback. |
| `/api/fibot/documents/...` | Prompt de normalización, estado, vista previa, indexación, listado, trabajo, reintento, detalle y retirada de documentos. |
| `GET /api/mikrotik/logs?limit=1` | Última entrada aún presente en el búfer RouterOS, consultada en vivo. |
| `GET /api/mikrotik/logs/collected` | Histórico local, filtros `topic`/`search`, `before_sequence` y `limit` hasta 200; fuente de la pantalla Recolector. |

Fibot usa las funciones del backend para RouterOS y Wazuh; no genera ni invoca
una URL nueva a partir de cada frase. La lista de rutas HTTP no determina por
sí sola todo lo que Fibot puede preguntar: las herramientas internas pueden
combinar varias lecturas ya autorizadas. Una ruta nueva o un campo nuevo
requiere implementar y revisar su contrato en el backend.

## 13. Configuración y activación

Las variables relevantes están en [config.py](../backend/config.py) y su
plantilla en [backend/.env.example](../backend/.env.example). Valores iniciales
de las funciones nuevas de MikroTik:

```dotenv
MIKROTIK_LOG_COLLECTOR_ENABLED=false
MIKROTIK_LOG_POLL_SECONDS=30
MIKROTIK_LOG_RETENTION_DAYS=90
MIKROTIK_WAN_SNAPSHOT_ENABLED=false
MIKROTIK_WAN_SNAPSHOT_POLL_SECONDS=30
MIKROTIK_WAN_SNAPSHOT_RETENTION_DAYS=14
MIKROTIK_LOG_WAZUH_EXPORT_ENABLED=false
```

Los tres procesos (logs, WAN y exportador) son independientes y se inician
solo con sus flags respectivos en [main.py](../backend/main.py). La
exportación además requiere una ruta absoluta de JSONL visible y legible por
el agente Wazuh. RAG usa `RAG_ENABLED`, `RAG_DATABASE_URL` y configuración de
Cloudflare para embeddings; `GROQ_API_KEY` alimenta el chat Groq y el dictado.
Cloudflare como respaldo de chat requiere su configuración propia. Las claves
se configuran en el backend, no en el documento ni en la interfaz.

El despliegue RAG prevé PostgreSQL persistente junto a NetShield, migraciones
versionadas y comprobaciones de salud. Deshabilitar RAG no borra corpus ni
conversaciones. Para detalles de despliegue, backup y recuperación, usar
[Fibot RAG: activación y operación](../FIBOT_RAG_OPERACION.md).

## 14. Garantías, límites y preguntas abiertas

| Situación | Lectura correcta |
| --- | --- |
| Cero logs o alertas en una ventana | Puede significar ausencia de coincidencias **o** falta de captura, cobertura, reglas, exportación o conectividad; hay que mirar el estado de cada fuente. |
| «El router registra todo» | `/log` es un búfer finito según configuración RouterOS. El sondeo local solo conserva lo que alcanzó a leer; Wazuh no recibe automáticamente todo. |
| Estado DHCP/PPPoE/ruta/DNS actual | Describe el momento de la lectura. Una ruta activa y DNS configurado no prueban conectividad ni explican un corte pasado. |
| Cambio entre muestras | Se ubica entre dos observaciones; si hubo hueco, el intervalo es menos preciso. |
| Alerta Wazuh y log local del mismo evento | Son dos representaciones posibles del mismo hecho; no duplicar el incidente. |
| `login failure` o Winbox rechazado | Señales de acceso; la clasificación de ataque requiere frecuencia, contexto, IP de origen y otras evidencias. Cuatro reglas iniciales no cubren todas las técnicas. |
| Fuente desconectada | El resultado debe marcar error o no comprobado. Nunca convertir un fallo de conexión en «no hubo eventos». |
| Citas RAG | Identifican extractos recuperados y permiten inspección; la calidad y aplicabilidad de la respuesta requieren revisión. |
| Texto final del modelo | Hay controles para patrones concretos de causalidad y citas, pero no una garantía general de exactitud. |

Hay un caso real registrado en [PLAN_FIBOT.md](../PLAN_FIBOT.md): el 2 de
diciembre una consulta de «últimos cinco minutos» produjo conteos correctos
del Indexer, pero el texto final mostró otra fecha; otra formulación recibió
una negativa falsa sobre esa ventana. La corrección general de fechas y
selección de herramientas para todas las preguntas Wazuh sigue pendiente. La
regla de ventana relativa fijada por el servidor se implementó para la
**investigación temporal de incidentes MikroTik**, no debe extrapolarse a
todas las preguntas del chat.

La ampliación posterior agrega una ruta directa para formulaciones concretas
como «¿cuántas alertas hubo en los últimos 5 minutos?» y, si se menciona, un
ID de agente que ya debe pertenecer al alcance seleccionado. El servidor fija
la ventana (1–1440 minutos), ejecuta Alerts y responde con
`total_documents`, no con el número de filas visibles. Esto corrige ese tipo
de conteo para las formulaciones reconocidas; otras paráfrasis siguen
dependiendo de la elección de herramienta del modelo y requieren evaluación.

La documentación de RAG del plan contiene tareas pendientes: verificar la
versión instalada de Wazuh, confirmar modelos/cuotas y embeddings reales,
publicar y evaluar el corpus aplicable, probar preguntas completas y restaurar
backups en el lab. La pantalla Recolector también conserva un texto antiguo en
su modal que dice que NetShield todavía no escribe ni envía a Wazuh; la
capacidad real es **vista previa siempre y exportación opcional por flag**.
La documentación aquí describe esa capacidad, no asume que esté activada.

## 15. Pruebas y validación pendiente del lab

Las pruebas locales de Fibot y MikroTik usan respuestas simuladas y bases de
prueba para verificar contratos, límites, consultas, solapamiento de logs,
huecos, transición de muestras, reglas XML, trazas y política de respuesta.
Esas pruebas no sustituyen una sesión RouterOS real, el motor Wazuh ni la
calidad efectiva de Groq/Cloudflare. El informe histórico de la ampliación
RAG está en [local_validation.json](../backend/evaluation/local_validation.json);
los catálogos de incidentes y respuestas están en
[backend/evaluation](../backend/evaluation).

En la **etapa 16**, se preparó un
[verificador de solo lectura](../backend/evaluation/validate_mikrotik_lab.py)
que comprueba conectividad y, si la hay, lee el búfer y estado WAN/DNS del
router, un mínimo del Manager y un conteo acotado de alertas propias en el
Indexer. Sus dos pruebas específicas pasaron localmente. El 11 de diciembre
de 2026, desde este entorno RouterOS API, Wazuh Manager e Indexer no
respondieron TCP fuera del sandbox; la prueba sintética de Groq devolvió
HTTP 401. **La etapa no está aceptada en el lab y los recolectores permanecen
desactivados.** No se compararon eventos reales, tasas ni alertas de este
router.

Para cerrarla se necesita conectividad desde el host de validación, el ID del
agente Wazuh que leerá JSONL y una clave Groq autorizada. Después hay que
comparar `/log` con RouterOS, observar al menos dos sondeos, comprobar
`localfile`, reglas e ingesta en Manager/Indexer y ejecutar preguntas reales
revisando sus trazas. Los pasos y criterios exactos están en
[Validación del lab para Fibot y MikroTik](MIKROTIK_LAB_VALIDATION.md).

## 16. Guía rápida de lectura del resultado

Al recibir una respuesta de Fibot sobre un hecho operativo, revisar en este
orden:

1. **Alcance:** agentes, router, IP exacta y ventana con zona horaria.
2. **Procedencia:** API en vivo, histórico SQLite, Indexer o documento RAG.
3. **Cobertura:** último sondeo, retención, huecos, índices, reglas y fuentes
   omitidas o fallidas.
4. **Cantidad:** distinguir total de documentos, filas visibles, muestras y
   eventos que pueden estar duplicados entre sistemas.
5. **Evidencia:** abrir la fila, la cita o la traza; comparar filtros realmente
   ejecutados con la afirmación textual.
6. **Conclusión:** separar observación, hipótesis y comprobación que falta.

Esa lectura permite utilizar Fibot como asistente de investigación sin tomar
una respuesta textual como certificación automática del estado del lab.

## 17. Ampliación incorporada el 13 de diciembre de 2026

Esta ampliación agrega funciones sobre el chat descrito arriba. Está
implementada en código y cubierta por pruebas locales; su precisión, cuotas,
decoders y comportamiento integral todavía requieren contrastación en el lab.
El diseño y criterios originales están en
[PLAN_FIBOT_EVOLUCION.md](../PLAN_FIBOT_EVOLUCION.md).

### 17.1 Capturas e interpretación visual

El operador puede adjuntar, arrastrar o pegar hasta **tres** PNG, JPEG o WebP
por turno: máximo 4 MB por imagen y 10 MB en conjunto, con límites adicionales
de dimensiones. La interfaz muestra miniaturas y permite quitarlas antes del
envío. La API guarda el binario vinculado al turno y permite reabrirlo. Si la
pregunta no tiene texto, usa una consigna breve para describir la imagen.
Un seguimiento que menciona imagen/captura/foto/gráfico puede reutilizar hasta
tres adjuntos anteriores del mismo chat.

Primero un modelo visual compatible de Groq intenta extraer texto, IP, horas,
cifras y relaciones; Cloudflare puede actuar como respaldo visual configurado.
La extracción se guarda y se agrega a la pregunta como **observación visual
no confiable**. Luego Fibot puede responder o consultar Wazuh/RAG/MikroTik
para comprobar lo visible. Los bytes/base64 no se incluyen en la traza textual.
Una captura que muestre una alerta no prueba que el bloqueo se haya aplicado.
Ver [visión](../backend/services/fibot_vision.py),
[ruta de adjuntos](../backend/routers/fibot.py) y
[modelo de adjunto](../backend/models/fibot.py).

```mermaid
flowchart LR
    IM[Captura adjunta] --> V[Modelo visual]
    V --> E[Extracción textual y partes ilegibles]
    E --> Q[Pregunta enriquecida]
    Q --> F{¿Se necesita verificar?}
    F -->|sí| D[Herramientas RAG, Wazuh o MikroTik]
    F -->|no| R[Respuesta con límite visual explícito]
    D --> R
```

### 17.2 Memoria de investigaciones y borrado

Al terminar un turno, Fibot crea un índice local de antecedentes con pregunta
normalizada, agentes, IP detectadas, fuentes, ventanas y totales guardados.
`consultar_historial` busca por texto o IP en **investigaciones anteriores**,
devuelve enlaces al chat/turno y marca si el alcance de agentes coincide.
Puede calcular diferencias entre dos totales de Alerts o Archives solo cuando
coinciden fuente, recurso, agrupación, filtros, agentes y duración de ventanas
sin solapamiento. Una pregunta pasada no prueba que su premisa fuera real; un
resultado guardado describe lo observado entonces, no una consulta nueva al
Indexer. La recuperación actual usa filtros y texto en SQLite, no embeddings
semánticos de los chats. Ver [memoria](../backend/services/fibot_memory.py).

El usuario autenticado puede borrar un chat o confirmar un conjunto global
tras ver una vista previa. Como el historial es compartido, el borrado afecta
a los demás usuarios. Se rechaza si hay respuestas en curso y elimina de
forma coordinada turnos, trazas, resultados, feedback, vistas, adjuntos y
memoria derivada. Conserva la biblioteca RAG, los eventos originales de
Wazuh y los registros de cuota. Las copias de respaldo conservan su propia
retención. Ver [rutas de borrado](../backend/routers/fibot.py).

### 17.3 IP extranjeras e investigación ampliada de una IP

`listar_ips_extranjeras` lee accesos HTTP de **Nginx Proxy Manager** en
Archives, de los agentes seleccionados. Agrupa por IP pública, agente y
dominio solicitado mediante paginación del Indexer; clasifica país con la
base GeoIP local y separa país desconocido. Por defecto usa los últimos diez
minutos, con intervalo explícito de hasta 31 días, página de hasta 500 grupos
y un límite de seguridad de 100 000 grupos procesados. «Extranjera» es
relativa al país de referencia (`AR` por defecto). El dominio solicitado
puede diferir del servidor final; las alertas no equivalen a todas las
peticiones ni una petición histórica a una conexión activa. Ver
[consulta de IP extranjeras](../backend/services/fibot_foreign_ips.py).

`investigar_ip` conserva el cruce anterior de logs MikroTik, DHCP/ARP actual
y Wazuh, y ahora agrega un resumen paginado de accesos NPM por agente,
dominio, ruta URL, método y estado HTTP, con primeras/últimas horas. También
consulta AbuseIPDB y VirusTotal para IP públicas, con estado separado si
falla cada proveedor. La lectura de reputación acepta una IP pública indicada
expresamente aunque no aparezca en resultados previos. Una URL pedida no
demuestra que el archivo exista; un HTTP 200 tampoco prueba por sí solo un
acceso indebido. Los grupos pueden truncarse y la cobertura se informa.

### 17.4 Uso de API y selección explícita de agentes

El panel **Uso de API** del chat muestra gráficos de dona por modelo y
métrica. Para Groq distingue solicitudes diarias y tokens/minuto informados
por cabeceras observadas, más tokens de una ventana móvil de 24 horas medidos
localmente. Incluye modelos de chat, visión y audio; el dictado registra
solicitudes de audio por separado. Si no hay cabeceras suficientes aparece
«Sin datos», no 100 % disponible. Para Cloudflare separa presupuesto interno,
reserva, consumo calculado y disponibilidad estimada; no lo presenta como
saldo exacto de toda la cuenta. Ver [registro de Groq](../backend/services/groq_usage.py)
y [panel del chat](../frontend/src/components/fibot/FibotPage.tsx).

Si el operador escribe explícitamente «todos los agentes» o «todos los
servidores» y no había selección, el backend obtiene el inventario Wazuh y
fija esos IDs en el turno. Una pregunta sin esa expresión y sin selección
sigue sin alcance operativo. El listado de agentes debe estar disponible
para resolver «todos»; si falla, la API indica error en vez de consultar un
alcance supuesto. Los perfiles de prompt no conceden permisos adicionales.

### 17.5 Candidatas de bloqueo: observación automática

Este módulo vive en **Wazuh SIEM → Candidatas**, junto al trabajo de Fibot.
El backend consulta Alerts periódicamente (60 segundos por defecto) y guarda
desde la primera alerta cada IP de origen reconocible, independientemente del
nivel. Usa cursor persistente, ventana solapada y reconciliación de alertas
tardías; una alerta sin origen identificable se contabiliza por separado. La
observación se guarda **antes** de pedir una evaluación IA, de modo que una
cuota agotada no oculte la IP. Las filas se agrupan por IP y día de Buenos
Aires, incluyen agentes/evidencias e indican si intentos SSH/PAM pudieron
correlacionarse sin duplicarse.

Las etiquetas incluyen Sin evaluar, Bajo umbral, Sin regla aplicable,
Pendiente de revisión, No recomendada, Cumple criterio y Excluida de bloqueo.
IP privadas y exclusiones siguen visibles. Las reglas iniciales evalúan
intentos distintos en ventanas cortas y requieren revisión adicional en
algunos casos; los detalles están en
[CANDIDATAS_BLOQUEO.md](../CANDIDATAS_BLOQUEO.md). **Cumple criterio no
significa bloqueada:** no se aplica ninguna regla al firewall ni al router.
La modalidad y duración de un posible bloqueo temporal siguen sin definirse.
La vista permite filtrar IP con alertas registradas en los últimos N minutos;
esa ventana selecciona observaciones recientes, mientras que intentos,
etiqueta y evaluación mostrados corresponden al estado guardado de cada IP.

### 17.6 Casos nuevos de consulta

| Pregunta | Herramienta o recorrido | Qué conviene revisar |
| --- | --- | --- |
| «Interpretá esta captura de Wazuh y decime si hubo bloqueo» | Lectura visual, luego fuente operativa si hace falta. | Texto legible, hora, agente y diferencia entre alerta y acción aplicada. |
| «¿Ya investigamos esta IP?» | `consultar_historial`, con posible nueva consulta. | Fecha, agentes, fuentes y vigencia del antecedente. |
| «¿Son las mismas alertas que la semana pasada?» | Memoria y comparación solo si filtros y ventanas son compatibles. | Totales y unidades; si falta información, no calcular diferencia aparente. |
| «Mostrame IP extranjeras en los últimos diez minutos» | Archives NPM + GeoIP local. | País estimado, dominio solicitado, agentes, página y cobertura. |
| «¿Qué rutas pidió esta IP y qué reputación tiene?» | `investigar_ip` y proveedores externos. | Estados HTTP, muestras, grupos paginados, hora y error por fuente. |
| «Todos los servidores: ¿qué alertas hubo ayer?» | Resolución explícita de IDs de agentes y consulta Wazuh. | Lista efectiva de agentes y ventana realmente enviada. |
