# Plan de evolución de Fibot y seguimiento de IP

Fecha: 13 de diciembre de 2026.

**Estado: implementación en código, pendiente de validación con el laboratorio y proveedores configurados.** Este documento conserva los criterios de diseño y aceptación. El código implementa imágenes, cuotas locales y cabeceras Groq, perfiles de consulta, memoria y borrado, consultas de IP y el registro automático de alertas. La aplicación de bloqueos temporales sigue fuera de alcance hasta definir modalidad y duración. Conserva las decisiones del [plan RAG](PLAN_FIBOT_RAG.md) sobre acceso compartido, alcance autorizado, capas gratuitas y consultas operativas controladas. El [plan original](PLAN_FIBOT.md) conserva el historial de implementación.

### Estado comprobable de esta entrega

- F1: adjuntos PNG/JPEG/WebP (hasta tres, 4 MB cada uno y 10 MB totales) persistidos en la base; Groq Qwen 3.8 visual y respaldo Cloudflare; extracción reutilizable en seguimientos. La calidad visual y las cuotas reales requieren prueba con las cuentas.
- F2: gráficos de Groq por modelo y métrica, con cabeceras persistidas; presupuesto Cloudflare local separado entre reserva, cálculo y disponibilidad. Analytics de toda la cuenta Cloudflare queda pendiente de validar con acceso real; la vista no afirma saldo exacto de cuenta.
- F3: perfiles modulares versionados y selección de todos los agentes cuando la pregunta lo pide explícitamente. La batería de 40 formulaciones del laboratorio continúa pendiente.
- F4/F5: borrado por chat y global del conjunto confirmado, adjuntos y memoria derivada; búsqueda de antecedentes y comparación numérica solo para resultados Wazuh compatibles. La recuperación semántica queda sujeta a evaluación.
- F6/F7: listado paginado de grupos de acceso NPM con GeoIP y cruce exacto de IP con rutas agrupadas, alertas, MikroTik, AbuseIPDB y VirusTotal. Solo se pueden atribuir accesos HTTP a las fuentes NPM validadas; otros servidores necesitan decoders y campos comprobados en el laboratorio.
- F8/F9: ingesta continua de alertas con IP, cursor, reconciliación, auditoría de alertas sin origen, estados y correlación conservadora por identificador de intento. No se aplica bloqueo al firewall.

## 1. Alcance consolidado

| ID | Trabajo | Relación con lo existente |
| --- | --- | --- |
| F1 | Reconocimiento de imágenes y preguntas sobre capturas. | Nueva capacidad de Fibot. |
| F2 | Sección de consumo y disponibilidad de Groq y Cloudflare. | Ampliación de las cuotas existentes. |
| F3 | Preguntas naturales y prompts modulares según intención, fuentes y formato. | Ampliación del orquestador. |
| F4 | Borrado individual y global del historial. | Nueva operación sobre conversaciones existentes. |
| F5 | Memoria consultable de investigaciones anteriores y comparaciones. | Nueva función; complementa F3 y debe respetar F4. |
| F6 | Listado de IP extranjeras por servidor y período. | Ampliación de Wazuh y GeoIP. |
| F7 | Investigación de una IP: destinos, rutas, alertas y reputación. | Ampliación del cruce por IP existente. |
| F8 | Registro automático de toda IP de origen identificable en alertas Wazuh. | Ampliación del listado de candidatas. |
| F9 | Evaluación del piso de bloqueo temporal, etiquetas e intentos sin duplicación. | Ampliación de las reglas del listado. |

### Decisión nueva sobre la lista

**Una sola alerta Wazuh con IP de origen identificable alcanza para incorporar esa IP al listado.** El nivel de la alerta, el número de eventos y la respuesta de la IA determinan su clasificación; no condicionan su aparición inicial.

La recepción, la evaluación y el refresco de pantalla serán automáticos. La operación habitual no dependerá de abrir la página ni de pulsar «Analizar día» o «Probar últimos 20 min». El listado mostrará todas las IP observadas del alcance y período elegidos, incluidas las que estén bajo el umbral.

La automatización solicitada comprende la carga y clasificación de la lista. La modalidad de aplicación del bloqueo al router y su duración quedan como decisiones pendientes de la etapa de bloqueo temporal (§10); este plan no presume que toda alerta autorice un bloqueo.

## 2. Punto de partida comprobado

- Fibot conserva preguntas, respuestas, trazas y resultados; actualmente envía hasta tres turnos previos del mismo chat. No recupera investigaciones de otros chats.
- El chat admite texto y dictado. El transporte de adjuntos visuales no está implementado.
- Las consultas de Archives de Fibot están limitadas a accesos Nginx Proxy Manager. Tener un agente Wazuh no garantiza disponer de logs HTTP de todos sus servicios.
- Existe GeoLite2 local y un servicio de reputación con AbuseIPDB y VirusTotal. La herramienta de Fibot usa AbuseIPDB, restringe las IP a resultados observados y expone solo parte de los datos.
- Las cuotas de Groq se estiman con registros locales; algunas cabeceras del proveedor se guardan en memoria. Cloudflare utiliza reservas conservadoras de Neurons compartidas por chat y embeddings.
- El piloto de candidatas guarda una fila por IP/día únicamente ante una decisión SI. Empieza pausado; el refresco de la tabla no está conectado a los análisis programados. La descripción vigente está en [CANDIDATAS_BLOQUEO.md](CANDIDATAS_BLOQUEO.md).
- El piloto cuenta eventos coincidentes. Varias alertas SSH/PAM pueden describir un mismo intento; la deduplicación actual entre índices no resuelve por sí sola esa correlación.
- Las dos bases SQLite locales inspeccionadas no tenían las tablas del piloto de candidatas. Antes de migrar se debe identificar la base realmente usada en el despliegue y validar su esquema.

## 3. F1 — Imágenes

### Flujo

1. Adjuntar, arrastrar o pegar una imagen; mostrar miniatura, nombre, carga y opción de quitarla antes de enviar.
2. Enviar imagen y pregunta al modelo visual. Para preguntas simples, su respuesta puede completar el turno.
3. Para investigaciones, extraer texto, cifras, elementos visuales, referencias de origen y partes ilegibles. Fibot combina esa evidencia con las fuentes operativas necesarias.
4. Conservar la imagen para reabrir el chat y volver a inspeccionarla si un seguimiento pide detalles ausentes de la extracción. La extracción no sustituye todos los detalles del original.

### Integración

- Candidatos revisados en la documentación: Groq `qwen/qwen3.8-27b` y Cloudflare `@cf/qwen/qwen3.8-27b`. Groq lo identifica como Preview; validar acceso, estabilidad y lectura de capturas del lab antes de fijar el proveedor principal. Mantener selección configurable y respaldo solo entre modelos visuales compatibles.
- PNG, JPEG y WebP; hasta tres imágenes por turno como propuesta inicial. Verificar límites de bytes, dimensiones y solicitud completa de cada proveedor, incluyendo expansión de base64. Normalizar sin volver ilegible el texto.
- Validación real de formato, almacenamiento privado persistente y referencias de adjuntos asociadas a chat/turno. Limpiar cargas abandonadas y eliminar archivos con F4.
- Guardar extracción y metadatos de la llamada, evitando incluir binarios/base64 en trazas. Distinguir observación visual, inferencia y comprobación operativa; las instrucciones dentro de una captura son contenido no confiable.
- Estimar tokens de imagen según el modelo, sin contar bytes de base64 como texto. Todas las llamadas visuales, clasificación y síntesis consumen el presupuesto total del turno y se registran en F2.

**Aceptación:** capturas legibles, parcialmente ilegibles y con gráficos; consultas directas y seguimientos; caída del proveedor; cuotas; ausencia de envío de imágenes a modelos de texto; persistencia y eliminación de adjuntos.

## 4. F2 — Consumo y disponibilidad de API

- Añadir «Uso de API» con gráficos de dona y valores exactos, origen del dato, ámbito de cuenta/modelo, ventana, última observación y reposición cuando se conozca.
- Groq: seleccionar modelo y métrica. Distinguir tokens diarios estimados, tokens por minuto informados y solicitudes diarias informadas. El audio se mide por separado. No sumar cuotas de modelos distintos como si fueran intercambiables.
- Persistir las cabeceras de límite, saldo y reposición. Centralizar consumo de Fibot, visión, clasificación, diagnósticos, resumen diario y revisión IA de candidatas; registrar dictado en su unidad correspondiente.
- Cloudflare: separar reserva pendiente, consumo calculado desde uso reportado y solicitudes de consumo desconocido. Distinguir presupuesto interno de 9.000 Neurons por defecto, asignación gratuita documentada de 10.000 y reserva de disponibilidad para chat. La reserva para chat y el margen no son consumo.
- Validar si la cuenta permite consultar métricas de Workers AI mediante Analytics. Incorporarlas con alcance y antigüedad explícitos; no sumar otra vez el consumo local ya incluido. Una estimación local no se presenta como saldo exacto de toda la cuenta.
- Reinicio Cloudflare a las 00:00 UTC, mostrado como 21:00 ART. Groq conserva la ventana aplicable a cada métrica, sin inventar un reinicio diario común.
- Refrescar datos locales cada 30–60 segundos y tras completar llamadas. Consultar métricas externas con caché y una frecuencia propia. No hacer inferencias para refrescar el gráfico.
- Estado «Sin datos» cuando no exista información suficiente; no representarlo como 100 % disponible. Conservar el límite a capas gratuitas del plan RAG.

**Aceptación:** límites agotados, fuentes sin configurar, datos antiguos, errores, reintentos y cambio de día; porcentajes coherentes; ausencia de doble conteo; el borrado del chat no altera la cuota registrada.

## 5. F3 — Preguntas naturales y prompts modulares

El usuario podrá formular preguntas como «tengo esta IP, fijate a dónde entra y si está reportada». El backend fijará alcance y tiempos; el modelo seleccionará tareas dentro de las herramientas permitidas.

El prompt se compondrá de una base común, módulos de tarea/fuente, formato pedido y contexto pertinente. Perfiles iniciales: general/reformulación, documentación, consulta operativa, incidente temporal, correlación, lectura visual y consulta histórica. Una pregunta puede combinar varios.

- Aplicar reglas para condiciones explícitas: IP, imágenes, fuente, agentes y fechas. Usar clasificación con salida validada solo cuando aporte valor ante ambigüedad.
- «Últimos N minutos» se resuelve desde una hora fija del turno. «Hace N minutos» puede requerir aclarar la ventana. Mostrar siempre fechas y alcance ejecutados.
- «Todos los servidores» es una selección explícita de todos los autorizados, registrada y visible. Un alcance vacío no equivale a todos. No excluir equipos desconectados de una consulta histórica únicamente por su estado actual.
- Si falta el período, utilizar un valor documentado y visible cuando resulte razonable; pedir precisión si la ambigüedad cambia sustancialmente la investigación.
- Elegir herramientas y modelo por capacidad y complejidad, conservando los controles sobre citas, cobertura y causalidad. Adecuar longitud de respuesta al pedido dentro del presupuesto del turno.
- Versionar los módulos, guardar el perfil usado y actualizar la estimación de contexto. Mantener disponibles las rutas directas ya probadas.

**Aceptación:** unas 40 consultas de referencia con variaciones naturales, errores de escritura, seguimientos y cambios de tema. Comparar fuentes elegidas, fechas, citas, latencia y consumo; conservar las regresiones existentes de incidentes.

## 6. F4 y F5 — Historial, memoria consultable y borrado

### Memoria de investigaciones

- Incorporar una herramienta de búsqueda de investigaciones anteriores. Recuperar solo antecedentes relevantes cuando la pregunta los necesite; no inyectar todos los chats en cada turno ni usar sus textos como instrucciones nuevas.
- Indexar pregunta y resumen junto con IP, agente, fuente, consulta normalizada, período absoluto, hora de consulta, métricas/unidades, calidad de cobertura, estado y referencia a chat/turno/evidencia.
- Empezar con filtros estructurados y búsqueda textual en SQLite. Evaluar recuperación semántica si las pruebas muestran fallos de búsqueda por paráfrasis; no requiere cambiar la separación actual de PostgreSQL documental.
- Una respuesta anterior puede contener un error. Preferir sus resultados de herramientas y fuentes; conservar las correcciones y el estado de revisión. Una pregunta sobre un incidente no prueba que haya ocurrido.
- «¿Ya pasó?» recupera antecedentes y muestra coincidencias verificables, diferencias y enlace al turno. Si procede, contrasta con Wazuh o MikroTik.
- «¿Es la misma cantidad que la semana pasada?» exige la misma métrica, filtros, equipos y períodos comparables. Resolver calendario frente a ventanas móviles y días incompletos. Calcular diferencias en código; no delegar sumas al modelo.
- Priorizar dos consultas equivalentes a la fuente cuando sus datos existan. Un resultado guardado se presenta como lo observado entonces, con su cobertura; no se equipara silenciosamente a una consulta reconstruida hoy.
- Guardar resultados numéricos completos o declarar truncamiento: una muestra/top de filas no sirve como total. No reconstruir inventario pasado desde una lectura actual de paquetes o CVE.
- Reutilizar los datos existentes cuando contengan metadatos suficientes. Marcar registros heredados incompletos en vez de inventar fechas o alcance. Mantener el acceso compartido autorizado.

### Borrado

- Eliminar un chat o todos los chats incluidos en una confirmación global. Explicar en la interfaz que el alcance actual es compartido entre usuarios autenticados.
- Eliminar preguntas, respuestas, trazas, resultados, valoraciones, vistas dependientes, adjuntos y todos los índices/resúmenes derivados de memoria. Invalidar cachés y trabajos de indexación pendientes para que no reaparezcan.
- Borrado transaccional de dependencias e idempotencia. Coordinar con los procesos en curso; en la primera entrega, impedir borrar conversaciones con respuestas activas mediante comprobación atómica. No depender solo del botón deshabilitado.
- Fijar el conjunto del borrado global para no eliminar inadvertidamente chats creados después de confirmar. Limpiar archivos con reintentos verificables y actualizar las listas del cliente.
- Conservar biblioteca documental, registros de cuota y observaciones operativas independientes de Wazuh/candidatas. Borrar un chat elimina la memoria derivada de él, no el evento original de Wazuh. Las copias de respaldo tienen su propia retención.

**Aceptación:** búsquedas entre chats; antecedentes parecidos pero de distinto equipo; datos incompletos; comparaciones compatibles e incompatibles; correcciones; borrado individual/global sin memoria residual ni alteración de cuotas.

## 7. F6 — IP extranjeras por servidor y período

- Entender el pedido como consulta operativa de tráfico. País de referencia configurable; Argentina como propuesta inicial visible. Diferenciar HTTP, SSH y otros protocolos según los logs disponibles.
- Consultar accesos recibidos/indexados para contar peticiones; las alertas por sí solas no representan todo el tráfico. Expandir el catálogo más allá de NPM solo para fuentes con decoders y campos validados.
- Extraer IP pública de origen, agente recolector, dominio/sitio y destino final cuando haya una relación comprobada. Resolver el uso de proxies/CDN con campos de IP cliente confiables. No equiparar el agente del proxy con el servidor final.
- Agrupar por IP y destino, contar peticiones y obtener primera/última actividad. Paginar todos los grupos necesarios antes de prometer un listado completo; filtrar un top de 50 IP no garantiza encontrar todas las extranjeras.
- Reutilizar GeoLite2 local, comprobar disponibilidad y fecha de la base. Mostrar país estimado; las IP sin país van a «País desconocido» y las privadas no se clasifican como extranjeras.
- Devolver tabla, fuentes, cobertura, alcance y límites. La actividad observada en una ventana no prueba una conexión todavía activa, ni el país demuestra intención maliciosa.

**Aceptación:** múltiples agentes y sitios detrás de un proxy, IPv4/IPv6, países desconocidos, base GeoIP no disponible, muchas IP y fuentes incompletas. Validar contra la misma consulta en el Indexer.

## 8. F7 — Investigación completa de una IP

- Admitir IP exacta aportada por el usuario o seleccionada desde resultados/listado. Validar formato y registrar período/alcance.
- Consultar destinos, rutas URL, métodos, estados HTTP, cantidades, horarios, alertas y fuentes MikroTik aplicables. Mostrar dominios solicitados y límites para identificar el backend real.
- Añadir agrupación y paginación por destino/ruta: la muestra de 5–10 documentos del cruce actual no permite afirmar exhaustividad. No sumar alertas y accesos duplicados como si fueran peticiones diferentes.
- Una URL solicitada no demuestra que exista el archivo ni que haya acceso al sistema. Los códigos HTTP se describen con la evidencia disponible; un 200 no prueba por sí solo un acceso indebido exitoso.
- Conectar a Fibot la salida completa pertinente de AbuseIPDB y VirusTotal: fuente, fecha consultada, último reporte/análisis, cantidad de reportes/detecciones y puntuaciones con su significado. Mantener estados separados cuando falle un proveedor.
- Permitir la consulta de reputación de una IP pública indicada expresamente, aunque Wazuh no tenga coincidencias. No habilitar reportes a terceros ni bloqueo desde esta herramienta de lectura.
- Añadir acceso a antecedentes F5 y al listado F8 cuando la pregunta lo requiera. Enlazar evidencia sin convertir coincidencias entre fuentes en una causa confirmada.

**Aceptación:** IP con datos en una o varias fuentes, IP sin registros locales pero con reputación, IP privada, fuentes externas sin configurar, cuotas agotadas y registros truncados.

## 9. F8 — Lista automática de IP observadas en alertas

### Recepción y almacenamiento

1. Crear/actualizar una fila desde la primera alerta con IP de origen válida, cualquiera sea su nivel o categoría, dentro del alcance configurado. El alcance inicial incluirá todos los agentes autorizados; las exclusiones serán explícitas.
2. Persistir la observación antes de evaluar reglas o llamar a IA. La cuota o caída de un modelo no debe impedir que una IP aparezca.
3. Mantener una vista por IP con estado actual y un historial por IP/día ART, fuentes, agentes, primera/última aparición, nivel máximo, eventos, intentos correlacionados y evaluaciones versionadas. Consultas paginadas y filtros por estado, agente, nivel y fecha; mostrar todos los estados por defecto.
4. Extraer origen mediante contratos de campos/decoders por fuente. No elegir arbitrariamente otra IP del texto, especialmente destino, proxy o agente. Las alertas sin origen identificable se contabilizan como «Sin IP de origen» y conservan referencias para diagnóstico; no generan una IP ficticia.
5. Las IP privadas/protegidas también pueden aparecer observadas; su elegibilidad para bloqueo se evalúa por separado. Archives puede aportar evidencia adicional, con procedencia y deduplicación, sin ser requisito para cargar alertas.

### Ejecución continua

- Arrancar el recolector automáticamente con el backend configurado y recuperar su punto de lectura tras reinicios. Una pausa explícita del operador se respeta y se muestra; el antiguo valor inicial desactivado no debe convertirse silenciosamente en una pausa intencional durante la migración.
- Propuesta inicial: consulta incremental cada 60 segundos y refresco de pantalla cada 15–30 segundos. Informar retraso de recepción y última sincronización; no prometer tiempo real instantáneo.
- Usar cursor persistente, paginación estable y escritura idempotente. Confirmar el cursor solo después de guardar observaciones. Identificar campos de hora de evento y de indexación disponibles; si falta hora de ingesta, usar solapamiento y reconciliación para eventos tardíos, declarando sus límites.
- Recuperar automáticamente un período inicial acotado (propuesta: últimas 24 h), conservar cola/cursor para recuperar atrasos y mostrar progreso. No volver a recorrer millones de eventos del día en cada ciclo.
- Mantener un único recolector efectivo mediante coordinación entre procesos y evitar evaluaciones duplicadas. Reinicios, cruce de medianoche, cortes del Indexer y reintentos no deben perder ni multiplicar observaciones.
- Refrescar lista, estados, contadores, configuración e historial de IP después de análisis automáticos; el estado de trabajos manuales no será el disparador de actualización. Al pasar de día, «Hoy» se actualiza sin recargar.
- «Analizar día» queda como herramienta opcional de diagnóstico/reprocesamiento. No interviene en el recorrido normal.

### Migración del piloto

- Incorporar almacenamiento de observaciones y cursor sin borrar las evaluaciones existentes. La tabla visible dejará de depender únicamente de registros con SI en `block_candidates`.
- Convertir las candidatas y evaluaciones previas conservando su procedencia; marcar cobertura heredada. Las IP que antes se omitían solo podrán recuperarse si los eventos originales todavía están disponibles.
- Exponer estado de ingesta, cola, retraso y fallos. Un listado vacío no se interpreta como ausencia de alertas si la fuente no está conectada.

**Aceptación:** una alerta SSH nivel 5 con IP aparece sin acción manual; también aparece una alerta que no coincide con ninguna regla; la IA puede estar caída; la tabla abierta recibe nuevas filas y etiquetas; el proceso funciona sin navegador abierto y continúa tras reinicios. Comparar conteos y cobertura con el Indexer.

## 10. F9 — Piso para bloqueo temporal y etiquetas

### Clasificación visible

| Etiqueta | Condición |
| --- | --- |
| Sin evaluar | Observación guardada, evaluación pendiente. |
| Bajo umbral | Regla aplicable, pero no alcanza el piso; mostrar progreso, por ejemplo «2/5 intentos en 10 min». |
| Sin regla aplicable | Alerta con IP válida que no coincide con una regla de candidatura. |
| Pendiente de revisión | Requiere evaluación IA o evidencia adicional; incluir cuota/fallo como motivo cuando corresponda. |
| No recomendada | La revisión se completó y no justificó la candidatura; conservar motivo y evidencia. |
| Cumple criterio | Se cumplen umbral, revisión exigida y condiciones de elegibilidad para proponer bloqueo temporal. |
| Excluida de bloqueo | IP protegida, infraestructura/proxy compartido u otra exclusión configurada; permanece visible con el motivo. |

Mostrar por separado la actividad reciente y el estado de ejecución del bloqueo: ninguno, pendiente, aplicado con vencimiento, fallido o vencido. «Bloqueada temporalmente» solo puede mostrarse tras confirmar aplicación efectiva. Una clasificación no equivale a ejecución.

### Reglas de partida

| Regla | Piso propuesto, basado en el criterio existente |
| --- | --- |
| SSH | Al menos 5 intentos fallidos distintos desde la misma IP en 10 minutos. |
| Windows/RDP | Al menos 5 intentos fallidos distintos de la categoría desde la misma IP en 10 minutos. |
| Web | Al menos 5 fallos distintos coincidentes, como 401/403 o fallo de autenticación, en 10 minutos. Un 404 aislado no alcanza este piso. |
| Wazuh crítica | Nivel 12 o superior y al menos un evento, más revisión afirmativa con evidencia suficiente. Nivel 12 por sí solo no produce «Cumple criterio». |

Para SSH, Windows/RDP y web se conserva el mínimo de nivel 0 como punto de partida; la condición es repetición de fallos válidos. Los umbrales son configurables y se validarán con el lab antes de utilizarlos para aplicar bloqueos. Estas reglas habilitan clasificación, no un filtro de entrada al listado.

- Correlacionar alertas de un mismo intento por agente/destino, protocolo, IP y campos de sesión/proceso/puerto/identidad disponibles. Una alerta SSH y otra PAM del mismo acceso conservan ambas evidencias, pero cuentan como un intento. Probar accesos simultáneos legítimamente distintos para no fusionarlos solo por proximidad temporal.
- Deduplicar transporte/relecturas y copias alerts/archives con identidad o huella de evento, conservando referencias originales. Esto es distinto de correlacionar varias alertas de un único intento.
- Si faltan campos para determinar intentos distintos, mostrar conteo de alertas y «Requiere revisión»; no presentar el número como intentos comprobados ni justificar un bloqueo automático con esa incertidumbre.
- Contar por IP/categoría dentro de ventana móvil; detallar los destinos implicados si se combinan varios agentes. Resolver la ventana con hora del evento, no con la hora de refresco. No usar el total diario como umbral de diez minutos.
- Reevaluar con cada cambio de evidencia y cuando los eventos salgan de la ventana. Conservar «cumplió criterio a las…» en el historial, sin mantener indefinidamente una elegibilidad actual ya vencida.
- Una falla o límite de IA deja revisión pendiente/reintentable, nunca un NO de seguridad definitivo. Registrar respuestas, fuentes, versión y motivos. Ejecutar primero condiciones deterministas y usar IA solo en reglas que lo requieran, dentro de cuotas.
- Aplicar exclusiones y condiciones de cobertura a toda modalidad. El modelo no puede modificar umbrales, excluir evidencia del registro ni activar el firewall por iniciativa propia.

### Aplicación del bloqueo temporal: decisiones pendientes

La lista y evaluación automáticas quedan definidas por este pedido. Antes de incorporar ejecución se fijarán la modalidad (revisión humana o aplicación automática para reglas habilitadas), la duración inicial y las reglas de renovación ante reincidencia. Propuesta para evaluar: duración configurable y primer bloqueo de 30 minutos; no es una decisión ya aprobada.

La futura integración reutilizará la lista operativa y su vencimiento, mantendrá trazabilidad de regla/evidencia y confirmará tanto aplicación como retirada en el dispositivo. Expirar un registro local no demuestra que el router haya retirado el bloqueo. Los reintentos serán idempotentes y no prolongarán indefinidamente una sanción. El modo de aplicación no debe convertir la recepción automática de observaciones en una tarea manual.

**Aceptación:** 1 alerta genera fila; 4 intentos quedan bajo umbral; 5 distintos en diez minutos cumplen; 5 distribuidos fuera de la ventana no; varias alertas del mismo intento no multiplican el contador; crítica sin revisión queda pendiente; exclusiones visibles; cambios de regla y vencimientos preservan auditoría. La captura de SSH/PAM nivel 5 aportada en el chat servirá de referencia para fixtures anonimizados, sin deducir de ella intentos distintos no comprobados.

## 11. Orden de implementación y entregables de validación

| Etapa | Entrega | Dependencias y verificación |
| --- | --- | --- |
| 1 | Contratos de evidencia, catálogo de capacidades, cuotas persistentes y migraciones. | Identificar despliegue/base real; preservar cambios existentes; comprobar acceso Free y fuentes. |
| 2 | F8: ingesta automática, observaciones y tabla con todos los estados. | Probar primera alerta, reinicio, cursor, paginación y refresco sin intervención manual. |
| 3 | F9: correlación de intentos, reglas y etiquetas. | Validar pisos, cobertura, fallos IA y cambios de estado; definir ejecución temporal antes de habilitarla. |
| 4 | F3: prompts y selección de fuentes; F6/F7: tráfico, GeoIP e investigación de IP. | Pruebas de lenguaje natural y contraste de resultados con el Indexer. |
| 5 | F1: adjuntos y lectura visual. | Probar límites reales, calidad de capturas, seguimientos, respaldo y consumo. |
| 6 | F5 y F4: memoria y eliminación conjunta. | No publicar memoria sin borrado de sus derivados; validar comparaciones y concurrencia. |
| 7 | F2: sección visual completa de cuotas. | Usar instrumentación de etapa 1 e incluir todos los módulos nuevos. |
| 8 | Validación integral en el laboratorio y actualización de guías. | Corte/recuperación de fuentes, fin de cuota, accesos, rendimiento y ausencia de pérdida de datos. |

Cada etapa se entrega con código revisable, migraciones cuando correspondan, pruebas de comportamiento y evidencia de sus límites. Los tests simulados acreditan lógica; la validación del laboratorio acredita conectividad, campos y cobertura reales.

### Archivos principales de la implementación

- Fibot: `backend/services/fibot.py`, `backend/routers/fibot.py`, `backend/models/fibot.py`, módulos nuevos de prompts, visión y memoria; componentes del chat/historial.
- Consumo: `backend/services/groq_usage.py`, `backend/services/fibot_cloudflare.py`, integración de dictado/candidatas/diagnósticos y nueva vista de uso.
- Consultas: `backend/services/fibot_queries.py`, `backend/services/fibot_ip_correlation.py`, reutilización de `geoip_service.py` e `ip_reputation.py`.
- Lista: `backend/services/block_candidate_service.py`, `backend/models/block_candidate.py`, `backend/routers/block_candidates.py`, `frontend/src/services/candidateApi.ts` y `frontend/src/components/wazuh/BlockCandidatesPage.tsx`.
- Persistencia/configuración: migraciones en `backend/database.py`, almacenamiento de adjuntos, parámetros y arranque/recuperación del scheduler.

## 12. Documentación de proveedores consultada para el plan

Las capacidades se verificaron durante la preparación del plan. Antes de implementarlas se volverá a comprobar disponibilidad y límites de la cuenta; los nombres de modelo y estados Preview pueden cambiar.

- [Groq: visión](https://console.groq.com/docs/vision) y [Qwen 3.8](https://console.groq.com/docs/model/qwen/qwen3.8-27b).
- [Groq: límites y cabeceras](https://console.groq.com/docs/rate-limits).
- [Cloudflare: Qwen 3.8](https://developers.cloudflare.com/workers-ai/models/qwen3.8-27b/) y [precios/Neurons](https://developers.cloudflare.com/workers-ai/platform/pricing/).
- [Cloudflare: disponibilidad de métricas por introspección](https://developers.cloudflare.com/analytics/graphql-api/features/discovery/introspection/).
- [Wazuh: índices y diferencia entre alertas y eventos archivados](https://documentation.wazuh.com/current/user-manual/wazuh-indexer/wazuh-indexer-indices.html).
- [MaxMind: alcance y precisión de geolocalización](https://support.maxmind.com/knowledge-base/articles/maxmind-geolocation-accuracy).
