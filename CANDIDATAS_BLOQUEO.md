# Candidatas a bloqueo: observación automática

Ruta web: **Wazuh SIEM → Candidatas (prueba)** (`/wazuh/candidates`). La pantalla muestra una fila por IP de origen y día ART desde la primera alerta Wazuh reconocible, cualquiera sea su nivel. La recepción no depende de abrir la página ni de lanzar un análisis manual. El navegador refresca la tabla cada 15 segundos.

## Ingesta

El backend consulta `wazuh-alerts-4.x-*` cada 60 segundos por defecto. Arranca habilitado en instalaciones nuevas; la pausa explícita se conserva. Usa un cursor persistente y una ventana solapada, recupera inicialmente hasta 24 horas por tramos y vuelve a consultar las últimas 24 horas cada seis horas para captar alertas tardías. La coordinación mediante una concesión en la base evita dos análisis simultáneos en procesos distintos. Si falla el Indexer, el cursor no avanza y el siguiente ciclo reintenta. Archives es opcional: una falla de ese índice no impide incorporar alertas.

Cada alerta identificable se guarda en `candidate_observations` antes de evaluar reglas o usar Groq. Relecturas y copias de la misma alerta no duplican la observación. Las alertas sin IP de origen reconocible se registran en `candidate_missing_origin` con su referencia, agente, nivel y hora; se muestran como diagnóstico separado. La lista incluye todas las IP observadas, también privadas o reservadas.

## Clasificación

Las etiquetas son **Sin evaluar**, **Bajo umbral**, **Sin regla aplicable**, **Pendiente de revisión**, **No recomendada**, **Cumple criterio** y **Excluida de bloqueo**. La página muestra motivo, nivel máximo, alertas e intentos confirmados. Las reglas iniciales piden cinco fallos SSH, Windows/RDP o web distintos en diez minutos; una alerta crítica de nivel 12 o más requiere revisión afirmativa de Groq. SSH/PAM de un mismo proceso se correlacionan por identificador de `sshd`; cuando los datos no permiten distinguir intentos, se indica incertidumbre y no se emite un SI automático. Las IP privadas/reservadas y las IP o redes excluidas por configuración permanecen visibles con etiqueta de exclusión.

Si Groq falla o agota cuota, la revisión queda pendiente y puede reintentarse; no se convierte en una decisión de seguridad negativa. Las evaluaciones conservan la versión de regla, evidencia, instrucción y respuesta. Las filas antiguas del piloto se conservan con marca de cobertura histórica parcial. **Cumple criterio no significa bloqueada:** este módulo no escribe en la lista operativa ni en MikroTik. La modalidad y duración de un futuro bloqueo temporal siguen pendientes de definición.

«Analizar día» y «Probar últimos 20 min» quedan en Configuración como herramientas de diagnóstico. La disponibilidad y cobertura reales de los índices, las reglas y la calidad de correlación deben validarse en el laboratorio. El diseño completo y sus criterios de aceptación están en [PLAN_FIBOT_EVOLUCION.md](PLAN_FIBOT_EVOLUCION.md).
