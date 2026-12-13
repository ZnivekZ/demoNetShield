# Exportación local de logs MikroTik a Wazuh

NetShield puede copiar los eventos que ya guardó el Recolector a un archivo JSONL. Cada línea usa exactamente los campos que muestra la vista previa del detalle. Es una entrega local al archivo: la escritura correcta no confirma que el agente ni el manager Wazuh hayan recibido el evento.

## Preparación del host

1. El backend NetShield y el agente Wazuh deben ver **el mismo archivo**. El directorio padre debe existir y permitir escritura al usuario del backend. El archivo nuevo se crea con modo `0600`; el agente debe poder leerlo.
2. Configurar en `backend/.env`:

   ```dotenv
   MIKROTIK_LOG_COLLECTOR_ENABLED=true
   MIKROTIK_LOG_WAZUH_EXPORT_ENABLED=true
   MIKROTIK_LOG_WAZUH_EXPORT_PATH=/var/log/netshield/mikrotik.jsonl
   MIKROTIK_LOG_WAZUH_EXPORT_POLL_SECONDS=5
   ```

3. En el `ossec.conf` del agente Wazuh de ese host, agregar el archivo como fuente:

   ```xml
   <localfile>
     <location>/var/log/netshield/mikrotik.jsonl</location>
     <log_format>json</log_format>
     <only-future-events>no</only-future-events>
   </localfile>
   ```

   La ruta debe coincidir exactamente con `MIKROTIK_LOG_WAZUH_EXPORT_PATH`. Wazuh documenta `json` para archivos de una línea por evento. Su valor predeterminado para `only-future-events` es `yes`, que al arrancar lee solo contenido generado desde ese momento; `no` permite recuperar contenido producido mientras el agente estaba detenido. Si se rota el archivo mientras el agente está detenido, Wazuh advierte que puede volver a leerlo desde el comienzo. Ver [localfile](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/localfile.html).

4. Reiniciar el backend y aplicar la configuración del agente en el lab. En **Recolector → Archivo para Wazuh** se ven el último lote, el cursor, los errores y los huecos detectados. El JSONL conserva `integration=netshield_mikrotik`, `router` y `sequence` para identificar cada evento.

## Verificación en Wazuh

El [decodificador JSON de Wazuh](https://documentation.wazuh.com/current/user-manual/ruleset/decoders/json-decoder.html) extrae los campos, pero las alertas requieren reglas. Para consultar *todos* los eventos recibidos, incluidas las líneas sin alerta, el manager debe tener activado `logall_json` y el índice de Archives debe estar habilitado en Filebeat; ver [registro de eventos](https://documentation.wazuh.com/current/user-manual/manager/event-logging.html). Nada de eso se modifica automáticamente desde NetShield.

Hay un [paquete inicial de reglas y casos de prueba](MIKROTIK_WAZUH_RULES.md) para fallos de acceso, conexiones Winbox/Dude rechazadas, reinicios no ordenados y enlaces caídos. Se instala y valida en el manager por separado.

La exportación lee solo los eventos todavía retenidos en la base local. Usa un cursor persistido y la última línea completa del archivo para no repetir líneas en sondeos y reinicios normales. Si la base ya eliminó eventos antes de exportarlos, marca un hueco. La rotación o eliminación externa del archivo, o un fallo entre el archivo y el manager, no permite garantizar entrega exactamente una vez.

El archivo no rota por sí solo. Antes de usarlo fuera del lab, definir una política de rotación y verificar cómo la sigue el agente. Si se mueve o se cambia la ruta, NetShield conserva el cursor y escribe solo eventos posteriores en el nuevo archivo; no vuelve a exportar el historial ya entregado.
