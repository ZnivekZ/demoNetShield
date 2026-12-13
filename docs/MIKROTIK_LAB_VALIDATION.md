# Validación del lab para Fibot y MikroTik (etapa 16)

**Estado al 11 de diciembre de 2026: pendiente de aceptación real.** Desde este
entorno, las conexiones TCP a RouterOS API, Wazuh Manager y Wazuh Indexer
agotaron el tiempo de espera, incluso fuera del sandbox. Tailscale figura
activo, pero el host Wazuh configurado tampoco respondió al ping de Tailscale.
La prueba sintética de Groq devolvió HTTP 401. Esto no demuestra una falla de
NetShield ni del lab: demuestra que este entorno no puede comprobarlos ahora.
Los recolectores de logs y de muestras WAN siguen desactivados.

## Verificación repetible y de solo lectura

Ejecutar desde `backend/` en el host que tendrá acceso al lab:

```bash
./.venv/bin/python evaluation/validate_mikrotik_lab.py --live --agent-id ID_DEL_AGENTE_EXPORTADOR --minutes 15
./.venv/bin/python evaluation/check_incident_provider.py --case cut_5m
```

El primer comando prueba conectividad y, si la hay, lee el búfer completo de
`/log`, interfaces, ruta por defecto IPv4, clientes DHCP/PPPoE, DNS y el
inventario mínimo del Manager. En el Indexer ejecuta un conteo sin documentos
de las reglas MikroTik `110501`–`110504`, filtrado por agente exportador,
router configurado y ventana de 15 minutos. Solo imprime estados, cantidades,
tipos de error y nombres de campos del JSON que se entregaría a Wazuh. No
imprime mensajes, IP de eventos ni credenciales. Un resultado de cero alertas
indica que la consulta funcionó; **no** acredita que el agente, las reglas y
la entrega de logs estén operativos. El comando termina con código 2 si falta
conectividad o alguna lectura falla.

`ID_DEL_AGENTE_EXPORTADOR` es el ID del agente Wazuh en el host donde NetShield
dejaría el archivo JSONL. Si no se proporciona, el conteo de alertas se omite.
El segundo comando usa una pregunta sintética y una sola llamada a Groq; no
consulta el router, Wazuh ni la base local.

## Criterios para cerrar la etapa

1. Desde el host real de NetShield, RouterOS API, Manager e Indexer responden
   y el verificador completa las lecturas sin errores. Registrar fecha, hora,
   versión de RouterOS y resultados saneados.
2. Comparar el número y el último registro del búfer `/log` con una lectura
   directa en RouterOS. Repetir tras al menos un intervalo de sondeo para ver
   el solapamiento y el ritmo de entrada. La API solo muestra los eventos aún
   presentes en el búfer; no reconstruye los que ya salieron.
3. Confirmar el ID del agente exportador, su configuración `localfile`, la
   recepción de una línea JSONL real y la presencia de las reglas propias en
   el Manager. Luego contrastar la alerta correspondiente en el Indexer. La
   existencia del archivo local por sí sola no prueba ingesta Wazuh.
4. Ejecutar la pregunta sintética con una clave Groq válida y comprobar que
   elige `investigar_incidente_mikrotik` con la ventana esperada. Después,
   probar en Fibot una pregunta real sobre una ventana con evidencia y revisar
   la traza de cada fuente, cobertura y respuesta.
5. Habilitar el recolector solo en un paso posterior y con un sondeo controlado.
   Confirmar continuidad y huecos antes de interpretar ausencias de eventos.

**Para continuar:** hace falta una ruta de red funcional desde este entorno al
lab, confirmar el ID del agente Wazuh exportador y disponer de una clave Groq
que autorice la prueba. No registrar claves ni contenido crudo del router en
este documento.
