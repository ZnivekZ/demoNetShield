# Reglas Wazuh para eventos MikroTik

Este paquete prepara cuatro alertas para las líneas JSONL que exporta NetShield. Las reglas están en [`wazuh/rules/netshield_mikrotik_rules.xml`](../wazuh/rules/netshield_mikrotik_rules.xml) y no se instalan automáticamente. Usan el [decodificador JSON integrado de Wazuh](https://documentation.wazuh.com/current/user-manual/ruleset/decoders/json-decoder.html); no se necesita un decodificador propio para estos campos.

| ID | Nivel | Condición | Interpretación |
| --- | ---: | --- | --- |
| 110501 | 7 | `login failure for user ... from ... via ...` o `user ... authentication failed` | Falló un acceso al router. |
| 110502 | 5 | `denied winbox/dude connect from ...` | El router rechazó una conexión de administración. Un evento aislado no prueba un ataque. |
| 110503 | 10 | Tema `system` y `router rebooted without proper shutdown...` | Reinicio no ordenado; la causa concreta requiere más evidencia. |
| 110504 | 6 | Tema `interface` y `... link down` | Bajó el enlace de una interfaz. Por sí solo no demuestra un corte de Internet. |

Todas exigen `integration=netshield_mikrotik`. El ID `110500` agrupa estos eventos con nivel 0 y no genera una alerta por cada línea. Los IDs 110500–110504 están en el intervalo recomendado por [Wazuh para reglas propias](https://documentation.wazuh.com/current/user-manual/ruleset/rules/custom.html); antes de instalarlos, comprobar que estén libres en el manager.

Los patrones de reinicio, rechazo Winbox/Dude y enlace usan textos observados en los logs compartidos por el operador. Los ejemplos de inicio de sesión fallido siguen los formatos de la [documentación de RouterOS](https://help.mikrotik.com/docs/spaces/ROS/pages/282132697/Syslog%2Bwith%2BElasticsearch). Otras variantes de RouterOS pueden requerir patrones adicionales tras revisar eventos reales.

## Validación local

Desde el repositorio, ejecutar:

```bash
cd backend
../.venv/bin/python -m unittest discover -s tests -p 'test_mikrotik_wazuh_rules.py' -v
```

Esto comprueba que el XML se puede analizar, que las 11 muestras coinciden con los patrones esperados y que las muestras tienen los mismos campos que produce `wazuh_json_preview`. **No ejecuta el motor de Wazuh.** Los casos sintéticos están en [`wazuh/tests/mikrotik_cases.json`](../wazuh/tests/mikrotik_cases.json) e incluyen controles negativos de acceso correcto, reinicio normal, enlace levantado, tema distinto y otra integración.

## Validación en el manager del lab

1. Revisar que los IDs estén libres y copiar `netshield_mikrotik_rules.xml` a `/var/ossec/etc/rules/` en el **manager**, no en el agente.
2. Con el repositorio disponible en ese host, ejecutar `python3 wazuh/tests/run_logtest_cases.py --logtest /var/ossec/bin/wazuh-logtest`. El script envía cada muestra por separado, compara el ID final y falla si un control negativo genera alguna de las cuatro alertas propias. No modifica la configuración del manager.
3. Confirmar en la salida de `wazuh-logtest` el decodificador `json`, los campos y las reglas. [Wazuh documenta esta herramienta](https://documentation.wazuh.com/current/user-manual/reference/tools/wazuh-logtest.html). Después de validar, reiniciar el manager para que la detección normal use las reglas cargadas.
4. Con la exportación y el agente configurados como explica [la guía de entrega JSONL](MIKROTIK_WAZUH_EXPORT.md), verificar una línea real, su llegada al manager y la alerta en el índice. El archivo local exportado solo confirma escritura, no recepción.

Estas reglas alertan sobre señales puntuales. Para responder «¿por qué se cortó Internet?» Fibot debe cruzar el evento de enlace con estado actual de interfaces, rutas, DHCP/PPPoE, otros logs y marcas temporales; un `link down` aislado no identifica la causa.
