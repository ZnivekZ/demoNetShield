# Pendientes operativos observados

Registro de problemas informados durante el uso del laboratorio. Son observaciones pendientes de diagnóstico; no implican que la causa esté identificada.

## 2026-12-10 — Recuperación tras un corte de luz

**Estado:** pendiente.

**Observación informada:** después de un corte de luz, NetShield no vuelve a levantar por sí solo. Wazuh queda con fallas y es necesario reiniciar servicios manualmente.

**A revisar:** secuencia de arranque, políticas de reinicio, dependencias y estado de los servicios de NetShield y Wazuh tras recuperar la energía. Identificar qué servicios requieren intervención y registrar los errores antes de definir una solución.

## 2026-12-10 — Borrar historial de Fibot

**Estado:** implementado en código; pendiente de validación en despliegue.

**Pedido:** incorporar borrado por chat y global, incluyendo adjuntos y memoria derivada. Implementado en F4/F5 del [plan de evolución](PLAN_FIBOT_EVOLUCION.md).

## 2026-12-10 — Retocar el prompt usado para consultar a Fibot

**Estado:** perfiles implementados; batería de lenguaje natural pendiente de validar.

**Pedido:** adaptar el prompt y las herramientas a la intención, fuentes y formato de preguntas naturales. Implementación F3 en el [plan de evolución](PLAN_FIBOT_EVOLUCION.md).

## 2026-12-11 — Mejorar la visual de Fibot

**Estado:** pendiente.

**Pedido:** revisar y mejorar la presentación de Fibot en la web.

**Idea asociada para evaluar:** un botón «Interpretá lo que estoy viendo» que envíe a Fibot el contenido visible de la vista, como texto estructurado o una captura, para obtener una explicación contextual. Definir alcance, datos a compartir y soporte de imágenes antes de implementarlo.

## 2026-12-12 — Reconocimiento de imágenes en Fibot

**Estado:** implementado en código; calidad y límites reales pendientes de prueba.

**Pedido:** agregar una función para que Fibot reciba imágenes, reconozca su contenido y responda preguntas sobre ellas. Implementado en F1 del [plan de evolución](PLAN_FIBOT_EVOLUCION.md), con extracción seguida de investigación.

## 2026-12-13 — Ampliación de Fibot y lista automática de IP

**Estado:** implementado en código; integración con Wazuh, GeoIP y cuentas externas pendiente de validar.

**Pedido:** incorporar cuotas visuales, memoria de investigaciones, consultas de IP extranjeras, investigación completa de IP y evolución del listado de candidatas. Toda alerta Wazuh con IP de origen identificable debe cargarla automáticamente; las que no alcancen el piso de bloqueo temporal deben permanecer visibles con una etiqueta. La recepción y actualización de la lista no deben depender de análisis manuales.

**Plan:** [Evolución de Fibot y seguimiento de IP](PLAN_FIBOT_EVOLUCION.md). Incluye correlación de intentos para no contar varias alertas SSH/PAM del mismo acceso como intentos distintos. La duración y modalidad de aplicación efectiva del bloqueo temporal quedan pendientes de definición dentro de ese plan.
