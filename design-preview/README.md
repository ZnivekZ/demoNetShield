# NetShield · demo visual

Maqueta estática e independiente para comparar propuestas de diseño. Incluye Resumen, Alertas, Agentes y red, y Fibot con datos ficticios. El selector «Web tipo» alterna entre Jellykit original, Jellykit sobrio, Bitácora y Bitácora intensa sin cambiar los datos ni la pantalla. El diseño y el modo claro/oscuro se guardan en este navegador.

Abrí `index.html` directamente o ejecutá desde la raíz del repositorio:

```bash
python3 -m http.server 8765 --directory design-preview
```

Luego visitá `http://127.0.0.1:8765/`.

Para agregar otro diseño, incorporá su opción al selector, asigná un valor nuevo en `app.js` y definí sus estilos en una hoja propia. Bitácora intensa reutiliza `bitacora.css` y ajusta el color en `bitacora-intensa.css`. Las cuatro pantallas y los datos de ejemplo permanecen compartidos.
