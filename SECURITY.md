# Política de seguridad

## Versiones soportadas

Solo la rama `main` recibe correcciones de seguridad. Antes de reportar un problema, confirma que se reproduce en el último commit de `main`.

## Cómo reportar una vulnerabilidad

No abras un issue público para vulnerabilidades. Usa el reporte privado de GitHub:

1. Ve a la pestaña **Security** del repositorio.
2. Pulsa **Report a vulnerability**.
3. Incluye:
   - Versión o commit afectado.
   - Componente (`main.py`, `Intruder.py`, dependencias).
   - Pasos de reproducción mínimos, usando un entorno de laboratorio propio.
   - Impacto observado y, si aplica, una propuesta de mitigación.

No incluyas credenciales reales, peticiones capturadas de terceros ni datos de sistemas ajenos en el reporte.

## Qué esperar

- Acuse de recibo en un plazo razonable tras el reporte.
- Validación del hallazgo y clasificación: confirmado, no reproducible o fuera de alcance.
- Corrección en `main` y registro del cambio en `CHANGELOG.md` cuando el hallazgo se confirme.

## Fuera de alcance

- El uso de la herramienta contra sistemas sin autorización expresa de su titular. Ese uso no está permitido y no se considera una vulnerabilidad del proyecto.
- Resultados que dependan de listas de palabras o peticiones aportadas por el usuario.
- Problemas en dependencias de terceros que ya tengan aviso público. Repórtalos a su proyecto de origen.
