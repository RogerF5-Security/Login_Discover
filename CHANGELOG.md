# Historial de versiones

## [1.0.1] - 2026-11-30

### Seguridad

- **Exportación CSV (Media):**
  - El `<title>` de la página, la URL final y la razón, que controla el objetivo, se escribían tal cual. Una celda como `=HYPERLINK(...)` o `=cmd|' /C calc'!A0` se evaluaba al abrir el CSV en Excel o LibreOffice (CWE-1236).
  - Ahora `spreadsheet_safe()` antepone `'` a las celdas de texto que empiezan por `=`, `+`, `-`, `@`, tabulador o salto de línea, o por sus variantes de ancho completo.
  - La comprobación se hace sobre el valor sin espacios iniciales (`lstrip()`), porque LibreOffice los recorta antes de interpretar la celda y una carga como `   =1+1` seguiría evaluándose. El prefijo `'` se aplica a la celda original.
  - La escritura del CSV se mueve a `write_results_csv()` para poder probarla sin la GUI.
- **Pruebas:** `tests/test_security_hardening.py` (4 casos).
