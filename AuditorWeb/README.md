
# Herramienta de auditoría ofensiva para aplicaciones Web

Esta herramienta fue realizada en un entorno Kali Linux y esta basada en los estándares vigentes del OWASP TOP 10 Web application.

# ¿Qué detecta?
Las vulnerabilidades que es capaz de detectar son:
- A01 - Broken Access Control: Usuarios que entran sin credencial de ningún tipo.
- A02 - Security Misconfiguration: Ajustes por defecto inseguros o, en este caso, encabezados mal configurados.
- A05 - Injection: Entrada de datos no confiables que puede perjudicar al programa.

## Requerimientos
1. Instalar e iniciar Docker en tu equipo Kali Linux.
```bash
    sudo systemctl start docker
```
2. Descargar imagen oficial de OWASP Juice Shop v17.1.1 (El entorno de pruebas)
```bash
  sudo docker pull bkimminich/juice-shop:v17.1.1
```
3. Iniciar contenedor en puerto 3000 (restringido a loopback `127.0.0.1`)
```bash
    sudo docker run -d --name entorno-owasp-test -p 127.0.0.1:3000:3000 bkimminich/juice-shop:v17.1.1
```
4. Entra a http://127.0.0.1:3000 (o http://localhost:3000) para verificar que el contenedor esta montado.

## Ejecución oficial con Gatekeeper (Python 3.12 estándar, cero dependencias externas)

- Auditoría completa (genera `.json` y `.md` tras validar perímetro loopback y confirmar `ACEPTO` en consola):
```bash
    python3 auditor_owasp.py -t http://127.0.0.1:3000 -m all -o ./evidencias/reporte_auditoria
```
- Ejecutar pruebas unitarias nativas (`unittest`):
```bash
    python3 -m unittest discover tests -v
```
- Guía de evidencias para Kali Linux: ver `EVIDENCIAS_FERNANDO.md`.

## Despliegue (interfaz modular `src.main`)
- Generar reporte
```bash
    URL="http:""//127.0.0.1:3000"
    python -m src.main --target "$URL" --config config/allowlist.json --output reports/juice_findings.json --accept-ethics
```
- Para ejecutar únicamente los módulos de reconocimiento y escaneo:
```bash
    python -m src.main --target "$URL" --config config/allowlist.json --modules reconocimiento escaneo --output reports/jose_flores_findings.json --accept-ethics
```
- Para ver el reporte generado
```bash
    cat reports/juice_findings.json
```

