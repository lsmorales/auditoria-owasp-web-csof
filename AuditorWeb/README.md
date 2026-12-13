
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
2. Descargar imagen oficial de OWASP Juice Shop (El entorno de pruebas)
```bash
  sudo docker pull bkimminich/juice-shop
```
3. Iniciar contenedor en puerto 3000
```bash
    sudo docker run -d --rm --name juice-shop -p 127.0.0.1:3000:3000 bkimminich/juice-shop
```
4. Entra a http://127.0.0.1:3000 (o http://localhost:3000) para verificar que el contenedor esta montado.
## Despliegue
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

