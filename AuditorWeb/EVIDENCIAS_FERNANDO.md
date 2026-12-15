# Guía Rápida de Comandos y Evidencias (Fernando J. Gil S.)

**Rol:** Componente ético-legal, entorno aislado y Módulo 1 (Core, CLI Parser y Gatekeeper)  
**Rama Git:** `feature/core-gatekeeper`  
**Entorno:** Kali Linux + Docker + CPython 3.12 estándar (sin dependencias externas)

---

## 1. Preparación del repositorio y verificación de Python

```bash
git clone https://github.com/lsmorales/auditoria-owasp-web-csof
cd auditoria-owasp-web-csof/AuditorWeb
git checkout feature/core-gatekeeper
python3 --version
```

> **Captura sugerida (Metodología):** versión de Python 3.12 y rama activa `feature/core-gatekeeper`.

---

## 2. Despliegue del entorno vulnerable Docker (Anexo B.1 y Metodología)

Iniciar el servicio de Docker, descargar la imagen oficial fijada y levantar el contenedor **expuesto exclusivamente sobre loopback (`127.0.0.1:3000`)**:

```bash
sudo systemctl start docker
docker pull bkimminich/juice-shop:v17.1.1
docker run -d --name entorno-owasp-test -p 127.0.0.1:3000:3000 bkimminich/juice-shop:v17.1.1
```

Verificar que el contenedor está activo y que el puerto `3000` escucha únicamente en `127.0.0.1`:

```bash
docker ps --filter "name=entorno-owasp-test"
ss -tulpn | grep 3000
curl -I http://127.0.0.1:3000
```

> **Captura 1 (Metodología / Anexo B.1):** salida de `docker ps`, `ss -tulpn | grep 3000` mostrando `127.0.0.1:3000` (no `0.0.0.0`), y cabecera `HTTP/1.1 200 OK`.

---

## 3. Verificación unitaria con `unittest` nativo (Anexo B.2)

```bash
python3 -m unittest discover tests -v
```

> **Captura 2 (Desarrollo / Anexo B.2):** ejecución exitosa (`OK`) de todas las pruebas de `tests/test_gatekeeper.py` y `tests/test_ethics_guard.py`.

---

## 4. Prueba de Bloqueo Ético Perimetral (Anexo B.3)

Demostrar que el Gatekeeper bloquea cualquier objetivo externo o no-loopback en `stderr` con código de salida `1` **antes de abrir cualquier socket de red**:

```bash
python3 auditor_owasp.py -t http://8.8.8.8
echo "Código de salida: $?"

python3 auditor_owasp.py -t http://192.168.1.50
echo "Código de salida: $?"

python3 auditor_owasp.py -t https://google.com
echo "Código de salida: $?"
```

Salida esperada en los tres casos:

```text
[BLOQUEO ÉTICO] Objetivo no autorizado: la herramienta solo opera sobre 127.0.0.1/localhost.
Código de salida: 1
```

> **Captura 3 (Metodología / Anexo B.3):** consola mostrando los tres bloqueos éticos y código de salida `1`.

---

## 5. Prueba de Rechazo de Consentimiento Ético (Anexo B.4)

Demostrar la segunda barrera de defensa en profundidad: ante un objetivo válido (`127.0.0.1:3000`), si el operador no escribe exactamente `ACEPTO` en mayúsculas (por ejemplo `NO` o `acepto`), el CLI aborta limpiamente con código `0`:

```bash
python3 auditor_owasp.py -t http://127.0.0.1:3000
# Cuando solicite confirmación, escribir: NO
echo "Código de salida: $?"
```

> **Captura 4 (Metodología / Anexo B.4):** banner con la cita a la UCAB y la *Ley Especial Contra los Delitos Informáticos* (Gaceta Oficial N° 37.313, Arts. 6, 7, 9 y 11), rechazo tras escribir `NO` y código `0`.

---

## 6. Ejecución Autorizada Completa y Evidencias Generadas (Anexo B.5)

Ejecutar la auditoría autorizada escribiendo exactamente `ACEPTO`:

```bash
python3 auditor_owasp.py -t http://127.0.0.1:3000 -m all -o ./evidencias/reporte_auditoria
# Cuando solicite confirmación, escribir: ACEPTO
```

Verificar los reportes duales generados:

```bash
ls -lh ./evidencias/
head -n 35 ./evidencias/reporte_auditoria.md
cat ./evidencias/reporte_auditoria.json
```

> **Captura 5 (Metodología / Anexo B.5):** ejecución completa con `ACEPTO` y verificación de `./evidencias/reporte_auditoria.json` y `./evidencias/reporte_auditoria.md`.

---

## 7. Limpieza al finalizar la sesión de pruebas (opcional)

```bash
docker stop entorno-owasp-test && docker rm entorno-owasp-test
```
