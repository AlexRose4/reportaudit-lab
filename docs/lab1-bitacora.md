# Laboratorio 1 — Bitácora de auditoría de la cadena de suministro

- **Autor/a:** Alejandro Lopez Gracia
- **Repositorio:** https://github.com/AlexRose4/reportaudit-lab
- **Sistema operativo y versión de Python usados:** Ubuntu 24.04.5 LTS mediante Docker sobre macOS ARM64. Python 3.12.3.
- **SonarQube Organization Key:** alexrose4
- **SonarQube Project Key:** AlexRose4_reportaudit-lab
- **Cuenta revisora:** alopez579-ucam (segunda cuenta del alumno, utilizada con autorización del profesor).


> Completa cada sección en el momento en que la guía te lo pide, no al final.
> Una bitácora escrita "de memoria" al terminar no sirve como evidencia.

---

## Parte C — Auditoría manual (antes de usar ninguna herramienta)

| # | Función | Línea | Qué sospechas | Dato de entrada (*source*) | Destino peligroso (*sink*) |
|---|---|---|---|---|---|
| 1 | buscar_reportes_cliente | 41-42 | Inyección SQL | nombre_cliente | cursor.execute(query) |
| 2 | convertir_a_pdf | 50-51 | Inyección de comandos | nombre_archivo | os.system(comando) |
| 3 | cargar_configuracion | 33 | Deserialización YAML insegura | Contenido del archivo YAML | yaml.load con yaml.Loader |
| 4 | hash_password_legacy | 57 | Hash MD5 sin salt | password | hashlib.md5 |
| 5 | Constantes globales | 21-22 | Credenciales expuestas | Clave API y contraseña SMTP | Código fuente e historial Git |

**Impacto en el negocio:**

- H1: Posible acceso no autorizado a los reportes de otros clientes.
- H2: Posible ejecución de comandos no autorizados en el servidor.
- H3: Posible ejecución de código mediante archivos YAML manipulados.
- H4: Mayor facilidad para recuperar contraseñas a partir de sus hashes.
- H5 y H6: Posible uso no autorizado de los servicios de notificación y correo electrónico.

**Prueba realizada:**

Al consultar los reportes del cliente o'brien_ltd, se obtiene un error HTTP 500. La terminal muestra un error de sintaxis SQL en la línea 42, provocado por la concatenación directa del nombre del cliente en la consulta.

---

## Matriz de detección (se completa a lo largo del laboratorio)

Marca ✓ (lo detectó, anota la regla) o ✗ (no lo detectó) en cada columna cuando
llegues a la parte correspondiente.

| Hallazgo | Manual (C) | SonarQube for IDE sin conexión (E) | SonarQube for IDE en Connected Mode (F) | SonarQube Cloud (G) | CodeQL (G) | Semgrep (H) | Trivy (L) |
|---|---|---|---|---|---|---|---|
| H1 Inyección SQL en `buscar_reportes_cliente` | ✓ | ✗ | ✗ | ✓ S3649 | ✓ py/sql-injection | ✗ | n/a |
| H2 Inyección de comandos en `convertir_a_pdf` | ✓ | ✗ | ✗ | ✓ S2076 | ✓ py/command-line-injection | ✗ | n/a |
| H3 Deserialización YAML insegura en `cargar_configuracion` | ✓ | ✗ | ✗ | ✗ | ✗ | ✓ avoid-pyyaml-load | n/a |
| H4 Hash MD5 en `hash_password_legacy` | ✓ | ✓ S4790 | ✓ S4790 | ✓ S4790 | ✓ py/weak-sensitive-data-hashing | ✓ insecure-hash-algorithm-md5, md5-used-as-password | n/a |
| H5 Clave de API escrita en el código | ✓ | ✗ | ✗ | ✗ | ✗ | ✗ | ✗ |
| H6 Contraseña SMTP escrita en el código | ✓ | ✓ S2068 | ✓ S2068 | ✓ S2068, S7552 | ✗ | ✗ | ✗ |

**Hallazgos adicionales de la Parte G:**
- SonarQube Cloud: posible desactivación insegura de la protección CSRF, regla python:S4502, línea 25 de servicio.py.
- CodeQL: exposición de información sensible en los registros, regla py/clear-text-logging-sensitive-data, línea 62 de reporte_auditoria.py.
SonarQube Cloud detecta seis hallazgos y CodeQL detecta cuatro. Las herramientas presentan resultados complementarios, sin cubrir por completo los hallazgos identificados en la auditoría manual.

**Conclusión de la matriz (Parte L):**
Ninguna de las herramientas utilizadas ha detectado por sí sola todos los hallazgos identificados durante la auditoría manual. SonarQube Cloud y CodeQL destacan en la detección de inyecciones, mientras que Semgrep identifica la deserialización insegura de YAML y el uso de MD5.
Trivy confirma los resultados de Grype respecto a las dependencias vulnerables, pero no informa de las credenciales expuestas identificadas manualmente.
Por tanto, depender de una única herramienta puede generar una falsa sensación de seguridad. Es necesario combinar la revisión manual, el análisis estático, el análisis de dependencias y la detección de secretos, aplicando una estrategia de defensa en profundidad.

---

## Parte J — SBOM: el iceberg medido

| Dato | Valor |
|---|---|
| Dependencias directas (`requirements.in`) | 2: Flask y PyYAML |
| Componentes Python en el SBOM | 9: 2 directos y 7 transitivos |
| Otros componentes que aparezcan en el SBOM (si los hay) y de dónde salen | 4 componentes de GitHub Actions procedentes del workflow cadena-suministro.yml |
| Formato y versión de especificación del SBOM (`bomFormat`, `specVersion`) | CycloneDX 1.7 |

---

## Parte J — Triage de vulnerabilidades de dependencias (Grype)

| Paquete | Versión | ¿Directa o transitiva? (usa `# via`) | CVE / GHSA | Severidad | Corregida en | ¿Explotable en ReportAudit? ¿Por qué? | Decisión |
|---|---|---|---|---|---|---|---|
| werkzeug | 3.0.1 | Transitiva (# via flask) | GHSA-2g68-c3qc-8985 | High | 3.0.3 | No en la ejecución actual: el depurador está desactivado mediante debug=False. | Actualizar y documentar VEX |
| werkzeug | 3.0.1 | Transitiva (# via flask) | GHSA-q34m-jh98-gwm2 | Medium | 3.0.6 | No se observa explotación: los endpoints no procesan formularios multipart. | Actualizar |
| jinja2 | 3.1.2 | Transitiva (# via flask) | GHSA-h75v-3vvj-5mfj | Medium | 3.1.4 | No se observa explotación: no se utiliza el filtro xmlattr con entradas del usuario. | Actualizar |
| jinja2 | 3.1.2 | Transitiva (# via flask) | GHSA-h5c8-rqwp-cp95 | Medium | 3.1.3 | No se observa explotación: el servicio devuelve JSON y no utiliza xmlattr. | Actualizar |
| werkzeug | 3.0.1 | Transitiva (# via flask) | GHSA-f9vj-2wh5-fj8j | Medium | 3.0.6 | No: el entorno utiliza Linux y Python 3.12.3, no Windows con Python anterior a 3.11. | Actualizar |
| werkzeug | 3.0.1 | Transitiva (# via flask) | GHSA-29vq-49wr-vm6x | Medium | 3.1.6 | No en el entorno actual: afecta al tratamiento de nombres especiales de dispositivos Windows. | Actualizar |
| werkzeug | 3.0.1 | Transitiva (# via flask) | GHSA-hgf8-39gv-g3f2 | Medium | 3.1.4 | No en el entorno actual: se ejecuta en Linux y el aviso afecta a dispositivos especiales de Windows. | Actualizar |
| jinja2 | 3.1.2 | Transitiva (# via flask) | GHSA-q2x7-8rv6-6q7h | Medium | 3.1.5 | No se observa explotación: no se ejecutan plantillas no confiables en un sandbox Jinja2. | Actualizar |
| werkzeug | 3.0.1 | Transitiva (# via flask) | GHSA-87hc-h4r5-73f7 | Medium | 3.1.5 | No en el entorno actual: afecta a rutas con nombres de dispositivos Windows. | Actualizar |
| jinja2 | 3.1.2 | Transitiva (# via flask) | GHSA-cpwx-vrp4-4pq7 | Medium | 3.1.6 | No se observa explotación: no se ejecutan plantillas Jinja2 no confiables mediante el filtro attr. | Actualizar |
| werkzeug | 3.0.1 | Transitiva (# via flask) | GHSA-g6x2-hccm-hh4m | Medium | 3.1.9 | No en el entorno actual: afecta al manejo de nombres especiales de dispositivos Windows. | Actualizar |
| jinja2 | 3.1.2 | Transitiva (# via flask) | GHSA-gmj6-6f8f-6699 | Medium | 3.1.5 | No se observa explotación: no se compilan plantillas Jinja2 con nombres controlados por el usuario. | Actualizar |
| flask | 3.0.0 | Directa (# via -r requirements.in) | GHSA-68rp-wp8r-4726 | Low | 3.1.3 | No se observa explotación: los endpoints no utilizan sesiones de usuario ni dependen de respuestas cacheadas por sesión. | Actualizar |

**Comparación con Dependabot (Parte I):**
Dependabot, Grype y Trivy coinciden en la detección de 13 vulnerabilidades: 7 en Werkzeug, 5 en Jinja2 y 1 en Flask.
La comparación de los identificadores GHSA y CVE confirma la correspondencia de los hallazgos.
Se identifica una vulnerabilidad de severidad alta, once de severidad media y una de severidad baja.
La ausencia inicial de alertas en Dependabot se produjo antes de completarse el análisis del grafo de dependencias de GitHub.

**Documento VEX:** [reportaudit.openvex.json](evidencias/reportaudit.openvex.json).
La vulnerabilidad CVE-2024-34069 de Werkzeug 3.0.1 no resulta explotable mediante el depurador en la configuración actual de ReportAudit, ya que el servicio se ejecuta con debug=False. Se documenta mediante OpenVEX y se mantiene la decisión de actualizar la dependencia.

---

## Parte L y M — Antes y después

| Medida | Antes | Después |
|---|---|---|
| Hallazgos de Semgrep en `app/` | 3 | 0 |
| Alertas abiertas de CodeQL | 4 | 0 |
| Hallazgos abiertos en SonarQube Cloud (main) | 6 | 1 |
| Security Hotspots por revisar en SonarQube Cloud | No registrado | 0 (apartado obsoleto) |
| Vulnerabilidades de Grype sobre el SBOM | 13 | 0 |
| Alertas abiertas de Dependabot | 13 | 0 |
| Vulnerabilidades detectadas por Trivy | 13 | 0 |

SonarQube Cloud ha integrado los Security Hotspots en el apartado Issues. La sección antigua muestra cero hotspots pendientes de revisión. Permanece abierto el hallazgo relacionado con CSRF (S4502).
Se ha comprobado que la bitácora y los archivos de evidencias no contienen ninguna de las dos credenciales originales.


**Resultados de la remediación del código (Parte M):**
Tras fusionar el PR #20, CodeQL presenta 0 alertas abiertas y 4 cerradas. Semgrep no detecta hallazgos y SonarQube Cloud presenta 5 hallazgos corregidos y 1 pendiente de revisión.
Se han superado 8 pruebas unitarias, alcanzando una cobertura de instrucciones del 100 % en reporte_auditoria.py y del 66 % en el conjunto del código analizado.

**Revisión del hallazgo residual de SonarQube (S4502):**
La aplicación funciona como una API HTTP local mediante Flask, sin sesiones de usuario ni autenticación basada en cookies en el código analizado. No obstante, el endpoint de conversión a PDF realiza una operación con posibles efectos sobre el sistema de archivos mediante GET.
Se mantiene el hallazgo abierto y se recomienda revisar el método HTTP y los mecanismos de protección antes de un despliegue en producción.

**Limitaciones funcionales:**
La conversión se restringe al archivo autorizado informe.html. Las pruebas unitarias verifican la lógica de conversión mediante simulación, pero no acreditan la generación física del PDF.

**Gestión de credenciales:**
Las credenciales incrustadas se han eliminado del código actual y se han sustituido por variables de entorno. Las credenciales históricas deben considerarse comprometidas. Su revocación o rotación efectiva no ha sido verificada.

---

## Parte O — Detección de secretos con Gitleaks

- Versión: Gitleaks 8.30.1.
- Integridad SHA-256: verificada.
- Commits analizados: 13.
- Código actual: 0 secretos detectados.
- Historial con reglas predeterminadas: 1 hallazgo.
- Historial con regla personalizada: 2 hallazgos.
- Regla: reportaudit-hardcoded-credential.
- Archivo afectado: app/reporte_auditoria.py, líneas 21 y 22.
- Evidencia: [Informe Gitleaks](evidencias/gitleaks-historial.json).

Se ha creado una regla personalizada para detectar las credenciales específicas de ReportAudit y una baseline mediante .gitleaksignore para registrar los dos hallazgos históricos del ejercicio.

Las credenciales fueron eliminadas del código mediante el PR #20. Su revocación por los proveedores no ha podido verificarse. La baseline constituye una excepción académica documentada, no una prueba de revocación.

Tras aplicar la baseline, Gitleaks no informa de nuevos hallazgos.

---

## Preguntas de comprobación (Sección 7 de la guía)

1. En mi caso, macOS actúa como sistema anfitrión, sustituyendo a Windows. Docker proporciona el entorno Ubuntu donde se ejecutan Python, Git y las herramientas de análisis. GitHub aloja el repositorio remoto, los Pull Requests y los análisis de integración continua. Ubuntu permite trabajar en un entorno reproducible y similar al utilizado por los servidores de CI.

2. Una dependencia directa es aquella que el proyecto necesita expresamente, como Flask. Una transitiva es requerida por otra dependencia, como Werkzeug, que aparece identificado mediante "# via flask" en requirements.txt. El SBOM permite inventariar ambas.

3. Un source es el origen de un dato potencialmente no confiable y un sink es una operación sensible que recibe ese dato. En ReportAudit, request.args.get("cliente") obtiene el parámetro del usuario en servicio.py y cursor.execute(query) ejecutaba la consulta construida con ese dato en reporte_auditoria.py.

4. El apóstrofo del cliente o'brien_ltd rompía la sintaxis de la consulta SQL original porque el nombre se concatenaba directamente. Esto demuestra que la entrada podía modificar la estructura de la consulta. Las consultas parametrizadas separan los datos de las instrucciones SQL.

5. Semgrep permite detectar problemas localmente antes de crear un commit. En el laboratorio bloqueó un commit al detectar tres hallazgos. Sin embargo, puede no detectar todas las vulnerabilidades y el hook local puede omitirse. Por ello debe complementarse con controles obligatorios en GitHub.

6. Las herramientas utilizan reglas, técnicas y alcances diferentes. SonarQube Cloud y CodeQL detectaron las inyecciones SQL y de comandos, mientras que Semgrep identificó la deserialización YAML insegura. Trivy detectó vulnerabilidades de dependencias. Los resultados complementarios justifican una estrategia de defensa en profundidad.

7. CodeQL analiza vulnerabilidades del código fuente, mientras que Dependabot analiza las dependencias. El PR #20 corrigió el código y el PR #21 actualizó las bibliotecas vulnerables. En este laboratorio, la actualización de dependencias se realizó manualmente porque Dependabot no generó el PR automático.

8. Eliminar un secreto del código evita que aparezca en la versión actual, pero no impide que siga presente en el historial Git. Para corregir realmente el problema es necesario revocar o rotar la credencial y gestionar su sustitución mediante un mecanismo seguro.

9. Un documento VEX permite justificar de forma estructurada si una vulnerabilidad afecta realmente a un producto. En mi caso, documenté CVE-2024-34069 de Werkzeug porque el depurador interactivo está desactivado mediante debug=False. A pesar de ello, decidí actualizar la dependencia.

10. El instalador compara el hash SHA-256 calculado del archivo descargado con el hash publicado por el proveedor. Esto permite comprobar su integridad, pero no garantiza que el proveedor o el origen de los archivos no hayan sido comprometidos. El caso Trivy demuestra la necesidad de verificar también la autenticidad y procedencia de los artefactos.

11. Pendiente de la Parte O.
12. Pendiente de la Parte P.
13. Pendiente de la Parte P.
14. Pendiente de la Parte Q.
15. Pendiente de la Parte R.
16. Pendiente de la Parte S.
17. Pendiente de la Parte T.


## Backlog del laboratorio (Issues)

| Issue | Título | PR o evidencia de cierre |
|---|---|---|
| #1 | Adopt an international pull request template | PR #14 |
| #2 | Run SAST (SonarQube Cloud and CodeQL) on every pull request | PR #15 |
| #3 | Block insecure commits with a Semgrep pre-commit hook | PR #16 |
| #4 | Enable Dependabot alerts and security updates | PR #17 |
| #5 | Remediate the findings of the security audit | PR #20 (hallazgo CSRF pendiente de revisión) |
| #6 | Upgrade the vulnerable dependencies | PR #21 |
| #7 | Publish the audit log and the before/after evidence | PR #22 |
| #8 | Detect ReportAudit credentials in the whole Git history | |
| #9 | Make SCA and secret scanning required checks on main | |
| #10 | Publish a security policy and a private vulnerability reporting channel | |
| #11 | Release v1.0.0 with an SBOM and signed provenance | |
| #12 | Measure supply-chain maturity with OpenSSF Scorecard | |
| #13 | Build the CRA evidence index | |
