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

| Escaneo | Comando | Hallazgos |
|---|---|---|
| Código actual | gitleaks dir app | 0 |
| Historial con reglas predeterminadas | gitleaks git . | 1 |
| Historial con regla personalizada | gitleaks git . -c .gitleaks.toml | 2 |
| Historial tras aplicar .gitleaksignore | gitleaks git . -c .gitleaks.toml | 0 |

El código actual no contiene las credenciales originales, pero estas permanecen en los commits históricos de Git.

La revocación o rotación de las credenciales es la medida que elimina el riesgo asociado a su uso. Borrarlas del código o incluir sus fingerprints en .gitleaksignore no las invalida.

Registrar fingerprints concretos permite conservar activas las reglas de detección para futuros secretos, a diferencia de desactivar completamente una regla.

Los cambios se han integrado en main tras superar los cuatro checks y obtener la aprobación de la cuenta revisora. El Issue #8 se encuentra cerrado.

---

## Parte P — Puertas obligatorias en main

| Check | ¿Exigido en main? | Resultado en el PR de prueba (test/puerta-sca) |
|---|---|---|
| SAST - SonarQube Cloud | Sí | Passed |
| SAST - CodeQL | Sí | Passed |
| SCA - pip-audit | Sí | Failed (esperado) |
| Secretos - Gitleaks | Sí | Passed |

Secret Protection: activado.
Push Protection: activado.

La prueba inicial con Werkzeug 3.0.1 provocó un conflicto de dependencias con Flask. Se corrigió la prueba utilizando Jinja2 3.1.2.

Pip-audit informó de 10 registros de vulnerabilidades correspondientes a 5 identificadores distintos y finalizó con código de salida 1.

Se verificaron los cuatro controles obligatorios mediante la interfaz de GitHub y su API, con strict=true.

El PR de prueba #25 se cerró sin fusionar y se eliminaron las ramas local y remota.

Versiones conservadas en main:
- Flask 3.1.3.
- Jinja2 3.1.6.
- Werkzeug 3.1.9.

Issue #9: cerrado.

---

## Parte Q — Política de seguridad y divulgación coordinada

| Elemento | Resultado |
|---|---|
| SECURITY.md publicado en main | Sí |
| Fin del período de soporte | 2031-12-31 |
| Private Vulnerability Reporting | Activado |
| Confirmación de recepción | 3 días laborables |
| Evaluación inicial | 10 días laborables |
| Objetivo de divulgación coordinada | 90 días |
| Identificador del advisory | GHSA-prc3-rv8r-wvqh |
| Vulnerabilidad | Inyección SQL |
| CWE | CWE-89 |
| CVSS 3.1 propuesto | 7.5 — High |
| Estado del advisory | Draft, privado |
| CVE solicitado | No |
| Corrección de la vulnerabilidad | PR #20 |
| Issue #10 | Cerrado |

El simulacro se realizó utilizando las dos cuentas del alumno:
- Investigador: alopez579-ucam.
- Responsable del repositorio: AlexRose4.

El responsable aceptó el aviso y respondió indicando que la
vulnerabilidad había sido corregida mediante consultas parametrizadas.

Por tratarse de un ejercicio académico, el advisory permanece
privado y no se ha solicitado un CVE.

La versión 1.0.0 y sus mecanismos de verificación se implementarán
en la Parte R.

---

## Parte R — Release, SBOM y procedencia firmada

| Elemento | Resultado |
|---|---|
| Workflow | .github/workflows/publicar-version.yml |
| Pull Request | #27 |
| Versión publicada | v1.0.0 |
| Commit de la versión | 51c06c9 |
| Publicación automática | Correcta |
| Duración del workflow | 16 segundos |
| SBOM CycloneDX | Generado |
| Checksums SHA-256 | Verificados correctamente |
| Atestación de procedencia SLSA | Verification succeeded |
| Atestación del SBOM | Verification succeeded |
| Firma | Sigstore |
| GitHub CLI utilizado | 2.108.0 |
| Prueba de manipulación | Rechazada, código de salida 1 |
| Issue #11 | Cerrado |

Release:
https://github.com/AlexRose4/reportaudit-lab/releases/tag/v1.0.0

Atestaciones generadas:
- https://github.com/AlexRose4/reportaudit-lab/attestations/82932214
- https://github.com/AlexRose4/reportaudit-lab/attestations/82932238

Archivos publicados:
- reportaudit-1.0.0.tar.gz
- reportaudit-sbom.cdx.json
- SHA256SUMS
- reportaudit-provenance.sigstore.json
- reportaudit-sbom.sigstore.json

La versión inicial de GitHub CLI (2.45.0) no permitía
verificar atestaciones. Se instaló localmente la versión
2.108.0, verificando el checksum de la herramienta.

Las comprobaciones de integridad y las dos atestaciones
se verificaron satisfactoriamente.

Se modificó una copia del artefacto original, obteniendo
un SHA-256 diferente. GitHub devolvió HTTP 404 al no
encontrar una atestación para el archivo manipulado.
La verificación terminó con código de salida 1.

---

## Parte S — OpenSSF Scorecard

| Elemento | Resultado |
|---|---|
| Workflow | .github/workflows/scorecard.yml |
| Pull Request | #28 |
| Commit analizado | 9452781 |
| Versión de Scorecard | 5.5.0 |
| Puntuación global | 7.0/10 |
| Ejecución automática | Correcta |
| Duración | 35 segundos |
| Publicación SARIF | Correcta |
| Informe JSON | docs/evidencias/scorecard.json |
| Issue #12 | Cerrado |

### Cinco controles con peor puntuación

| Control | Puntuación | Propuesta de mejora |
|---|---|---|
| Maintained | 0/10 | Mantener actividad continuada |
| Pinned-Dependencies | 0/10 | Fijar acciones por SHA y dependencias mediante hashes |
| Fuzzing | 0/10 | Incorporar pruebas de fuzzing |
| License | 0/10 | Incorporar licencia previa autorización |
| CII-Best-Practices | 0/10 | Obtener el distintivo de OpenSSF |

Contributors también obtiene 0/10 debido al carácter
individual del proyecto académico.

Branch-Protection y Packaging no han podido evaluarse.
La protección de main fue comprobada en la Parte P.

Visor público:
https://scorecard.dev/viewer/?uri=github.com/AlexRose4/reportaudit-lab

El reto opcional S.3 no se ha realizado.

---

## Parte T — Expediente de evidencias CRA

- Expediente: [Expediente CRA](cra/expediente-evidencias.md).
- Doce requisitos relacionados con evidencias verificables.
- Enlaces públicos comprobados mediante HTTP 200.
- Advisory privado accesible únicamente por usuarios autorizados.
- OpenSSF Scorecard: 7.0/10.
- Informe: [Scorecard JSON](evidencias/scorecard.json).

### Revisión final de seguridad

- PR #29: mitigación CSRF mediante POST, JSON y cabecera personalizada.
- 14 pruebas automatizadas superadas.
- Semgrep: Passed.
- Seis controles de CI superados.
- SonarQube: cinco hallazgos corregidos, uno clasificado como falso positivo tras revisión manual y cero abiertos.

### Limitaciones y riesgos residuales

- Las credenciales originales se eliminaron del código actual.
- Su revocación y rotación no han podido verificarse.
- Los hallazgos históricos de Gitleaks están documentados.
- La cabecera personalizada no sustituye a la autenticación.
- La protección CSRF debe reevaluarse si cambia CORS o la autenticación.
- La corrección CSRF es posterior a la release v1.0.0.
- El expediente no constituye una declaración de conformidad CRA.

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

11. Gitleaks no detecta secretos en el código actual porque las credenciales se eliminaron mediante el PR #20. Sin embargo, permanecen en el historial de Git. La revocación o rotación por parte del proveedor es la medida que realmente invalida las credenciales. La baseline evita alertas repetidas sobre hallazgos históricos, pero no elimina el riesgo. En este laboratorio no se ha podido verificar la revocación efectiva.

12. No se exigió pip-audit desde la Parte G porque el proyecto todavía contenía dependencias vulnerables. El enfoque ratchet consiste en mejorar progresivamente el nivel de seguridad e impedir que vuelva a empeorar. Primero corregí las dependencias y después establecí pip-audit como control obligatorio de main. Comprobé su funcionamiento introduciendo temporalmente Jinja2 3.1.2 en una rama de prueba, cuyo Pull Request falló y se cerró sin fusionarse.
13. Dependabot supervisa las dependencias y genera alertas cuando identifica vulnerabilidades conocidas. El check obligatorio SCA - pip-audit analiza las dependencias durante la integración continua e impide fusionar un Pull Request cuando no supera el análisis. Dependabot informa del riesgo, mientras que pip-audit actúa como una barrera preventiva dentro del proceso de desarrollo.
14. Un investigador debe utilizar el canal privado porque un Issue público puede revelar información sobre una vulnerabilidad antes de que exista una solución. SECURITY.md establece las versiones soportadas, el canal de comunicación, los plazos de respuesta y el procedimiento de divulgación coordinada. En el laboratorio he realizado un simulacro de comunicación privada de una inyección SQL, sin publicar el aviso ni solicitar un CVE.
15. El comando gh attestation verify permite comprobar criptográficamente que el artefacto corresponde a una atestación firmada y vinculada al repositorio y al workflow que lo generó. No garantiza que el código esté libre de vulnerabilidades. SHA256SUMS permite comprobar la integridad de los archivos, pero no acredita por sí solo su procedencia. En mi caso, he verificado correctamente las atestaciones de procedencia SLSA y del SBOM, y he comprobado que un archivo manipulado no supera la verificación.
16. La puntuación de cero en Maintained no implica necesariamente que exista una vulnerabilidad. ReportAudit es un proyecto académico creado dentro de los últimos 90 días, por lo que todavía no dispone de una trayectoria suficiente para demostrar su mantenimiento continuado. Esto demuestra que las métricas deben interpretarse teniendo en cuenta el contexto del proyecto. La puntuación global de 7.0/10 permite identificar oportunidades de mejora, pero no garantiza la ausencia de riesgos.
17. En la Práctica 2 estudié las medidas necesarias para cumplir los requisitos de seguridad de la CRA desde una perspectiva teórica. En este laboratorio he generado evidencias reales, como los análisis SAST y SCA, los SBOM, el documento VEX, los controles obligatorios de integración continua, la política de seguridad y las atestaciones criptográficas de la versión publicada. Sin embargo, todavía no existe una evaluación formal de riesgos, una documentación técnica completa, una declaración UE de conformidad ni el marcado CE. El expediente elaborado permite demostrar las medidas implantadas, pero no constituye una declaración formal de conformidad con la CRA.


## Backlog del laboratorio (Issues)

| Issue | Título | PR o evidencia de cierre |
|---|---|---|
| #1 | Adopt an international pull request template | PR #14 |
| #2 | Run SAST (SonarQube Cloud and CodeQL) on every pull request | PR #15 |
| #3 | Block insecure commits with a Semgrep pre-commit hook | PR #16 |
| #4 | Enable Dependabot alerts and security updates | PR #17 |
| #5 | Remediate the findings of the security audit | PR #20 y #29; correcciones en main; rotación de credenciales no verificada |
| #6 | Upgrade the vulnerable dependencies | PR #21 |
| #7 | Publish the audit log and the before/after evidence | PR #22 |
| #8 | Detect ReportAudit credentials in the whole Git history | PR #23 |
| #9 | Make SCA and secret scanning required checks on main | PR #25 (prueba cerrada sin merge) y protección de main verificada mediante API |
| #10 | Publish a security policy and a private vulnerability reporting channel | SECURITY.md en main (0774cd6), canal privado activado y simulacro completado |
| #11 | Release v1.0.0 with an SBOM and signed provenance | PR #27, Release v1.0.0, atestaciones verificadas y prueba de manipulación superada |
| #12 | Measure supply-chain maturity with OpenSSF Scorecard | PR #28, puntuación 7.0/10 e informe scorecard.json |
| #13 | Build the CRA evidence index | PR #30; expediente CRA publicado, enlaces comprobados e Issue cerrado |
