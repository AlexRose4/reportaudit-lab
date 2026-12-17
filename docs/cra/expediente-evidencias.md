# Expediente de evidencias — ReportAudit 1.0.0

- Repositorio: https://github.com/AlexRose4/reportaudit-lab
- Versión: v1.0.0
- Fecha: 2026-12-17
- Responsable: Alejandro López Gracia

> Índice de evidencias frente a la Cyber Resilience Act (Reglamento (UE) 2024/2847).
> No constituye una declaración de conformidad. Documenta las evidencias disponibles, su verificación y sus limitaciones.

| # | Requisito | Referencia | Evidencia en ReportAudit | Enlace | Cómo lo verifica un tercero |
|---|---|---|---|---|---|
| 1 | Sin vulnerabilidades explotables conocidas al publicar | Anexo I, Parte I, 2.a | SAST y SCA superados, Grype y Trivy sin vulnerabilidades detectadas y documento VEX. Evidencia parcial, sujeta a las limitaciones de las herramientas. | [Actions](https://github.com/AlexRose4/reportaudit-lab/actions), [Evidencias](https://github.com/AlexRose4/reportaudit-lab/tree/main/docs/evidencias) | Consultar los checks del commit 51c06c9 y comparar los informes antes y después. |
| 2 | Configuración segura por defecto | Anexo I, Parte I, 2.b | YAML seguro, consultas parametrizadas, hashing seguro y depurador desactivado. Protección CSRF implementada y revisada en PR #29. | [PR #20](https://github.com/AlexRose4/reportaudit-lab/pull/20), [SonarQube Cloud](https://sonarcloud.io/project/issues?id=AlexRose4_reportaudit-lab) | Abrir Files changed del PR y consultar los hallazgos de SonarQube en main. |
| 3 | Protección frente a accesos no autorizados | Anexo I, Parte I, 2.d | Credenciales fuera del código, regla propia de Gitleaks y push protection. Revocación histórica no verificada. | [PR #20](https://github.com/AlexRose4/reportaudit-lab/pull/20), [Gitleaks](https://github.com/AlexRose4/reportaudit-lab/blob/main/.gitleaks.toml) | Revisar el código corregido, la regla de Gitleaks y la configuración de seguridad con permisos de administración. |
| 4 | Identificar y documentar los componentes | Anexo I, Parte II, 1 | SBOM CycloneDX atestado en v1.0.0. | [Release](https://github.com/AlexRose4/reportaudit-lab/releases/tag/v1.0.0) | Descargar el SBOM y el paquete. Ejecutar gh attestation verify reportaudit-1.0.0.tar.gz --repo AlexRose4/reportaudit-lab --predicate-type https://cyclonedx.org/bom |
| 5 | Corregir vulnerabilidades sin demora | Anexo I, Parte II, 2 | Dependabot activo, actualización de dependencias y puerta SCA obligatoria. | [PR #21](https://github.com/AlexRose4/reportaudit-lab/pull/21), [Issue #9](https://github.com/AlexRose4/reportaudit-lab/issues/9) | Revisar las versiones actualizadas y comprobar las alertas de Dependabot con los permisos necesarios. |
| 6 | Pruebas y revisiones periódicas | Anexo I, Parte II, 3 | Pipeline SAST, SCA, Gitleaks y Scorecard semanal. | [Pipeline](https://github.com/AlexRose4/reportaudit-lab/actions), [Scorecard](https://scorecard.dev/viewer/?uri=github.com/AlexRose4/reportaudit-lab) | Consultar las ejecuciones de Actions y la puntuación de Scorecard. |
| 7 | Información sobre vulnerabilidades corregidas | Anexo I, Parte II, 4 | Simulacro de divulgación coordinada de una inyección SQL. Advisory privado GHSA-prc3-rv8r-wvqh, sin CVE solicitado. | [Advisory privado](https://github.com/AlexRose4/reportaudit-lab/security/advisories/GHSA-prc3-rv8r-wvqh), [PR #20](https://github.com/AlexRose4/reportaudit-lab/pull/20) | El advisory solo es visible para colaboradores autorizados. Un tercero puede revisar públicamente el PR de corrección. |
| 8 | Política de divulgación coordinada | Anexo I, Parte II, 5 | SECURITY.md y canal privado de notificación. | [SECURITY.md](https://github.com/AlexRose4/reportaudit-lab/blob/main/SECURITY.md) | Leer Reporting a vulnerability y What to expect. |
| 9 | Dirección de contacto para vulnerabilidades | Anexo I, Parte II, 6 | Formulario privado de GitHub. | [Report a vulnerability](https://github.com/AlexRose4/reportaudit-lab/security/advisories/new) | Acceder al formulario con una cuenta de GitHub. No enviar informes ficticios adicionales. |
| 10 | Distribución segura de actualizaciones | Anexo I, Parte II, 7 | Release v1.0.0 con SHA256SUMS y atestaciones Sigstore verificadas. | [Release](https://github.com/AlexRose4/reportaudit-lab/releases/tag/v1.0.0) | Descargar los archivos y ejecutar sha256sum -c SHA256SUMS y gh attestation verify reportaudit-1.0.0.tar.gz --repo AlexRose4/reportaudit-lab |
| 11 | Período de soporte declarado | Art. 13.8 | Soporte declarado hasta el 31 de diciembre de 2031. | [SECURITY.md](https://github.com/AlexRose4/reportaudit-lab/blob/main/SECURITY.md) | Consultar Supported versions. |
| 12 | Trazabilidad de cambios | Buena práctica, no requisito literal | Issues, PRs revisados, milestone y protección de main. | [Milestones](https://github.com/AlexRose4/reportaudit-lab/milestones), [Pull Requests](https://github.com/AlexRose4/reportaudit-lab/pulls?q=is%3Apr+is%3Aclosed) | Comprobar Issues cerrados, revisiones, checks obligatorios y estado final del milestone. |

## Indicador de madurez

OpenSSF Scorecard: 7.0/10.
Informe: [scorecard.json](../evidencias/scorecard.json).

## Limitaciones

- Proyecto académico. Las dos cuentas utilizadas pertenecen al mismo alumno, con autorización del profesor.
- La revocación de las credenciales históricas no ha podido verificarse.
- Los resultados de las herramientas no garantizan la ausencia absoluta de vulnerabilidades.
- El advisory del simulacro permanece privado.
- Scorecard no pudo evaluar Branch-Protection ni Packaging.
- El hallazgo CSRF se ha mitigado en PR #29 y clasificado como falso positivo en la configuración académica actual. Debe reevaluarse si cambia CORS o la autenticación.

## Lo que este expediente todavía no incluye

La evaluación de riesgos documentada, la documentación técnica completa del Anexo VII, la declaración UE de conformidad y el marcado CE.


## Revisión final de seguridad

- PR #29: mitigación CSRF.
- 14 pruebas automatizadas superadas.
- Seis checks de CI superados.
- SonarQube: cinco hallazgos corregidos, uno clasificado como falso positivo y cero abiertos.
- La corrección CSRF es posterior a la publicación de v1.0.0.
- La revocación de las credenciales históricas sigue sin verificarse.
