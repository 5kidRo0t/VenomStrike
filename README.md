<p align="center">
 <img width="666" height="666" alt="file_00000000cc5c81f4b2d918b41172f5de" src="https://github.com/user-attachments/assets/318995c2-4c37-452e-8c46-8604e509c24d" />
</p>

<br>

# VenomStrike by 5kidRo0t ver. WORKING :D
### ⚠️ This project is being developed in collaboration with ChatGPT, an AI assistant. 🙂

<img width="1536" height="1024" alt="Infografía VenomStrike_ aislamiento en contenedores" src="https://github.com/user-attachments/assets/20f0c2ae-7d20-43ae-9256-91cca9ad06cf" />

## ⚠️ Important Notice Regarding CAPE Sandbox

> [!WARNING]
> **CAPE Sandbox will not be included in the future VenomStrike automated installer.**
>
> For security reasons, we have decided not to distribute, install, or automatically configure CAPE Sandbox as part of VenomStrike.
>
> The installation, configuration, virtualization, network isolation, and maintenance of CAPE Sandbox will be the sole responsibility of the user, who must ensure that their dynamic analysis environment is properly configured and isolated.

VenomStrike is designed to work alongside CAPE Sandbox through its REST API, allowing users to leverage its dynamic analysis capabilities from a unified web interface.

However, **CAPE Sandbox is an entirely optional component and is not a mandatory dependency of VenomStrike.**

Users who choose not to use CAPE Sandbox will retain access to all static analysis capabilities, ClamAV and YARA detection, and Speakeasy emulation, protected by the Rootless Podman-based isolation architecture.

The decision to exclude CAPE Sandbox from the future installer reflects our commitment to security and the risks associated with providing an automated configuration of an environment intended to execute real malware.


## 🇪🇸 Estado actual del desarrollo

VenomStrike es una **plataforma local de análisis e investigación de malware** inspirada en el modelo de organización de MalwareBazaar. Su objetivo es permitir a los analistas construir y gestionar su propio repositorio privado de muestras, centralizando su análisis, identificación y conservación de evidencias sin depender de plataformas externas.

Actualmente está orientada al análisis de archivos Portable Executable (PE) de Windows.

### Tercera fase del desarrollo

VenomStrike ha alcanzado su tercera fase de desarrollo. Tanto la arquitectura principal de análisis como la interfaz web están implementadas, y actualmente disponemos de una **versión funcional y utilizable de la herramienta**.

El desarrollo se ha dividido en tres fases:

- **Fase 1 — Arquitectura y motores de análisis:** Completada.
- **Fase 2 — Interfaz web e integración de resultados:** Completada.
- **Fase 3 — Pruebas, estabilidad y optimización:** En progreso.

Esta nueva etapa está centrada en detectar y solucionar errores, mejorar la estabilidad, optimizar el consumo de recursos y validar el comportamiento de la herramienta en diferentes escenarios de análisis.

### Funcionalidades implementadas

- **Gestión de muestras:** Validación de archivos PE, cálculo de hashes MD5, SHA-256 y SHA-512, detección de duplicados y extracción de información estructural.
- **Análisis estático:** Integración de Hextopsy mediante Binwalk, PECheck, PEframe, FLOSS, ExifTool y Strings.
- **Detección mediante firmas:** Integración local de YARA y ClamAV.
- **Emulación:** Integración de Speakeasy para archivos PE de 32 y 64 bits.
- **Análisis dinámico:** Integración opcional de CAPE Sandbox mediante su API REST, con gestión automatizada de servicios.
- **Sistema de puntuación independiente:** Evaluación preliminar de muestras sin necesidad de utilizar CAPE Sandbox.
- **Repositorio persistente:** Conservación de muestras en archivos ZIP cifrados mediante AES-256 y protegidos por contraseña.
- **Gestión de evidencias:** Conservación de informes, metadatos de archivos depositados y payloads extraídos por CAPE Sandbox.
- **Cola de análisis:** Procesamiento secuencial, cancelación de tareas y recuperación de análisis pendientes.
- **Gestión del repositorio:** Búsqueda, filtrado, consulta y eliminación individual o múltiple de muestras.

### Interfaz web

La interfaz web de VenomStrike está desarrollada con Flask, Jinja2, HTML, CSS y JavaScript, con una estética oscura de acentos verdes y una identidad visual propia.

Dispone de dos espacios principales:

- **Dashboard:** Estadísticas, búsqueda de muestras, filtros, selección de modos de análisis y gestión de la cola.
- **Ficha de la muestra:** Presentación unificada de los resultados, puntuación, veredicto, información del archivo, firmas, comportamiento, resultados de emulación y artefactos extraídos.

Los informes de análisis estático pueden consultarse individualmente desde la propia interfaz.

### Modos de análisis

| Modo | Hextopsy | YARA | ClamAV | Speakeasy | CAPE Sandbox |
|---|:---:|:---:|:---:|:---:|:---:|
| Static analysis only | ✓ | ✓ | ✓ | — | — |
| Static analysis + Speakeasy | ✓ | ✓ | ✓ | ✓ | — |
| Static analysis + CAPE | ✓ | ✓ | ✓ | — | ✓ |
| Full analysis | ✓ | ✓ | ✓ | ✓ | ✓ |

CAPE Sandbox es completamente opcional. VenomStrike puede funcionar de manera independiente sin necesidad de instalarlo.

### Seguridad y aislamiento

Las herramientas locales de análisis se ejecutan en contenedores temporales mediante **Podman Rootless y crun**, aplicando diferentes medidas de aislamiento:

- Ejecución sin privilegios administrativos.
- Aislamiento de red y espacios de nombres de Linux.
- Sistemas de archivos de solo lectura.
- Restricción de capacidades, Seccomp y `no-new-privileges`.
- Límites de memoria, CPU, procesos y tiempo de ejecución.
- Limpieza y verificación de los contenedores utilizados durante el análisis.

CAPE Sandbox mantiene su propia arquitectura de virtualización y aislamiento.

Estas medidas reducen la superficie de ataque, pero **no constituyen una garantía absoluta de seguridad**. Asimismo, la ausencia de detecciones no garantiza que una muestra sea segura.

### Próximos objetivos

- Mejorar la estabilidad y fiabilidad de la herramienta.
- Detectar y solucionar errores mediante pruebas manuales y automatizadas.
- Optimizar el rendimiento y el consumo de recursos.
- Revisar y reforzar las medidas de seguridad.
- Preparar un instalador automatizado para GNU/Linux, inicialmente orientado a Ubuntu 24.04 LTS.
- Publicar la primera versión estable de VenomStrike.

**VenomStrike se encuentra en desarrollo activo y ya dispone de una versión funcional.** Actualmente estamos trabajando en su refinamiento y, si las pruebas evolucionan favorablemente, esperamos poder ofrecer próximamente un instalador que simplifique su puesta en funcionamiento.

---

## 🇬🇧 Current Development Status

VenomStrike is a **locally hosted malware analysis and research platform** inspired by MalwareBazaar's organizational model. Its goal is to enable analysts to build and manage their own private sample repository, centralizing analysis, identification, and evidence preservation without relying on external platforms.

It currently focuses on Windows Portable Executable (PE) files.

### Third Development Phase

VenomStrike has reached its third development phase. Both the core analysis architecture and the web interface have been implemented, and a **functional and usable version of the tool is now available**.

Development has been divided into three phases:

- **Phase 1 — Architecture and analysis engines:** Completed.
- **Phase 2 — Web interface and result integration:** Completed.
- **Phase 3 — Testing, stability, and optimization:** In progress.

This new stage focuses on identifying and fixing bugs, improving stability, optimizing resource consumption, and validating the tool's behavior across different analysis scenarios.

### Implemented Features

- **Sample Management:** PE file validation, MD5, SHA-256 and SHA-512 hash calculation, duplicate detection, and structural information extraction.
- **Static Analysis:** Hextopsy integration through Binwalk, PECheck, PEframe, FLOSS, ExifTool, and Strings.
- **Signature-Based Detection:** Local YARA and ClamAV integration.
- **Emulation:** Speakeasy integration for 32-bit and 64-bit PE files.
- **Dynamic Analysis:** Optional CAPE Sandbox integration through its REST API, with automated service management.
- **Independent Scoring System:** Preliminary sample assessment without requiring CAPE Sandbox.
- **Persistent Repository:** Sample preservation in AES-256 encrypted, password-protected ZIP archives.
- **Evidence Management:** Preservation of reports, dropped file metadata, and payloads extracted by CAPE Sandbox.
- **Analysis Queue:** Sequential processing, task cancellation, and pending analysis recovery.
- **Repository Management:** Sample searching, filtering, browsing, and individual or bulk deletion.

### Web Interface

The VenomStrike web interface is built with Flask, Jinja2, HTML, CSS, and JavaScript, featuring a dark green-accented theme and its own visual identity.

It provides two main views:

- **Dashboard:** Repository statistics, sample searching, filters, analysis mode selection, and queue management.
- **Sample Details:** Unified presentation of analysis results, score, verdict, file information, signatures, behavior, emulation results, and extracted artifacts.

Individual static analysis reports can be accessed directly through the web interface.

### Analysis Modes

| Mode | Hextopsy | YARA | ClamAV | Speakeasy | CAPE Sandbox |
|---|:---:|:---:|:---:|:---:|:---:|
| Static analysis only | ✓ | ✓ | ✓ | — | — |
| Static analysis + Speakeasy | ✓ | ✓ | ✓ | ✓ | — |
| Static analysis + CAPE | ✓ | ✓ | ✓ | — | ✓ |
| Full analysis | ✓ | ✓ | ✓ | ✓ | ✓ |

CAPE Sandbox is entirely optional. VenomStrike can operate independently without requiring its installation.

### Security and Isolation

Local analysis tools run inside temporary containers managed by **Rootless Podman and crun**, implementing several isolation measures:

- Unprivileged execution.
- Network isolation and Linux namespace isolation.
- Read-only filesystems.
- Capability restrictions, Seccomp, and `no-new-privileges`.
- Memory, CPU, process, and execution time limits.
- Cleanup and verification of containers used during analysis.

CAPE Sandbox maintains its own virtualization and isolation architecture.

These measures reduce the attack surface but **do not constitute an absolute security guarantee**. Likewise, a lack of detections does not guarantee that a sample is safe.

### Upcoming Goals

- Improve the tool's stability and reliability.
- Identify and fix bugs through manual and automated testing.
- Optimize performance and resource consumption.
- Review and strengthen security measures.
- Prepare an automated installer for GNU/Linux, initially targeting Ubuntu 24.04 LTS.
- Publish the first stable release of VenomStrike.

**VenomStrike is under active development and has reached a functional and usable state.** We are currently refining the platform and, if testing progresses successfully, we hope to provide an installer in the near future to simplify deployment.
