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

VenomStrike es una **plataforma local de análisis e investigación de malware** inspirada en el modelo de organización de MalwareBazaar. Su objetivo es permitir a los usuarios construir y gestionar su propio repositorio privado de muestras, centralizando el análisis, la identificación y la conservación de sus informes.

Actualmente está orientada al análisis de archivos Portable Executable (PE) de Windows. La arquitectura principal de análisis y el panel web de inicio ya están implementados. La siguiente etapa estará centrada en la visualización y unificación de los resultados en las fichas individuales de las muestras.

### Funcionalidades implementadas

- **Gestión de muestras:** Validación de archivos PE independientemente de su extensión, cálculo de hashes MD5, SHA-256 y SHA-512, detección de duplicados y extracción de información estructural, Imphash, secciones y entropía.
- **Análisis estático:** Integración de Hextopsy mediante Binwalk, PECheck, PEframe, FLOSS, ExifTool y Strings, con almacenamiento independiente de los informes.
- **Detección mediante firmas:** Integración local de YARA, con reglas propias y procedentes de CAPE Sandbox, y ClamAV como motor independiente de detección.
- **Emulación:** Integración de Speakeasy para archivos PE x86 y x64, con generación y almacenamiento de informes JSON.
- **Análisis dinámico:** Integración opcional de CAPE Sandbox mediante su API REST, gestión automatizada de servicios, autorización mediante Polkit y limpieza de datos previa confirmación expresa y posterior al almacenamiento de los informes.
- **Repositorio persistente:** Almacenamiento de muestras en archivos ZIP cifrados mediante AES-256 y protegidos con la contraseña `infected`, identificados mediante SHA-256 y verificados antes de eliminar las copias temporales.
- **Cola de análisis:** Procesamiento secuencial mediante SQLite, recuperación de tareas pendientes tras reiniciar la aplicación y gestión de resultados completos y parciales.
- **Gestión del repositorio:** Eliminación individual y múltiple de muestras, informes, hashes y entradas asociadas en la cola, previa confirmación del usuario.

### Interfaz web

La primera versión funcional del dashboard de VenomStrike ya está disponible. Está desarrollada con Flask, Jinja2, HTML, CSS y JavaScript, con una estética oscura de acentos verdes y una identidad visual propia.

- Estadísticas del repositorio y clasificación preliminar de muestras: **Malicious, Suspicious, Clean y Unknown**.
- Listado de muestras recientes con nombre, SHA-256, veredicto, familia, formato, arquitectura, etiquetas existentes y puntuación, cuando están disponibles.
- Buscador por nombre, SHA-256, familia y etiquetas existentes, con filtros por veredicto y paginación.
- Subida de muestras mediante selección de archivo o arrastrar y soltar, con un límite de 100 MB por muestra.
- Selección de los cuatro modos de análisis y comprobación de la disponibilidad de los motores.
- Consulta de la cola de análisis, estados y actividad en curso.
- Acceso a fichas individuales mediante SHA-256, con visualización preliminar de los resultados.
- Interfaz y recursos gráficos locales, sin dependencias de servicios externos para su presentación.

Los veredictos son preliminares y la ausencia de detecciones no garantiza que una muestra sea segura. La ficha individual todavía conserva una estructura provisional de informes.

### Arquitectura de seguridad y aislamiento

Las herramientas locales de análisis se ejecutan en contenedores temporales mediante **Podman Rootless y crun**, distribuidos en cuatro imágenes: `venomstrike-pe`, `venomstrike-static`, `venomstrike-clamav` y `venomstrike-speakeasy`.

Las principales medidas de aislamiento incluyen:

- Ejecución sin privilegios administrativos, aislamiento de red y espacios de nombres de Linux.
- Sistema de archivos raíz y muestras de solo lectura, eliminación de capacidades, Seccomp y `no-new-privileges`.
- Límites de memoria, CPU y procesos mediante cgroups v2, y almacenamiento temporal restringido.
- Límites de tiempo de ejecución y volumen de salida, conservación de resultados parciales y eliminación verificada de los contenedores.
- Validación de requisitos de seguridad y bloqueo de nuevas ejecuciones si falla la limpieza, sin ejecución alternativa directa de las herramientas sobre el anfitrión.

CAPE Sandbox mantiene su propia arquitectura de virtualización y aislamiento. Es un componente opcional que requiere instalación y configuración independientes.

Estas medidas reducen la superficie de ataque, pero **no constituyen una garantía absoluta de seguridad**.

### Modos de análisis

| Modo | Hextopsy | YARA | ClamAV | Speakeasy | CAPE Sandbox |
|---|:---:|:---:|:---:|:---:|:---:|
| Static analysis only | ✓ | ✓ | ✓ | — | — |
| Static analysis + Speakeasy | ✓ | ✓ | ✓ | ✓ | — |
| Static analysis + CAPE | ✓ | ✓ | ✓ | — | ✓ |
| Full analysis | ✓ | ✓ | ✓ | ✓ | ✓ |

El modo **Static analysis + Speakeasy** se selecciona por defecto cuando el entorno de emulación está disponible.

### Próximas incorporaciones

- Rediseño definitivo de las fichas individuales, organizando los resultados por su naturaleza y conservando la procedencia de los datos.
- Visualización de informes completos, información PE, firmas, procesos, llamadas a API, comportamiento, archivos depositados e indicadores de compromiso.
- Ampliación del procesamiento de informes de Speakeasy y CAPE Sandbox.
- Gestión de etiquetas personalizadas.
- Recuperación de las muestras desde la interfaz mediante sus archivos ZIP protegidos.
- Instalador automatizado y sistema de actualización para GNU/Linux, inicialmente orientado a Ubuntu 24.04 LTS.
- Optimización de contenedores y pruebas adicionales de funcionamiento, compatibilidad, estabilidad y seguridad.

**VenomStrike se encuentra en desarrollo activo.** Se han realizado pruebas funcionales y de aislamiento, incluyendo el análisis de archivos benignos y muestras reales de malware como WannaCry y RemusStealer. La arquitectura principal y el dashboard están implementados, pero continúan sujetos a mejoras y validación antes de la primera versión estable.

---

## 🇬🇧 Current Development Status

VenomStrike is a **locally hosted malware analysis and research platform** inspired by MalwareBazaar's organizational model. Its goal is to enable users to build and manage their own private sample repository while centralizing analysis, identification, and report preservation.

It currently focuses on Windows Portable Executable (PE) files. The core analysis architecture and the web dashboard have been implemented. The next development stage will focus on presenting and consolidating analysis results within individual sample pages.

### Implemented Features

- **Sample Management:** PE file validation regardless of extension, MD5, SHA-256 and SHA-512 hash calculation, duplicate detection, and extraction of structural information, Imphash, sections, and entropy.
- **Static Analysis:** Hextopsy integration through Binwalk, PECheck, PEframe, FLOSS, ExifTool, and Strings, with independent report storage.
- **Signature-Based Detection:** Local YARA integration using custom and CAPE Sandbox rules, and ClamAV as an independent detection engine.
- **Emulation:** Speakeasy integration for x86 and x64 PE files, with JSON report generation and storage.
- **Dynamic Analysis:** Optional CAPE Sandbox integration through its REST API, automated service management, Polkit authorization, and data cleanup following explicit user consent and successful report storage.
- **Persistent Repository:** Sample storage in AES-256 encrypted ZIP archives protected with the password `infected`, identified by SHA-256 and verified before temporary copies are removed.
- **Analysis Queue:** Sequential processing using SQLite, pending task recovery after restarting the application, and handling of complete and partial results.
- **Repository Management:** Individual and bulk deletion of samples, reports, hashes, and associated queue entries following user confirmation.

### Web Interface

The first functional version of the VenomStrike dashboard is now available. It is built with Flask, Jinja2, HTML, CSS, and JavaScript, featuring a dark green-accented theme and its own visual identity.

- Repository statistics and preliminary sample classification: **Malicious, Suspicious, Clean, and Unknown**.
- Recent sample list displaying file name, SHA-256, verdict, family, format, architecture, existing tags, and score when available.
- Search by file name, SHA-256, family, and existing tags, with verdict filters and pagination.
- Sample submission through file selection or drag and drop, with a 100 MB limit per sample.
- Selection of four analysis modes and analysis engine availability checks.
- Analysis queue monitoring, job states, and ongoing activity.
- Individual sample pages identified by SHA-256, with preliminary result visualization.
- Locally hosted interface and visual assets, without external services required for presentation.

Verdicts are preliminary, and a lack of detections does not guarantee sample safety. Individual sample pages still use a provisional report structure.

### Security and Isolation Architecture

Local analysis tools run inside temporary containers managed by **Rootless Podman and crun**, organized into four images: `venomstrike-pe`, `venomstrike-static`, `venomstrike-clamav`, and `venomstrike-speakeasy`.

The main isolation measures include:

- Unprivileged execution, network isolation, and Linux namespace isolation.
- Read-only root filesystems and sample mounts, capability dropping, Seccomp, and `no-new-privileges`.
- Memory, CPU, and process limits through cgroups v2, along with restricted temporary storage.
- Execution time and output limits, partial result preservation, and verified container removal.
- Security prerequisite validation and blocking of further executions if cleanup fails, with no direct host execution fallback for containerized tools.

CAPE Sandbox maintains its own virtualization and isolation architecture. It is an optional component requiring independent installation and configuration.

These measures reduce the attack surface but **do not constitute an absolute security guarantee**.

### Analysis Modes

| Mode | Hextopsy | YARA | ClamAV | Speakeasy | CAPE Sandbox |
|---|:---:|:---:|:---:|:---:|:---:|
| Static analysis only | ✓ | ✓ | ✓ | — | — |
| Static analysis + Speakeasy | ✓ | ✓ | ✓ | ✓ | — |
| Static analysis + CAPE | ✓ | ✓ | ✓ | — | ✓ |
| Full analysis | ✓ | ✓ | ✓ | ✓ | ✓ |

**Static analysis + Speakeasy** is selected by default when the emulation environment is available.

### Upcoming Features

- Final redesign of individual sample pages, grouping results by their nature while preserving data provenance.
- Visualization of complete reports, PE information, signatures, processes, API calls, behavior, dropped files, and indicators of compromise.
- Enhanced Speakeasy and CAPE Sandbox report processing.
- Custom tag management.
- Sample retrieval through the web interface using password-protected ZIP archives.
- Automated installer and update system for GNU/Linux, initially targeting Ubuntu 24.04 LTS.
- Container optimization and additional functional, compatibility, stability, and security testing.

**VenomStrike is under active development.** Functional and isolation tests have been conducted, including analysis of benign files and real malware samples such as WannaCry and RemusStealer. The core architecture and dashboard are implemented but remain subject to improvement and validation before the first stable release.
