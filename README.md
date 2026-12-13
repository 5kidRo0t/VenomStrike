<p align="center">
 <img width="666" height="666" alt="file_00000000cc5c81f4b2d918b41172f5de" src="https://github.com/user-attachments/assets/318995c2-4c37-452e-8c46-8604e509c24d" />
</p>

<br>

# VenomStrike by 5kidRo0t ver. WORKING :D
### ⚠️ This project is being developed in collaboration with ChatGPT, an AI assistant. 🙂

<img width="1536" height="1024" alt="file_000000003ba481f4a18a744a284c1baf" src="https://github.com/user-attachments/assets/12c47236-9467-413b-873b-2c241a73c570" />

## 🇪🇸 Estado actual del desarrollo

---

VenomStrike está evolucionando hacia una **plataforma local de análisis e investigación de malware**, inspirada en el modelo de organización de MalwareBazaar, que permitirá a los usuarios construir y gestionar su propio repositorio privado de muestras mediante una interfaz web unificada.

Actualmente, el desarrollo está centrado en el análisis de archivos Portable Executable (PE) de Windows, combinando análisis estático, detección mediante firmas, emulación y análisis dinámico en un único entorno de trabajo.

### Funcionalidades implementadas

- **Gestión de muestras:** Validación de archivos PE independientemente de su extensión, cálculo de hashes MD5, SHA-256 y SHA-512, identificación de muestras duplicadas y registro persistente de hashes.
- **Información estructural de archivos PE:** Extracción de arquitectura, formato PE32/PE32+, tipo de archivo, Imphash, timestamp de compilación, información de secciones y entropía.
- **Análisis estático:** Integración de Hextopsy mediante Binwalk, PECheck, PEframe, FLOSS, ExifTool y Strings, con generación y almacenamiento independiente de informes.
- **Integración de YARA:** Identificación de muestras mediante reglas personalizadas y una colección de 121 reglas procedentes de CAPE Sandbox.
- **Integración independiente de ClamAV:** Detección local mediante firmas, identificación de amenazas, consulta de la versión del motor y de su base de datos, y almacenamiento de los resultados independientemente de CAPE Sandbox.
- **Emulación mediante Speakeasy:** Integración del motor de emulación de Mandiant para archivos PE x86 y x64, con generación y almacenamiento de informes JSON.
- **Aislamiento mediante Podman Rootless:** Ejecución de Speakeasy en contenedores temporales sin privilegios administrativos, sin acceso a la red, con sistema de archivos raíz de solo lectura, capacidades Linux eliminadas y límites de memoria, CPU, procesos y tiempo de ejecución.
- **Análisis dinámico mediante CAPE Sandbox:** Integración opcional mediante su API REST, gestión automatizada de servicios, autorización mediante Polkit y limpieza de datos previa confirmación explícita del usuario y posterior al almacenamiento de los informes.
- **Detección de motores disponibles:** Comprobación automática de los requisitos de CAPE Sandbox y Speakeasy, deshabilitando los modos de análisis correspondientes cuando no están disponibles.
- **Almacenamiento permanente de muestras:** Compresión automática de los archivos PE en archivos ZIP cifrados mediante AES-256 y protegidos con la contraseña `infected`. Cada archivo se identifica mediante su hash SHA-256 y se verifica su integridad antes de eliminar la copia temporal.
- **Cola persistente de análisis:** Procesamiento secuencial de múltiples muestras mediante SQLite, recuperación de tareas pendientes tras reiniciar la aplicación y gestión independiente del estado de cada análisis.
- **Recuperación de análisis parciales:** Reutilización de informes existentes y reejecución de herramientas de análisis estático cuyos procesos no se hayan completado correctamente.
- **Eliminación de muestras:** Eliminación individual o múltiple de muestras, incluyendo sus archivos comprimidos, informes, hashes registrados y entradas asociadas en la cola de análisis, previa confirmación del usuario.
- **Interfaz web local:** Entorno web basado en Flask para enviar muestras, seleccionar modos de análisis, consultar la cola, gestionar muestras y visualizar resultados preliminares.
- **Gestión de errores y límites de ejecución:** Validación de archivos, límite de subida de 100 MB, control de tiempos de ejecución, límites de generación de informes y conservación de resultados parciales cuando alguno de los motores falla.

### Modos de análisis disponibles

| Modo | Hextopsy | YARA | ClamAV | Speakeasy | CAPE Sandbox |
|---|:---:|:---:|:---:|:---:|:---:|
| Static analysis only | ✓ | ✓ | ✓ | — | — |
| Static analysis + Speakeasy | ✓ | ✓ | ✓ | ✓ | — |
| Static analysis + CAPE | ✓ | ✓ | ✓ | — | ✓ |
| Full analysis | ✓ | ✓ | ✓ | ✓ | ✓ |

El modo **Static analysis + Speakeasy** se selecciona por defecto cuando el entorno de emulación está disponible.

CAPE Sandbox es un componente opcional que requiere una instalación y configuración independiente. VenomStrike puede funcionar sin CAPE Sandbox y utilizar únicamente sus capacidades de análisis estático y emulación.

### Próximas incorporaciones

- Desarrollo de la estructura funcional y del sistema de navegación de la interfaz web.
- Repositorio local de muestras con buscador, etiquetas automáticas y personalizadas, filtros y paginación.
- Fichas individuales con información detallada de cada muestra.
- Visualización de informes completos directamente desde la interfaz web.
- Ampliación del procesamiento y la interpretación de los informes generados por Speakeasy y CAPE Sandbox.
- Visualización detallada de llamadas a API, procesos, comportamiento, firmas e indicadores extraídos durante los análisis.
- Recuperación de muestras almacenadas mediante la descarga de sus archivos ZIP protegidos por contraseña.
- Panel principal con estadísticas del repositorio y actividad de los motores de análisis.
- Diseño visual definitivo de la interfaz web, combinando una estética profesional con elementos inspirados en la cultura hacker y la ciberseguridad.
- Sistema centralizado de actualización de las herramientas y dependencias utilizadas por VenomStrike.
- Instalador automatizado para sistemas GNU/Linux, inicialmente orientado a Ubuntu 24.04 LTS.
- Pruebas de funcionamiento, compatibilidad, estabilidad y seguridad.

### Objetivo del proyecto

VenomStrike pretende proporcionar un entorno modular, extensible y de funcionamiento local que permita centralizar el análisis, la identificación, la clasificación, el almacenamiento y el estudio de malware, manteniendo el control de las muestras y sus informes en manos del usuario.

El objetivo no es sustituir las herramientas de análisis existentes, sino integrar sus capacidades dentro de una plataforma unificada que facilite el trabajo de investigadores, analistas de malware y entusiastas de la ciberseguridad.

**VenomStrike se encuentra actualmente en desarrollo activo. Las funcionalidades implementadas están sujetas a cambios, mejoras y pruebas antes de su primera versión estable.**

---

## 🇬🇧 Current Development Status

VenomStrike is evolving into a **locally hosted malware analysis and research platform**, inspired by MalwareBazaar's organizational model, allowing users to build and manage their own private malware repository through a unified web interface.

Development is currently focused on Windows Portable Executable (PE) files, combining static analysis, signature-based detection, emulation, and dynamic analysis within a single workspace.

### Implemented Features

- **Sample Management:** PE file validation regardless of file extension, MD5, SHA-256 and SHA-512 hash calculation, duplicate sample identification, and persistent hash registration.
- **PE Structural Information:** Extraction of architecture, PE32/PE32+ format, file type, Imphash, compilation timestamp, section information, and entropy.
- **Static Analysis:** Hextopsy integration through Binwalk, PECheck, PEframe, FLOSS, ExifTool and Strings, with independent report generation and storage.
- **YARA Integration:** Sample identification using custom rules and a collection of 121 rules originating from CAPE Sandbox.
- **Independent ClamAV Integration:** Local signature-based detection, threat identification, engine and signature database version information, and result storage independently of CAPE Sandbox.
- **Speakeasy Emulation:** Integration of Mandiant's emulation engine for x86 and x64 PE files, with JSON report generation and storage.
- **Rootless Podman Isolation:** Speakeasy execution inside temporary containers without administrative privileges or network access, featuring a read-only root filesystem, dropped Linux capabilities, and memory, CPU, process, and execution time limits.
- **CAPE Sandbox Dynamic Analysis:** Optional integration through its REST API, automated service management, Polkit authorization, and data cleanup following explicit user confirmation and successful report storage.
- **Analysis Engine Availability Detection:** Automatic verification of CAPE Sandbox and Speakeasy prerequisites, disabling the corresponding analysis modes when unavailable.
- **Permanent Sample Storage:** Automatic compression of PE files into AES-256 encrypted ZIP archives protected with the password `infected`. Each archive is identified by its SHA-256 hash and verified before the temporary sample copy is removed.
- **Persistent Analysis Queue:** Sequential processing of multiple samples using SQLite, recovery of pending tasks after restarting the application, and independent tracking of analysis states.
- **Partial Analysis Recovery:** Reuse of existing reports and re-execution of static analysis tools whose processes have not completed successfully.
- **Sample Deletion:** Individual or bulk deletion of samples, including their compressed archives, reports, registered hashes, and associated analysis queue entries, following user confirmation.
- **Local Web Interface:** A Flask-based web environment for submitting samples, selecting analysis modes, monitoring the queue, managing samples, and viewing preliminary results.
- **Error Handling and Execution Limits:** File validation, a 100 MB upload limit, execution time controls, report output limits, and preservation of partial results when an analysis engine fails.

### Available Analysis Modes

| Mode | Hextopsy | YARA | ClamAV | Speakeasy | CAPE Sandbox |
|---|:---:|:---:|:---:|:---:|:---:|
| Static analysis only | ✓ | ✓ | ✓ | — | — |
| Static analysis + Speakeasy | ✓ | ✓ | ✓ | ✓ | — |
| Static analysis + CAPE | ✓ | ✓ | ✓ | — | ✓ |
| Full analysis | ✓ | ✓ | ✓ | ✓ | ✓ |

The **Static analysis + Speakeasy** mode is selected by default when the emulation environment is available.

CAPE Sandbox is an optional component that requires independent installation and configuration. VenomStrike can operate without CAPE Sandbox, relying exclusively on its static analysis and emulation capabilities.

### Upcoming Features

- Development of the functional structure and navigation system of the web interface.
- Local sample repository with search capabilities, automatic and custom tags, filters, and pagination.
- Individual sample pages containing detailed analysis information.
- Direct visualization of complete analysis reports through the web interface.
- Enhanced processing and interpretation of reports generated by Speakeasy and CAPE Sandbox.
- Detailed visualization of API calls, processes, behavior, signatures, and indicators extracted during analysis.
- Retrieval of stored samples through downloadable password-protected ZIP archives.
- Main dashboard featuring repository statistics and analysis engine activity.
- Final web interface design, combining a professional appearance with elements inspired by hacker culture and cybersecurity.
- Centralized update system for the tools and dependencies used by VenomStrike.
- Automated installer for GNU/Linux systems, initially targeting Ubuntu 24.04 LTS.
- Functional, compatibility, stability, and security testing.

### Project Objective

VenomStrike aims to provide a modular, extensible, and locally operated environment that centralizes malware analysis, identification, classification, storage, and research while allowing users to retain control over their samples and analysis reports.

The objective is not to replace existing analysis tools, but to integrate their capabilities into a unified platform that facilitates the work of researchers, malware analysts, and cybersecurity enthusiasts.

**VenomStrike is currently under active development. Implemented features are subject to changes, improvements, and testing before the first stable release.**
