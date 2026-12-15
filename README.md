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

---

VenomStrike ha alcanzado una etapa fundamental de su desarrollo con la implementación de la **lógica principal de su plataforma local de análisis e investigación de malware**, inspirada en el modelo de organización de MalwareBazaar y orientada a permitir que los usuarios construyan y gestionen su propio repositorio privado de muestras mediante una interfaz web unificada.

Actualmente, VenomStrike está centrado en el análisis de archivos Portable Executable (PE) de Windows, combinando análisis estático, detección mediante firmas, emulación y análisis dinámico en un único entorno de trabajo.

La arquitectura de análisis ha sido reforzada mediante la incorporación de **contenedores aislados con Podman Rootless**, reduciendo la exposición del sistema anfitrión durante el procesamiento de archivos potencialmente maliciosos.

Una vez implementada la lógica principal y realizadas las primeras pruebas funcionales con muestras reales de malware, la siguiente etapa del desarrollo estará centrada en la estructura, funcionalidad y diseño definitivo de la interfaz web.

### Funcionalidades implementadas

- **Gestión de muestras:** Validación de archivos PE independientemente de su extensión, cálculo de hashes MD5, SHA-256 y SHA-512, identificación de muestras duplicadas y registro persistente de hashes.
- **Información estructural de archivos PE:** Extracción de arquitectura, formato PE32/PE32+, tipo de archivo, Imphash, timestamp de compilación, información de secciones y entropía.
- **Análisis estático:** Integración de Hextopsy mediante Binwalk, PECheck, PEframe, FLOSS, ExifTool y Strings, con generación y almacenamiento independiente de informes.
- **Integración de YARA:** Identificación de muestras mediante reglas personalizadas y una colección de 121 reglas procedentes de CAPE Sandbox, ejecutadas localmente dentro de contenedores aislados.
- **Integración independiente de ClamAV:** Detección local mediante firmas, identificación de amenazas, consulta de la versión del motor y de su base de datos, y almacenamiento de los resultados independientemente de CAPE Sandbox.
- **Emulación mediante Speakeasy:** Integración del motor de emulación de Mandiant para archivos PE x86 y x64, con generación, validación y almacenamiento de informes JSON.
- **Arquitectura de análisis aislada:** Ejecución de las herramientas locales de análisis mediante contenedores temporales gestionados por Podman Rootless y el runtime OCI crun.
- **Gestión centralizada de contenedores:** Comprobación de requisitos, aplicación de restricciones de seguridad, supervisión de procesos, control de recursos y eliminación automática de contenedores tras cada ejecución.
- **Análisis dinámico mediante CAPE Sandbox:** Integración opcional mediante su API REST, gestión automatizada de servicios, autorización anticipada mediante Polkit y limpieza de datos previa confirmación explícita del usuario y posterior al almacenamiento de los informes.
- **Detección de motores disponibles:** Comprobación automática de los requisitos de los entornos de análisis y de la disponibilidad de las imágenes de contenedores necesarias.
- **Almacenamiento permanente de muestras:** Compresión automática de los archivos PE en archivos ZIP cifrados mediante AES-256 y protegidos con la contraseña `infected`. Cada archivo se identifica mediante su hash SHA-256 y se verifica su integridad antes de eliminar la copia temporal.
- **Cola persistente de análisis:** Procesamiento secuencial de múltiples muestras mediante SQLite, recuperación de tareas pendientes tras reiniciar la aplicación y gestión independiente del estado de cada análisis.
- **Recuperación de análisis parciales:** Reutilización de informes existentes y reejecución de herramientas de análisis estático cuyos procesos no se hayan completado correctamente.
- **Eliminación de muestras:** Eliminación individual o múltiple de muestras, incluyendo sus archivos comprimidos, informes, hashes registrados y entradas asociadas en la cola de análisis, previa confirmación del usuario.
- **Interfaz web local:** Entorno web basado en Flask para enviar muestras, seleccionar modos de análisis, consultar la cola, gestionar muestras y visualizar resultados preliminares.
- **Gestión de errores y límites de ejecución:** Validación de archivos, límite de subida de 100 MB, control de tiempos de ejecución, límites de generación de informes y conservación de resultados parciales cuando alguno de los motores falla.

### Arquitectura de seguridad y aislamiento

El procesamiento de archivos potencialmente maliciosos representa un riesgo incluso cuando se utilizan exclusivamente herramientas de análisis estático. Las vulnerabilidades presentes en los analizadores, bibliotecas y motores de emulación podrían comprometer la seguridad del entorno en el que se ejecutan.

Por este motivo, VenomStrike incorpora una arquitectura de aislamiento basada en **Podman Rootless y crun**, evitando la ejecución directa sobre el sistema anfitrión de las herramientas locales encargadas de interpretar y analizar las muestras.

La arquitectura está organizada en cuatro imágenes de contenedores independientes:

| Imagen | Herramientas | Función |
|---|---|---|
| `venomstrike-pe` | PEfile, YARA | Validación de archivos PE, extracción de información estructural y detección mediante reglas YARA. |
| `venomstrike-static` | Binwalk, PECheck, PEframe, FLOSS, ExifTool, Strings | Análisis estático y extracción de información. |
| `venomstrike-clamav` | ClamAV | Detección local de amenazas mediante firmas. |
| `venomstrike-speakeasy` | Speakeasy | Emulación de archivos PE de Windows. |

Cada herramienta se ejecuta dentro de un contenedor temporal con restricciones específicas de seguridad y recursos.

#### Medidas de seguridad implementadas

- **Ejecución sin privilegios administrativos:** Uso de Podman en modo Rootless.
- **Aislamiento de red:** Los contenedores de análisis se ejecutan sin acceso a la red.
- **Sistema de archivos raíz de solo lectura:** Prevención de modificaciones sobre el sistema de archivos raíz del contenedor.
- **Protección de las muestras:** Montaje de las muestras como archivos de solo lectura, con restricciones adicionales de ejecución.
- **Eliminación de capacidades Linux:** Supresión de todas las capacidades adicionales mediante `--cap-drop=ALL`.
- **Prevención de escalada de privilegios:** Aplicación de `no-new-privileges`.
- **Filtrado de llamadas al sistema:** Utilización de los mecanismos de filtrado proporcionados por Seccomp.
- **Aislamiento mediante espacios de nombres:** Separación de usuarios, procesos, red y recursos IPC mediante los mecanismos de aislamiento de Linux.
- **Control de recursos mediante cgroups v2:** Limitación de memoria RAM, memoria de intercambio, CPU y número máximo de procesos.
- **Verificación de restricciones:** Comprobación de los límites de recursos antes de iniciar las herramientas de análisis.
- **Almacenamiento temporal restringido:** Uso de sistemas de archivos temporales con límites de tamaño y restricciones `nosuid`, `nodev` y `noexec`.
- **Control de tiempos de ejecución:** Interrupción de herramientas que superen los tiempos máximos establecidos.
- **Control de salida:** Limitación del volumen de datos generados mediante las salidas estándar y de error de los procesos.
- **Contenedores efímeros:** Creación de contenedores independientes para cada ejecución y eliminación automática al finalizar.
- **Verificación de limpieza:** Comprobación de la eliminación de los contenedores y bloqueo de nuevas ejecuciones durante la sesión si no puede confirmarse su limpieza.
- **Validación de requisitos de seguridad:** Comprobación de la disponibilidad de Podman Rootless, crun, Seccomp, cgroups v2 y las imágenes locales necesarias.
- **Ausencia de ejecución alternativa sobre el anfitrión:** Las herramientas integradas en los contenedores no se ejecutan directamente sobre el sistema anfitrión cuando el entorno de aislamiento no está disponible.

CAPE Sandbox mantiene su propia arquitectura de virtualización y aislamiento, independiente de los contenedores utilizados por VenomStrike.

Estas medidas están diseñadas para reducir la superficie de ataque y limitar el impacto potencial de vulnerabilidades en las herramientas de análisis. No constituyen una garantía absoluta de seguridad ni sustituyen las buenas prácticas necesarias durante la investigación de malware.

### Pruebas de funcionamiento y aislamiento

Durante el desarrollo se han realizado pruebas destinadas a verificar el funcionamiento de los motores de análisis y de las restricciones aplicadas a los contenedores.

Entre las comprobaciones realizadas se incluyen:

- Ejecución de contenedores sin privilegios administrativos.
- Verificación de capacidades Linux, Seccomp y prevención de escalada de privilegios.
- Comprobación del aislamiento de red.
- Verificación de los sistemas de archivos de solo lectura.
- Comprobación de los límites de memoria y procesos.
- Interrupción de procesos que superan los tiempos máximos de ejecución.
- Control de los límites de salida estándar y de error.
- Eliminación de contenedores tras ejecuciones normales y ejecuciones interrumpidas.
- Simulación de errores de limpieza y verificación del bloqueo de nuevas ejecuciones.
- Pruebas funcionales de los motores de análisis con archivos PE.
- Análisis integral de muestras reales de malware, incluyendo WannaCry.
- Verificación de la conservación de resultados parciales cuando una herramienta de análisis falla.

Las pruebas realizadas han permitido comprobar el funcionamiento de la arquitectura principal de VenomStrike. Las pruebas adicionales de seguridad, compatibilidad y estabilidad continuarán durante el desarrollo y antes de la publicación de la primera versión estable.

### Modos de análisis disponibles

| Modo | Hextopsy | YARA | ClamAV | Speakeasy | CAPE Sandbox |
|---|:---:|:---:|:---:|:---:|:---:|
| Static analysis only | ✓ | ✓ | ✓ | — | — |
| Static analysis + Speakeasy | ✓ | ✓ | ✓ | ✓ | — |
| Static analysis + CAPE | ✓ | ✓ | ✓ | — | ✓ |
| Full analysis | ✓ | ✓ | ✓ | ✓ | ✓ |

El modo **Static analysis + Speakeasy** se selecciona por defecto cuando el entorno de emulación está disponible.

CAPE Sandbox es un componente opcional que requiere una instalación y configuración independiente. VenomStrike puede funcionar sin CAPE Sandbox y utilizar únicamente sus capacidades de análisis estático y emulación mediante contenedores aislados.

### Próximas incorporaciones

Con la lógica principal de análisis implementada, el desarrollo estará centrado en la construcción de una interfaz web que permita aprovechar todas las capacidades de VenomStrike desde un entorno unificado.

- Desarrollo de la estructura funcional y del sistema de navegación de la interfaz web.
- Repositorio local de muestras con buscador, etiquetas automáticas y personalizadas, filtros y paginación.
- Fichas individuales con información detallada de cada muestra.
- Visualización de informes completos directamente desde la interfaz web.
- Ampliación del procesamiento y la interpretación de los informes generados por Speakeasy y CAPE Sandbox.
- Visualización detallada de llamadas a API, procesos, comportamiento, firmas e indicadores extraídos durante los análisis.
- Recuperación de muestras almacenadas mediante la descarga de sus archivos ZIP protegidos por contraseña.
- Panel principal con estadísticas del repositorio y actividad de los motores de análisis.
- Diseño visual definitivo de la interfaz web, combinando una estética profesional con elementos inspirados en la cultura hacker y la ciberseguridad.
- Sistema centralizado de actualización de las herramientas, dependencias e imágenes de contenedores utilizadas por VenomStrike.
- Instalador automatizado para sistemas GNU/Linux, inicialmente orientado a Ubuntu 24.04 LTS.
- Optimización de las imágenes de contenedores y reducción de dependencias innecesarias.
- Pruebas adicionales de funcionamiento, compatibilidad, estabilidad y seguridad.

### Objetivo del proyecto

VenomStrike pretende proporcionar un entorno modular, extensible, aislado y de funcionamiento local que permita centralizar el análisis, la identificación, la clasificación, el almacenamiento y el estudio de malware, manteniendo el control de las muestras y sus informes en manos del usuario.

El objetivo no es sustituir las herramientas de análisis existentes, sino integrar sus capacidades dentro de una plataforma unificada que facilite el trabajo de investigadores, analistas de malware y entusiastas de la ciberseguridad, incorporando mecanismos de seguridad que reduzcan los riesgos asociados al procesamiento de archivos potencialmente maliciosos.

**VenomStrike se encuentra actualmente en desarrollo activo. La lógica principal de análisis está implementada y la siguiente etapa del proyecto estará centrada en el desarrollo de su interfaz web definitiva. Las funcionalidades implementadas están sujetas a cambios, mejoras y pruebas antes de su primera versión estable.**

---

## 🇬🇧 Current Development Status

---

VenomStrike has reached a major development milestone with the implementation of the **core logic of its locally hosted malware analysis and research platform**, inspired by MalwareBazaar's organizational model and designed to allow users to build and manage their own private malware repository through a unified web interface.

VenomStrike is currently focused on Windows Portable Executable (PE) files, combining static analysis, signature-based detection, emulation, and dynamic analysis within a single workspace.

The analysis architecture has been strengthened through the integration of **isolated Rootless Podman containers**, reducing host system exposure when processing potentially malicious files.

With the core logic implemented and initial functional tests conducted using real malware samples, the next development stage will focus on the structure, functionality, and final design of the web interface.

### Implemented Features

- **Sample Management:** PE file validation regardless of file extension, MD5, SHA-256 and SHA-512 hash calculation, duplicate sample identification, and persistent hash registration.
- **PE Structural Information:** Extraction of architecture, PE32/PE32+ format, file type, Imphash, compilation timestamp, section information, and entropy.
- **Static Analysis:** Hextopsy integration through Binwalk, PECheck, PEframe, FLOSS, ExifTool and Strings, with independent report generation and storage.
- **YARA Integration:** Sample identification using custom rules and a collection of 121 rules originating from CAPE Sandbox, executed locally within isolated containers.
- **Independent ClamAV Integration:** Local signature-based detection, threat identification, engine and signature database version information, and result storage independently of CAPE Sandbox.
- **Speakeasy Emulation:** Integration of Mandiant's emulation engine for x86 and x64 PE files, with JSON report generation, validation, and storage.
- **Isolated Analysis Architecture:** Execution of local analysis tools within temporary containers managed by Rootless Podman and the crun OCI runtime.
- **Centralized Container Management:** Prerequisite verification, enforcement of security restrictions, process monitoring, resource control, and automatic container removal after each execution.
- **CAPE Sandbox Dynamic Analysis:** Optional integration through its REST API, automated service management, early Polkit authorization, and data cleanup following explicit user confirmation and successful report storage.
- **Analysis Engine Availability Detection:** Automatic verification of analysis environment prerequisites and availability of the required container images.
- **Permanent Sample Storage:** Automatic compression of PE files into AES-256 encrypted ZIP archives protected with the password `infected`. Each archive is identified by its SHA-256 hash and verified before the temporary sample copy is removed.
- **Persistent Analysis Queue:** Sequential processing of multiple samples using SQLite, recovery of pending tasks after restarting the application, and independent tracking of analysis states.
- **Partial Analysis Recovery:** Reuse of existing reports and re-execution of static analysis tools whose processes have not completed successfully.
- **Sample Deletion:** Individual or bulk deletion of samples, including their compressed archives, reports, registered hashes, and associated analysis queue entries, following user confirmation.
- **Local Web Interface:** A Flask-based web environment for submitting samples, selecting analysis modes, monitoring the queue, managing samples, and viewing preliminary results.
- **Error Handling and Execution Limits:** File validation, a 100 MB upload limit, execution time controls, report output limits, and preservation of partial results when an analysis engine fails.

### Security and Isolation Architecture

Processing potentially malicious files introduces security risks even when exclusively using static analysis tools. Vulnerabilities within analyzers, libraries, and emulation engines could compromise the security of their execution environment.

For this reason, VenomStrike incorporates an isolation architecture based on **Rootless Podman and crun**, avoiding direct host execution of the local tools responsible for interpreting and analyzing malware samples.

The architecture is organized into four independent container images:

| Image | Tools | Purpose |
|---|---|---|
| `venomstrike-pe` | PEfile, YARA | PE file validation, structural information extraction, and YARA rule-based detection. |
| `venomstrike-static` | Binwalk, PECheck, PEframe, FLOSS, ExifTool, Strings | Static analysis and information extraction. |
| `venomstrike-clamav` | ClamAV | Local signature-based threat detection. |
| `venomstrike-speakeasy` | Speakeasy | Windows PE file emulation. |

Each tool runs inside a temporary container with dedicated security and resource restrictions.

#### Implemented Security Measures

- **Unprivileged execution:** Podman operates in Rootless mode without administrative privileges.
- **Network isolation:** Analysis containers run without network access.
- **Read-only root filesystem:** Prevents modifications to the container's root filesystem.
- **Sample protection:** Samples are mounted as read-only files with additional execution restrictions.
- **Linux capability removal:** All additional Linux capabilities are dropped using `--cap-drop=ALL`.
- **Privilege escalation prevention:** Enforcement of `no-new-privileges`.
- **System call filtering:** Utilization of the filtering mechanisms provided by Seccomp.
- **Namespace isolation:** Separation of users, processes, networking, and IPC resources through Linux isolation mechanisms.
- **Resource control through cgroups v2:** Enforcement of RAM, swap memory, CPU, and maximum process limits.
- **Restriction verification:** Resource limits are verified before launching analysis tools.
- **Restricted temporary storage:** Temporary filesystems with size limits and `nosuid`, `nodev`, and `noexec` restrictions.
- **Execution time controls:** Termination of tools exceeding their configured execution time limits.
- **Output controls:** Limits on the amount of data generated through standard output and standard error.
- **Ephemeral containers:** Independent containers are created for each execution and automatically removed upon completion.
- **Cleanup verification:** Container removal is verified, and subsequent executions are blocked during the session if cleanup cannot be confirmed.
- **Security prerequisite validation:** Verification of Rootless Podman, crun, Seccomp, cgroups v2, and the required local container images.
- **No direct host execution fallback:** Containerized analysis tools are not executed directly on the host when the isolation environment is unavailable.

CAPE Sandbox maintains its own virtualization and isolation architecture, independently of the containers used by VenomStrike.

These measures are designed to reduce the attack surface and limit the potential impact of vulnerabilities within analysis tools. They do not constitute an absolute security guarantee or replace established malware research safety practices.

### Functional and Isolation Testing

During development, tests have been conducted to verify the operation of the analysis engines and the restrictions enforced within the containers.

Completed checks include:

- Unprivileged container execution.
- Verification of Linux capabilities, Seccomp, and privilege escalation prevention.
- Network isolation verification.
- Read-only filesystem verification.
- Memory and process limit verification.
- Termination of processes exceeding execution time limits.
- Standard output and standard error limit enforcement.
- Container removal following normal and interrupted executions.
- Simulation of cleanup failures and verification that subsequent executions are blocked.
- Functional testing of analysis engines using PE files.
- Comprehensive analysis of real malware samples, including WannaCry.
- Verification of partial result preservation when an analysis tool fails.

These tests have verified the operation of VenomStrike's core architecture. Additional security, compatibility, and stability testing will continue throughout development and before the first stable release.

### Available Analysis Modes

| Mode | Hextopsy | YARA | ClamAV | Speakeasy | CAPE Sandbox |
|---|:---:|:---:|:---:|:---:|:---:|
| Static analysis only | ✓ | ✓ | ✓ | — | — |
| Static analysis + Speakeasy | ✓ | ✓ | ✓ | ✓ | — |
| Static analysis + CAPE | ✓ | ✓ | ✓ | — | ✓ |
| Full analysis | ✓ | ✓ | ✓ | ✓ | ✓ |

The **Static analysis + Speakeasy** mode is selected by default when the emulation environment is available.

CAPE Sandbox is an optional component that requires independent installation and configuration. VenomStrike can operate without CAPE Sandbox, relying exclusively on its containerized static analysis and emulation capabilities.

### Upcoming Features

With the core analysis logic implemented, development will focus on building a web interface that brings all of VenomStrike's capabilities together within a unified environment.

- Development of the functional structure and navigation system of the web interface.
- Local sample repository with search capabilities, automatic and custom tags, filters, and pagination.
- Individual sample pages containing detailed analysis information.
- Direct visualization of complete analysis reports through the web interface.
- Enhanced processing and interpretation of reports generated by Speakeasy and CAPE Sandbox.
- Detailed visualization of API calls, processes, behavior, signatures, and indicators extracted during analysis.
- Retrieval of stored samples through downloadable password-protected ZIP archives.
- Main dashboard featuring repository statistics and analysis engine activity.
- Final web interface design, combining a professional appearance with elements inspired by hacker culture and cybersecurity.
- Centralized update system for the tools, dependencies, and container images used by VenomStrike.
- Automated installer for GNU/Linux systems, initially targeting Ubuntu 24.04 LTS.
- Container image optimization and reduction of unnecessary dependencies.
- Additional functional, compatibility, stability, and security testing.

### Project Objective

VenomStrike aims to provide a modular, extensible, isolated, and locally operated environment that centralizes malware analysis, identification, classification, storage, and research while allowing users to retain control over their samples and analysis reports.

The objective is not to replace existing analysis tools, but to integrate their capabilities into a unified platform that facilitates the work of researchers, malware analysts, and cybersecurity enthusiasts while incorporating security mechanisms designed to reduce the risks associated with processing potentially malicious files.

**VenomStrike is currently under active development. The core analysis logic has been implemented, and the next development stage will focus on building its final web interface. Implemented features are subject to changes, improvements, and testing before the first stable release.**
