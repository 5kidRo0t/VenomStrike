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

Actualmente, el desarrollo está centrado en el análisis de archivos Portable Executable (PE) de Windows.

### Funcionalidades implementadas

- **Gestión de muestras:** Validación de archivos PE, cálculo de hashes MD5, SHA-256 y SHA-512, y gestión de muestras duplicadas.
- **Análisis estático:** Integración de Hextopsy mediante Binwalk, PECheck, PEframe, FLOSS, ExifTool y Strings.
- **Integración de YARA:** Identificación de muestras mediante reglas personalizadas y una colección de 121 reglas procedentes de CAPE Sandbox.
- **Análisis dinámico:** Integración de CAPE Sandbox mediante su API REST, con gestión automatizada de servicios, autorización mediante Polkit y limpieza de datos previa confirmación del usuario.
- **Cola persistente de análisis:** Procesamiento secuencial de múltiples muestras y recuperación de tareas pendientes tras reiniciar la aplicación.
- **Recuperación de análisis parciales:** Reutilización de informes existentes y reejecución de herramientas cuyos análisis no se hayan completado.
- **Interfaz web:** Entorno web local para enviar muestras, consultar la cola de análisis y visualizar los resultados preliminares.

### Próximas incorporaciones

- Integración de ClamAV y Speakeasy.
- Almacenamiento permanente de muestras en archivos ZIP protegidos por contraseña.
- Repositorio local con buscador, etiquetas, filtros y paginación.
- Fichas individuales con información detallada de cada muestra.
- Visualización de informes directamente desde la interfaz web.
- Diseño definitivo de la interfaz web.
- Instalador automatizado y pruebas de compatibilidad y seguridad.

### Objetivo del proyecto

VenomStrike pretende proporcionar un entorno modular, extensible y de funcionamiento local que permita centralizar el análisis, la identificación, el almacenamiento y el estudio de malware, manteniendo el control de las muestras y sus informes en manos del usuario.

**VenomStrike se encuentra actualmente en desarrollo activo. Las funcionalidades implementadas están sujetas a cambios, mejoras y pruebas antes de su primera versión estable.**

---

## 🇬🇧 Current Development Status

VenomStrike is evolving into a **locally hosted malware analysis and research platform**, inspired by MalwareBazaar's organizational model, allowing users to build and manage their own private malware repository through a unified web interface.

Development is currently focused on Windows Portable Executable (PE) files.

### Implemented Features

- **Sample Management:** PE file validation, MD5, SHA-256 and SHA-512 hash calculation, and duplicate sample management.
- **Static Analysis:** Hextopsy integration through Binwalk, PECheck, PEframe, FLOSS, ExifTool and Strings.
- **YARA Integration:** Sample identification using custom rules and a collection of 121 rules originating from CAPE Sandbox.
- **Dynamic Analysis:** CAPE Sandbox integration through its REST API, featuring automated service management, Polkit authorization, and data cleanup upon explicit user confirmation.
- **Persistent Analysis Queue:** Sequential processing of multiple samples and recovery of pending tasks after restarting the application.
- **Partial Analysis Recovery:** Reuse of existing reports and re-execution of tools whose analyses have not been completed.
- **Web Interface:** A local web environment for submitting samples, monitoring the analysis queue, and viewing preliminary results.

### Upcoming Features

- ClamAV and Speakeasy integration.
- Permanent sample storage in password-protected ZIP archives.
- Local repository with search capabilities, tags, filters, and pagination.
- Individual sample pages containing detailed analysis information.
- Direct report visualization through the web interface.
- Final web interface design.
- Automated installer, compatibility testing, and security testing.

### Project Objective

VenomStrike aims to provide a modular, extensible, and locally operated environment that centralizes malware analysis, identification, storage, and research while allowing users to retain control over their samples and analysis reports.

**VenomStrike is currently under active development. Implemented features are subject to changes, improvements, and testing before the first stable release.**
