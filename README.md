<p align="center">
 <img width="666" height="666" alt="file_00000000cc5c81f4b2d918b41172f5de" src="https://github.com/user-attachments/assets/318995c2-4c37-452e-8c46-8604e509c24d" />
</p>

<br>

# VenomStrike by 5kidRo0t ver. WORKING :D
### ⚠️ This project is being developed in collaboration with ChatGPT, an AI assistant. 🙂

## 🇪🇸 Una nueva dirección

<img width="787" height="651" alt="Screenshot_20261209_124720" src="https://github.com/user-attachments/assets/be19efad-d5bf-4293-aa62-4d878d512aa3" />

---

VenomStrike está evolucionando de una herramienta de análisis estático de malware a una **plataforma local de análisis de malware**, diseñada para centralizar la gestión de muestras, la coordinación de herramientas de análisis y la generación de informes mediante una interfaz web unificada.

Los próximos cambios introducirán un núcleo central encargado de recibir muestras de malware, calcular y gestionar hashes criptográficos, evitar envíos duplicados, coordinar las herramientas de análisis y proporcionar la comunicación entre los distintos componentes y la interfaz web.

### Funcionalidades previstas

- **Gestión centralizada de muestras:** Cada muestra de malware única tendrá su propio registro, identificado principalmente mediante su hash SHA-256, conservando SHA-512 y MD5 como identificadores adicionales.
- **Análisis estático:** Integración de las herramientas de Hextopsy, incluyendo Binwalk, PECheck, PEframe, FLOSS, ExifTool y Strings.
- **Integración de YARA:** Generación automática de reglas YARA e identificación de muestras mediante una colección dedicada de reglas.
- **Detección antivirus:** Integración de ClamAV para identificar amenazas conocidas y obtener las firmas de detección disponibles.
- **Análisis dinámico:** Integración de CAPE Sandbox para ejecutar muestras en un entorno virtual aislado y recuperar los resultados del análisis de comportamiento.
- **Interfaz web unificada:** Una interfaz web local desde la que consultar muestras, examinar los resultados de los análisis, visualizar información sobre el comportamiento del malware y acceder a informes y artefactos extraídos.
- **Generación centralizada de informes:** Los resultados de los análisis estáticos y dinámicos estarán asociados a sus correspondientes registros de muestras, ofreciendo una visión unificada de cada archivo analizado.

### Arquitectura

VenomStrike actuará como el componente central de toda la plataforma. En lugar de sustituir las herramientas de análisis existentes, se encargará de coordinarlas, recopilar sus resultados, organizar la información obtenida y exponerla mediante su propia API local.

CAPE Sandbox proporcionará las capacidades de análisis dinámico, mientras que Hextopsy y los componentes integrados de YARA y ClamAV aportarán las capacidades de análisis estático y detección.

El objetivo principal es construir un entorno de análisis de malware modular, extensible y de funcionamiento local, en el que cada muestra única se registre y analice una sola vez, manteniendo sus hashes, información de detección, informes y artefactos extraídos organizados en un único lugar.

**Este proyecto se encuentra en desarrollo. La arquitectura, las integraciones y la interfaz web se irán incorporando progresivamente en próximas versiones.**

---

## 🇬🇧 A New Direction

<img width="787" height="651" alt="Screenshot_20261209_124720" src="https://github.com/user-attachments/assets/be19efad-d5bf-4293-aa62-4d878d512aa3" />

---

VenomStrike is evolving from a static malware scanning tool into a **locally hosted malware analysis platform**, designed to centralize sample management, analysis orchestration, and reporting through a unified web interface.

The upcoming development will introduce a central core responsible for receiving malware samples, calculating and managing cryptographic hashes, preventing duplicate submissions, coordinating analysis tools, and providing communication between the analysis components and the web interface.

### Planned Features

- **Centralized Sample Management:** Each unique malware sample will have its own record, identified primarily by its SHA-256 hash, with SHA-512 and MD5 retained as additional identifiers.
- **Static Analysis:** Integration of Hextopsy tools, including Binwalk, PECheck, PEframe, FLOSS, ExifTool, and Strings.
- **YARA Integration:** Automatic YARA rule generation and sample identification using a dedicated rule collection.
- **Antivirus Detection:** ClamAV integration to identify known threats and retrieve available detection signatures.
- **Dynamic Analysis:** CAPE Sandbox integration to execute samples in an isolated virtual environment and retrieve behavioral analysis results.
- **Unified Web Interface:** A local web interface to browse samples, inspect analysis results, visualize behavioral information, and access generated reports and extracted artifacts.
- **Centralized Reporting:** Static and dynamic analysis results will be associated with their corresponding sample records, providing a unified view of each sample.

### Architecture

VenomStrike will act as the central component of the platform. Rather than replacing existing analysis tools, it will coordinate them, collect their results, organize their output, and expose the information through its own local API.

CAPE Sandbox will provide dynamic analysis capabilities, while Hextopsy and the integrated YARA and ClamAV components will contribute static analysis and detection capabilities.

The main objective is to build a modular, extensible, and locally operated malware analysis environment where each unique sample is stored and analyzed only once, keeping its hashes, detection information, reports, and extracted artifacts organized in a single place.

**This is an ongoing development direction. The architecture, integrations, and web interface will be introduced progressively in upcoming releases.**
