<p align="center">
  <img width="666" alt="VenomStrike" src="https://github.com/user-attachments/assets/318995c2-4c37-452e-8c46-8604e509c24d" />
</p>

# VenomStrike 2.0 — by 5kidRo0t | Code generation and development in collaboration with ChatGPT (OpenAI)

Free and open-source malware analysis platform for GNU/Linux · GPL-3.0

**🇪🇸 Español:** [Instalación](#instalación) · [Novedades de la versión 2.0](#novedades-de-venomstrike-20)  
**🇬🇧 English:** [Installation](#installation) · [What's new in 2.0](#whats-new-in-venomstrike-20)

---

## Instalación

1. En GitHub, pulsa **Code → Download ZIP** y extrae el contenido en una carpeta permanente.
2. Abre una terminal dentro de la carpeta de VenomStrike.
3. Ejecuta:

```bash
bash install.sh
```

**Una vez instalado, podrás abrir VenomStrike desde el menú de aplicaciones de GNU/Linux, como cualquier otra aplicación.** El iniciador abrirá automáticamente la interfaz web en tu navegador.

Si prefieres iniciarlo desde la terminal:

```bash
bash launch.sh
```

La interfaz web estará disponible en **http://127.0.0.1:8080**.

Para cerrar VenomStrike, utiliza el botón **Shutdown** de su interfaz web. Esto detiene la plataforma y limpia los recursos temporales sin eliminar tus muestras ni informes guardados. Espera a que terminen los análisis en curso si no deseas interrumpirlos. Cerrar la pestaña del navegador no detiene VenomStrike.

**Requisitos:** GNU/Linux x86-64, systemd y cgroups v2. Probado en Ubuntu 24.04 LTS. Se requiere Internet durante la instalación. Se recomienda disponer de al menos **20 GB de espacio libre** para la construcción de las imágenes de análisis; el espacio necesario puede variar. Ejecuta el instalador como usuario normal, sin `sudo`: solicitará permisos cuando necesite instalar dependencias del sistema.

### 🔄 Actualizar las herramientas de análisis

Cierra VenomStrike mediante **Shutdown**, abre una terminal en su carpeta y, con conexión a Internet, ejecuta:

```bash
bash update.sh
```

Consulta las versiones de las herramientas instaladas con:

```bash
bash update.sh --versions
```

El actualizador elimina primero las imágenes de análisis antiguas de VenomStrike y construye y verifica el nuevo conjunto de imágenes, evitando acumular versiones anteriores. No elimina las muestras ni los informes almacenados. Si la reconstrucción falla, corrige el error y vuelve a ejecutar `bash update.sh` antes de analizar nuevas muestras.

**CAPE Sandbox es opcional.** Su instalación, configuración y aislamiento corren a cargo del usuario.

---

## Installation

1. On GitHub, select **Code → Download ZIP** and extract the contents to a permanent directory.
2. Open a terminal in the VenomStrike directory.
3. Run:

```bash
bash install.sh
```

**Once installed, you can open VenomStrike from the GNU/Linux application menu just like any other application.** The launcher automatically opens the web interface in your browser.

If you prefer launching it from the terminal:

```bash
bash launch.sh
```

The web interface is available at **http://127.0.0.1:8080**.

To close VenomStrike, use the **Shutdown** button in its web interface. This stops the platform and cleans up temporary resources without deleting your stored samples or reports. Wait for running analyses to finish if you do not want to interrupt them. Closing the browser tab does not stop VenomStrike.

**Requirements:** x86-64 GNU/Linux, systemd and cgroups v2. Tested on Ubuntu 24.04 LTS. Internet access is required during installation. At least **20 GB of free disk space** is recommended for building the analysis images; actual requirements may vary. Run the installer as a regular user, without `sudo`; it will request privileges when system dependencies need to be installed.

### 🔄 Updating the analysis tools

Close VenomStrike using **Shutdown**, open a terminal in its directory and, with an Internet connection, run:

```bash
bash update.sh
```

Check installed tool versions with:

```bash
bash update.sh --versions
```

The updater removes old VenomStrike analysis images before building and verifying the new image set, avoiding the accumulation of previous versions. It does not delete stored samples or reports. If the rebuild fails, resolve the error and run `bash update.sh` again before analyzing new samples.

**CAPE Sandbox is optional.** Its installation, configuration and isolation are the user's responsibility.

---

## Novedades de VenomStrike 2.0

VenomStrike 2.0 incorpora un motor de clasificación propio, nuevos analizadores estáticos y un análisis especializado de ensamblados .NET. La plataforma reúne evidencias de diferentes herramientas para ofrecer una evaluación local, más completa y transparente de las muestras.

### 🧠 VenomStrike Risk Engine v4

- Nuevo motor de puntuación unificado de **0 a 10**, independiente de que CAPE Sandbox esté disponible.
- Evaluación conjunta de las detecciones de YARA, ClamAV y EMBER2024, las capacidades identificadas por capa, los indicadores estáticos y la actividad observada mediante Speakeasy y CAPE.
- Agrupación y ponderación de evidencias relacionadas para evitar sumar repetidamente un mismo indicador.
- Visualización de las evidencias que contribuyen a la puntuación y de las limitaciones de cobertura del análisis.
- La puntuación y el veredicto originales de CAPE se conservan como información adicional, pero ya no prevalecen sobre la evaluación propia de VenomStrike.
- Distinción entre la disponibilidad de un informe dinámico y la ejecución o carga efectiva de la muestra; un análisis incompleto o un fallo de carga de una DLL no se interpreta como ausencia de riesgo.
- Conservación de resúmenes compactos de evaluación para las nuevas muestras, incluso cuando se eliminan informes completos.

| Puntuación | Veredicto | Interpretación |
| --- | --- | --- |
| 0–2.9 | Inconclusive | Evidencias insuficientes para una clasificación concluyente. |
| 3–6.9 | Suspicious | Indicadores que requieren revisión del analista. |
| 7–10 | Malicious | Evidencias que alcanzan el umbral heurístico de clasificación maliciosa. |

Si no existe evidencia utilizable para puntuar, la puntuación puede mostrarse como no disponible. El motor no emite automáticamente un veredicto de archivo limpio. La puntuación es una evaluación heurística, no una probabilidad calibrada ni un sustituto del análisis manual. La ausencia de detecciones no garantiza que una muestra sea segura.

### 🤖 Clasificación mediante machine learning — EMBER2024

- Integración de los modelos de EMBER2024 para la clasificación estática local de archivos PE mediante machine learning.
- Selección automática del modelo según el tipo de ejecutable: Win32, Win64, Dot_Net o el modelo PE general.
- Visualización de la salida original del modelo, su identidad, SHA-256 y revisión de origen.
- Incorporación de su resultado como una evidencia dentro del motor de clasificación de VenomStrike, sin depender de un servicio de análisis externo.

### 🔬 Identificación de capacidades — capa

- Integración de **capa 10.0.0** para identificar capacidades del código mediante reglas de análisis estático.
- Clasificación de capacidades por categorías y visualización de coincidencias y ubicaciones de ejemplo dentro del ejecutable.
- Identificación de técnicas **MITRE ATT&CK** y comportamientos del **Malware Behavior Catalog (MBC)**.
- Informe JSON completo descargable y resumen compacto en la ficha de la muestra.

Las capacidades inferidas estáticamente no constituyen una prueba de que hayan sido ejecutadas ni de que el archivo sea malicioso.

### 🧬 Análisis especializado de .NET

- **dnfile:** inspección de metadatos CLR, ensamblados, referencias, tipos, métodos y recursos, con indicación de determinadas anomalías de metadatos.
- **dncil:** desensamblado de Common Intermediate Language (CIL), con estadísticas de métodos examinados, métodos desensamblados e instrucciones recuperadas.
- **ILSpyCmd:** descompilación de ensamblados .NET y reconstrucción de código C# para su análisis.
- Identificación de referencias a módulos nativos y funciones invocadas mediante P/Invoke.
- Consulta de resúmenes y descarga de los informes CIL y C#.

El análisis de .NET se realiza estáticamente, sin ejecutar el ensamblado analizado. La ofuscación o los metadatos dañados pueden limitar los resultados. Speakeasy sigue disponible para la emulación de PE nativos compatibles, y CAPE puede utilizarse para análisis dinámico si está configurado.

### 🛠️ Identificación de herramientas de desarrollo y protección

- Integración de **Detect It Easy (DiE)** para identificar compiladores, enlazadores, herramientas de desarrollo, packers y protectores cuando sus firmas son reconocidas.
- Presentación de la información de formato PE, arquitectura, secciones y otros metadatos en la ficha de la muestra.

### 📦 Actualización y conservación de evidencias

- Reconstrucción limpia de las imágenes de análisis con verificación del conjunto de herramientas instalado.
- Integración de los nuevos analizadores en los modos de análisis y sus indicadores de progreso.
- Descarga y eliminación individual de los nuevos informes compatibles, conservando sus resúmenes cuando están disponibles.
- Indicación de informes incompletos, errores y limitaciones para no confundir resultados parciales con una ausencia de actividad maliciosa.

## ¿Qué es VenomStrike?

VenomStrike es una plataforma local de análisis e investigación de malware centrada en archivos PE de Windows. Permite crear y gestionar un repositorio privado de muestras, sin depender de servicios externos para el análisis local.

| Área | Herramientas y funciones |
| --- | --- |
| Análisis estático | Binwalk, PECheck, PEframe, ExifTool, FLOSS, Strings y Detect It Easy. |
| Detección | YARA y ClamAV. |
| Inteligencia y clasificación | EMBER2024, capa, MITRE ATT&CK, MBC y VenomStrike Risk Engine. |
| Análisis de .NET | dnfile, dncil e ILSpyCmd. |
| Emulación | Speakeasy para PE compatibles. |
| Análisis dinámico | Integración opcional con CAPE Sandbox. |

La plataforma ofrece cuatro modos de análisis, según la disponibilidad de los motores: **Static only**, **Static + Native Emulation** (Speakeasy), **Static + CAPE** y **Full analysis**.

### 🗂️ Gestión de muestras e informes

- Cálculo de hashes y conservación de muestras en archivos ZIP cifrados.
- Gestión de una cola de análisis desde una interfaz web local.
- Indicador circular de progreso y fase actual en el panel principal, actualizado cada 2 segundos durante el análisis.
- Actualización automática del panel al finalizar los análisis.
- Descarga y eliminación individual de informes, muestras archivadas y ZIP de payloads extraídos por CAPE, con confirmación previa.
- Visualización del tamaño original de los payloads y del tamaño real de sus ZIP almacenados.
- Avisos en rojo para archivos almacenados que superan los **5 MB**.
- Conservación de hashes, metadatos y resúmenes disponibles al eliminar archivos individuales. El analista decide qué evidencias almacenadas elimina.

El porcentaje de progreso se basa en las etapas del análisis, no es una estimación del tiempo restante.

### ⚠️ Aviso de seguridad y errores

> [!WARNING]
> VenomStrike 2.0 se encuentra en desarrollo activo y puede contener errores. Las herramientas de análisis local se ejecutan en contenedores Rootless Podman sin acceso a la red, con restricciones de permisos y límites de recursos. Sin embargo, ningún aislamiento garantiza una seguridad absoluta. Se recomienda analizar muestras en un entorno dedicado y aislado.

El software se distribuye tal cual, sin garantías. En la medida permitida por la legislación aplicable, el autor no se hace responsable de daños derivados del uso de VenomStrike ni de su utilización indebida.

Si encuentras un error, puedes comunicarlo a **[skidoxroot@gmail.com](mailto:skidoxroot@gmail.com)**. Incluye la distribución, la versión y los mensajes de error, sin adjuntar muestras de malware.

---

## What's new in VenomStrike 2.0

VenomStrike 2.0 introduces its own classification engine, new static analyzers and specialized .NET assembly analysis. The platform combines evidence from multiple tools to provide a more comprehensive and transparent local assessment of samples.

### 🧠 VenomStrike Risk Engine v4

- New unified **0–10** risk score, regardless of whether CAPE Sandbox is available.
- Combined assessment of YARA, ClamAV and EMBER2024 detections, capabilities identified by capa, static indicators and activity observed through Speakeasy and CAPE.
- Grouping and weighting of related evidence to avoid counting the same indicator multiple times.
- Display of evidence contributing to the score and limitations in analysis coverage.
- CAPE's original score and verdict remain available as additional context, but no longer override VenomStrike's own assessment.
- Distinction between the availability of a dynamic report and actual target execution or loading; an incomplete analysis or failed DLL load is not interpreted as an absence of risk.
- Retention of compact assessment summaries for new samples, even after full reports are deleted.

| Score | Verdict | Interpretation |
| --- | --- | --- |
| 0–2.9 | Inconclusive | Insufficient evidence for a conclusive classification. |
| 3–6.9 | Suspicious | Indicators requiring analyst review. |
| 7–10 | Malicious | Evidence reaching the heuristic malicious classification threshold. |

When no usable scoring evidence exists, the score may be displayed as unavailable. The engine does not automatically issue a clean verdict. The score is a heuristic assessment, not a calibrated probability or a substitute for manual analysis. The absence of detections does not guarantee that a sample is safe.

### 🤖 Machine learning classification — EMBER2024

- Integration of EMBER2024 models for local, static machine learning classification of PE files.
- Automatic model selection based on executable type: Win32, Win64, Dot_Net or the general PE model.
- Display of the original model output, model identity, SHA-256 and source revision.
- Integration of the result as one source of evidence in VenomStrike's classification engine, without relying on an external analysis service.

### 🔬 Capability identification — capa

- Integration of **capa 10.0.0** to identify code-level capabilities using static analysis rules.
- Classification of capabilities by category, with match counts and example locations in the executable.
- Identification of **MITRE ATT&CK** techniques and **Malware Behavior Catalog (MBC)** behaviors.
- Downloadable full JSON report and compact summary in the sample report.

Statically inferred capabilities are not proof that they were executed or that the file is malicious.

### 🧬 Specialized .NET analysis

- **dnfile:** inspection of CLR metadata, assemblies, references, types, methods and resources, including indications of certain metadata anomalies.
- **dncil:** Common Intermediate Language (CIL) disassembly, with statistics on examined and disassembled methods and recovered instructions.
- **ILSpyCmd:** .NET assembly decompilation and reconstruction of C# code for analysis.
- Identification of native module references and functions called through P/Invoke.
- Summary inspection and download of CIL and C# reports.

.NET analysis is static and does not execute the assembly being analyzed. Obfuscation or malformed metadata may limit results. Speakeasy remains available for supported native PE emulation, and CAPE can be used for dynamic analysis when configured.

### 🛠️ Development and protection tool identification

- Integration of **Detect It Easy (DiE)** to identify compilers, linkers, development tools, packers and protectors when their signatures are recognized.
- Display of PE format, architecture, sections and other metadata in the sample report.

### 📦 Tool updates and evidence preservation

- Clean rebuild of analysis images with verification of the installed tool set.
- Integration of the new analyzers into analysis modes and their progress indicators.
- Individual download and deletion of supported new reports, retaining available summaries.
- Explicit indications of incomplete reports, errors and limitations so partial results are not mistaken for an absence of malicious activity.

## What is VenomStrike?

VenomStrike is a locally hosted malware analysis and research platform focused on Windows PE files. It enables analysts to build and manage a private sample repository without relying on external services for local analysis.

| Area | Tools and features |
| --- | --- |
| Static analysis | Binwalk, PECheck, PEframe, ExifTool, FLOSS, Strings and Detect It Easy. |
| Detection | YARA and ClamAV. |
| Intelligence and classification | EMBER2024, capa, MITRE ATT&CK, MBC and VenomStrike Risk Engine. |
| .NET analysis | dnfile, dncil and ILSpyCmd. |
| Emulation | Speakeasy for supported PE files. |
| Dynamic analysis | Optional CAPE Sandbox integration. |

The platform offers four analysis modes, depending on engine availability: **Static only**, **Static + Native Emulation** (Speakeasy), **Static + CAPE** and **Full analysis**.

### 🗂️ Sample and report management

- File hashing and encrypted ZIP sample storage.
- Analysis queue management through a local web interface.
- Circular progress indicator and current analysis stage on the main dashboard, updated every 2 seconds during analysis.
- Automatic dashboard refresh when analysis finishes.
- Individual download and deletion of reports, archived samples and ZIP archives of CAPE-extracted payloads, with explicit confirmation.
- Display of both original payload sizes and actual stored ZIP sizes.
- Red warnings for stored files exceeding **5 MB**.
- Retention of hashes, metadata and available summaries when deleting individual files. Analysts decide which stored evidence to remove.

The progress percentage reflects analysis stages, not an estimate of the remaining time.

### ⚠️ Security notice and bug reports

> [!WARNING]
> VenomStrike 2.0 is under active development and may contain bugs. Local analysis tools run in network-isolated Rootless Podman containers with restricted permissions and resource limits. However, no isolation mechanism guarantees absolute security. Use a dedicated, isolated analysis environment.

The software is provided as is, without warranties. To the extent permitted by applicable law, the author is not responsible for damage resulting from its use or misuse.

Please report bugs to **[skidoxroot@gmail.com](mailto:skidoxroot@gmail.com)**. Include your distribution, version and error messages, without attaching malware samples.
