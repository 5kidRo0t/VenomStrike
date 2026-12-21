<p align="center">
 <img width="666" height="666" alt="file_00000000cc5c81f4b2d918b41172f5de" src="https://github.com/user-attachments/assets/318995c2-4c37-452e-8c46-8604e509c24d" />
</p>

<br>

# VenomStrike 1.1 — by 5kidRo0t | Code generation and development in collaboration with ChatGPT (OpenAI)

Free and open-source malware analysis platform for GNU/Linux · GPL-3.0

## 🇪🇸 Novedades de VenomStrike 1.1

Esta versión mejora la gestión del almacenamiento y permite seguir el progreso de los análisis directamente desde la página principal.

### 📦 Gestión de payloads

- Eliminación individual de los archivos ZIP de los payloads extraídos por CAPE Sandbox, con confirmación previa.
- Visualización del tamaño original del payload y del tamaño real del ZIP almacenado.
- Aviso en rojo cuando un ZIP supera los **5 MB**, con la recomendación de eliminarlo para liberar espacio.
- Conservación del SHA-256 y de los metadatos de los payloads eliminados. Los informes y las demás evidencias no se eliminan.
- La eliminación es una decisión del analista: no se borran payloads automáticamente.

### ⏳ Progreso de análisis en tiempo real

- Indicador circular con porcentaje en la página principal, sin necesidad de abrir la cola de análisis.
- Actualización automática cada 2 segundos e identificación de la fase de análisis en curso.
- Progreso adaptado a los cuatro modos de análisis: estático, estático + Speakeasy, estático + CAPE y análisis completo.
- Recarga automática de la página al finalizar un análisis, sin necesidad de pulsar **Refresh status**.

El porcentaje se basa en las etapas del análisis, no es una estimación del tiempo restante. Puede permanecer estable durante fases de duración variable.

## 🇪🇸 ¿Cómo instalar VenomStrike?

1. En GitHub, pulsa **Code → Download ZIP** y extrae el contenido en una carpeta permanente.
2. Abre una terminal dentro de la carpeta de VenomStrike.
3. Ejecuta:

```bash
bash install.sh
```

**Una vez instalado, podrás abrir VenomStrike desde el menú de aplicaciones de GNU/Linux, como cualquier otra aplicación.** El iniciador abrirá automáticamente la interfaz web en tu navegador, sin necesidad de utilizar la terminal.

Si prefieres iniciarlo desde la terminal, ejecuta:

```bash
bash launch.sh
```

La interfaz web estará disponible en **http://127.0.0.1:8080**.

Para cerrar VenomStrike, utiliza el botón **Shutdown** de su interfaz web. Esto detiene la plataforma y limpia los recursos temporales sin eliminar tus muestras ni informes guardados. Si hay análisis en curso, espera a que terminen si no deseas interrumpirlos. Cerrar la pestaña del navegador no detiene VenomStrike.

**Requisitos:** GNU/Linux x86-64, systemd y cgroups v2. Probado en Ubuntu 24.04 LTS. Se requiere Internet durante la instalación. Ejecuta el instalador como usuario normal, sin `sudo`: solicitará permisos cuando necesite instalar dependencias del sistema.

### 🔄 Actualizar las herramientas

Siempre que quieras actualizar las herramientas de análisis, cierra VenomStrike mediante **Shutdown**, abre una terminal en la carpeta de VenomStrike y ejecuta el siguiente comando. Se necesita conexión a Internet:

```bash
bash update.sh
```

Consulta las versiones con:

```bash
bash update.sh --versions
```

O recupera las imágenes anteriores con:

```bash
bash update.sh --rollback
```

### ¿Qué es VenomStrike?

VenomStrike es una plataforma local de análisis e investigación de malware centrada en archivos PE de Windows. Permite crear y gestionar un repositorio privado de muestras, sin depender de servicios externos para su análisis local.

- Análisis estático con Binwalk, PECheck, PEframe, FLOSS, ExifTool y Strings.
- Detección mediante YARA y ClamAV.
- Emulación de PE compatibles con Speakeasy.
- Integración opcional con CAPE Sandbox para análisis dinámico.
- Cálculo de hashes, conservación de muestras en ZIP cifrados, informes, evidencias y gestión de una cola de análisis desde una interfaz web.

**CAPE Sandbox no es necesario para utilizar VenomStrike.** Su instalación, configuración y aislamiento corren a cargo del usuario.

### ⚠️ Aviso de seguridad y errores

> [!WARNING]
> VenomStrike 1.1 se encuentra en desarrollo activo y puede contener errores. Se han tomado medidas para reducir el riesgo mediante contenedores Rootless Podman sin acceso a la red, restricciones de permisos y límites de recursos. Sin embargo, ningún aislamiento garantiza una seguridad absoluta. Se recomienda analizar muestras en un entorno dedicado y aislado.

El software se distribuye tal cual, sin garantías. En la medida permitida por la legislación aplicable, el autor no se hace responsable de daños derivados del uso de VenomStrike ni de su utilización indebida.

Si encuentras un error, puedes comunicarlo a **[skidoxroot@gmail.com](mailto:skidoxroot@gmail.com)**. Incluye la distribución, la versión y los mensajes de error, sin adjuntar muestras de malware.

---

## 🇬🇧 What's new in VenomStrike 1.1

This release improves storage management and allows analysts to monitor analysis progress directly from the main dashboard.

### 📦 Payload management

- Individual deletion of ZIP archives containing payloads extracted by CAPE Sandbox, with explicit confirmation.
- Display of both the original payload size and the actual stored ZIP size.
- Red warning when a ZIP archive exceeds **5 MB**, suggesting its removal to free up disk space.
- SHA-256 hashes and metadata are retained for deleted payloads. Reports and other evidence are not removed.
- Deletion remains the analyst's choice: payloads are never deleted automatically by this feature.

### ⏳ Real-time analysis progress

- Circular percentage indicator on the main dashboard, without opening the analysis queue.
- Automatic updates every 2 seconds, with the current analysis stage displayed.
- Progress adapted to all four analysis modes: static, static + Speakeasy, static + CAPE and full analysis.
- Automatic dashboard refresh when an analysis finishes, eliminating the need to click **Refresh status**.

The percentage is based on analysis stages rather than an estimate of the remaining time. It may remain unchanged during stages with variable execution times.

## 🇬🇧 How to install VenomStrike

1. On GitHub, select **Code → Download ZIP** and extract the contents to a permanent directory.
2. Open a terminal in the VenomStrike directory.
3. Run:

```bash
bash install.sh
```

**Once installed, you can open VenomStrike from the GNU/Linux application menu just like any other application.** The launcher automatically opens the web interface in your browser, without requiring the terminal.

If you prefer launching it from the terminal, run:

```bash
bash launch.sh
```

The web interface is available at **http://127.0.0.1:8080**.

To close VenomStrike, use the **Shutdown** button in its web interface. This stops the platform and cleans up temporary resources without deleting your stored samples or reports. Wait for running analyses to finish if you do not want to interrupt them. Closing the browser tab does not stop VenomStrike.

**Requirements:** x86-64 GNU/Linux, systemd and cgroups v2. Tested on Ubuntu 24.04 LTS. Internet access is required during installation. Run the installer as a regular user, without `sudo`; it will request privileges when system dependencies need to be installed.

### 🔄 Updating the analysis tools

Whenever you want to update the analysis tools, close VenomStrike using **Shutdown**, open a terminal in the VenomStrike directory and run the following command. Internet access is required:

```bash
bash update.sh
```

Check installed versions with:

```bash
bash update.sh --versions
```

Or restore the previous image set with:

```bash
bash update.sh --rollback
```

### What is VenomStrike?

VenomStrike is a locally hosted malware analysis and research platform focused on Windows PE files. It enables analysts to build and manage a private sample repository without relying on external services for local analysis.

- Static analysis with Binwalk, PECheck, PEframe, FLOSS, ExifTool and Strings.
- YARA and ClamAV detection.
- Supported PE emulation with Speakeasy.
- Optional CAPE Sandbox integration for dynamic analysis.
- File hashing, encrypted ZIP sample storage, reports, evidence preservation and analysis queue management through a web interface.

**CAPE Sandbox is optional.** Its installation, configuration and isolation are the user's responsibility.

### ⚠️ Security notice and bug reports

> [!WARNING]
> VenomStrike 1.1 is under active development and may contain bugs. Security measures include network-isolated Rootless Podman containers, restricted permissions and resource limits. However, no isolation mechanism guarantees absolute security. Use a dedicated, isolated analysis environment.

The software is provided as is, without warranties. To the extent permitted by applicable law, the author is not responsible for damage resulting from its use or misuse.

Please report bugs to **[skidoxroot@gmail.com](mailto:skidoxroot@gmail.com)**. Include your distribution, version and error messages, without attaching malware samples.
