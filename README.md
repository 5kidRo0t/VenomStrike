<p align="center">
 <img width="666" height="666" alt="file_00000000cc5c81f4b2d918b41172f5de" src="https://github.com/user-attachments/assets/318995c2-4c37-452e-8c46-8604e509c24d" />
</p>

<br>

# VenomStrike by 5kidRo0t ver. 1.3 🏴‍☠️

## A New Direction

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
