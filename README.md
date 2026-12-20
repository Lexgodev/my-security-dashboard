# SecDash — Orquestador Diario de Seguridad & Dashboard TUI

**SecDash** ejecuta automáticamente tu script autónomo `security-scan.sh` (**Trivy**, **Gitleaks**, **Semgrep**, **`npm audit`**, **`composer audit`**, **OSV-Scanner** y **Hadolint** en contenedores Docker) sobre todos tus repositorios Git locales, fusiona CVEs/GHSAs duplicados entre múltiples escáneres de dependencias, indexa los hallazgos con identificadores deterministas `sha1`, calcula qué problemas son **nuevos** o fueron **corregidos** desde el escaneo anterior y los muestra en una **interfaz tipo terminal (TUI)** estilizada construida con **Python**, **Textual** y **Rich**.

---

## Arquitectura

```text
Programador diario (Task Scheduler / launchd / systemd)
   │
   ▼
bin/run-all.sh (Bash >= 3.2)
   ├── Descubre repos Git (excluyendo submódulos y patrones de scanignore)
   ├── Bloqueo atómico (~/.secdash/run.lock con PID + WINPID)
   ├── Ejecuta bin/security-scan.sh uno por uno con timeout y labels Docker
   │     └── Genera <repo>/analysis/<rama>_<ts>/{*.md, summary.json}
   └── Invoca `secdash collect`
         └── Genera ~/.secdash/runs/<run_id>/index.json (+nuevos / -corregidos)
               │
               ▼
         `secdash` (TUI interactiva en Textual) / `secdash status` (CLI Rich)
```

---

## Estructura del Proyecto

```text
my-security-dashboard/
├── bin/
│   ├── security-scan.sh          # Escáner autónomo (emite *.md + summary.json esquema v1)
│   ├── run-all.sh                # Orquestador multi-repositorio con locks, timeouts y rotación
│   └── install-schedule.sh       # Instalador/desinstalador de programación diaria
├── config/
│   ├── config.example            # Plantilla para ~/.secdash/config
│   └── scanignore.example        # Plantilla para ~/.secdash/scanignore
├── dashboard/
│   ├── pyproject.toml            # Paquete Python 'secdash' gestionado con uv
│   ├── src/secdash/
│   │   ├── cli.py                # Subcomandos: tui (default), status, tools, collect, init, web
│   │   ├── config.py             # Lectura de ~/.secdash/config (SCAN_ROOTS, imágenes Docker, Git Bash)
│   │   ├── toolcheck.py          # Verificación de versiones/actualizaciones (contenedores OCI, GitHub y PyPI)
│   │   ├── discover.py           # Descubrimiento de repos Git por directorio y estado de análisis
│   │   ├── models.py             # Contratos tipados (Finding, RepoScan, RunIndex, TriageEntry)
│   │   ├── severity.py           # Escala normalizada CRITICAL..INFO y estilos Rich
│   │   ├── store.py              # Lectura/escritura atómica y validación de esquema
│   │   ├── dedup.py              # Deduplicación multi-escáner de CVEs/GHSAs (Trivy, OSV, composer audit, npm audit)
│   │   ├── collect.py            # Motor de indexación y diff contra corridas anteriores
│   │   ├── state.py              # Fusión de último full + re-escaneos partial + triage
│   │   ├── filters.py            # Buscador declarativo (sev:>=high, tool:semgrep, is:new…)
│   │   ├── actions.py            # Apertura en VS Code, copia git show y re-escaneo en vivo
│   │   └── tui/                  # Aplicación Textual, modales y temas (app.tcss)
│   └── tests/                    # Suite de pruebas unitarias y TUI headless (pytest)
└── security-scan.sh              # Copia sincronizada en raíz para uso directo portátil
```

---

## Prerrequisitos

Antes de ejecutar **SecDash** (`bin/run-all.sh`, `bin/security-scan.sh` o la TUI `secdash`), asegúrate de contar con las siguientes herramientas:

| Herramienta | Requerida | Versión / Detalle | Para qué se usa |
| :--- | :--- | :--- | :--- |
| **Python** | Sí | `>= 3.11` | Ejecutar el paquete `secdash` (CLI, indexador y TUI en Textual). |
| **`uv`** | Sí (recomendado) | Última estable | Gestionar el entorno virtual (`./dashboard/.venv`), dependencias y ejecutar `secdash`. *(Alternativa: `pip` + `venv` estándar).* |
| **Git** | Sí | Última estable | Detectar repositorios (`git rev-parse`), obtener rama/commit y copiar comandos `git show`. En **Windows**, **Git for Windows** además provee **Git Bash**. |
| **Bash** | Sí | `>= 3.2` | Ejecutar `bin/run-all.sh`, `bin/security-scan.sh` y `bin/install-schedule.sh`. En Windows debe ser **Git Bash** (no WSL `System32/bash.exe`). |
| **Docker** | Sí (para escanear) | Docker Engine o Docker Desktop (daemon activo) | Ejecutar los escáneres en contenedores aislados (Trivy, Gitleaks, Semgrep, OSV-Scanner, Hadolint, `npm audit`, `composer audit`). Requiere internet la primera vez para descargar las imágenes. |
| **`find`** | Sí | POSIX estándar | Descubrimiento de repositorios Git y archivos de dependencias (incluido por defecto en Linux, macOS y Git Bash). |
| **`coreutils` (`gtimeout`)** | Opcional (macOS) | — | Aplicar `SCAN_TIMEOUT` en macOS (`timeout` ya viene incluido en Linux y Git Bash). |
| **VS Code (`code`)** | Opcional | Comando `code` en `PATH` | Abrir hallazgos directamente en el editor con la tecla `o` (`code -g archivo:línea`). |

### Instalación en Linux

#### Debian / Ubuntu

```bash
# 1. Git, Bash, find y utilidades básicas
sudo apt update && sudo apt install -y git curl findutils

# 2. Python >= 3.11 (si tu distro trae una versión anterior, uv puede descargar Python 3.11+ automáticamente)
sudo apt install -y python3 python3-venv

# 3. uv (gestor de Python)
curl -LsSf https://astral.sh/uv/install.sh | sh

# 4. Docker Engine (instrucciones oficiales)
# Ver: https://docs.docker.com/engine/install/ubuntu/
curl -fsSL https://get.docker.com | sh
sudo usermod -aG docker "$USER"
# Cierra sesión y vuelve a entrar (o ejecuta `newgrp docker`) para usar docker sin sudo
```

#### Fedora / RHEL / Rocky

```bash
sudo dnf install -y git curl findutils python3
curl -LsSf https://astral.sh/uv/install.sh | sh
# Docker Engine: https://docs.docker.com/engine/install/fedora/
```

#### Arch Linux

```bash
sudo pacman -S --needed git curl findutils python uv docker
sudo systemctl enable --now docker
sudo usermod -aG docker "$USER"
```

### Instalación en Windows

> **Recomendación**: Usa **Windows Terminal** o la **terminal integrada de VS Code** (evita `mintty` de Git Bash para la TUI interactiva).

Desde **PowerShell** (con `winget` incluido en Windows 10/11):

```powershell
# 1. Git for Windows (incluye Git y Git Bash en C:\Program Files\Git\bin\bash.exe)
winget install --id Git.Git -e --source winget

# 2. Python >= 3.11
winget install --id Python.Python.3.12 -e --source winget

# 3. uv
winget install --id astral-sh.uv -e --source winget

# 4. Docker Desktop (requiere WSL 2 o Hyper-V habilitado)
winget install --id Docker.DockerDesktop -e --source winget

# 5. (Opcional) Windows Terminal y Visual Studio Code
winget install --id Microsoft.WindowsTerminal -e --source winget
winget install --id Microsoft.VisualStudioCode -e --source winget
```

Reinicia la terminal después de instalar para que se actualice el `PATH`, y abre **Docker Desktop** al menos una vez para inicializar el daemon. Si `secdash` no detecta Git Bash automáticamente, configura `GIT_BASH_PATH="C:/Program Files/Git/bin/bash.exe"` en `~/.secdash/config`.

### Instalación en macOS

Desde **Terminal** usando [Homebrew](https://brew.sh/):

```bash
# 1. Instalar Homebrew (si no lo tienes)
/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"

# 2. Git, Python >= 3.11, uv y coreutils (provee gtimeout para SCAN_TIMEOUT)
brew install git python@3.12 uv coreutils

# 3. Docker Desktop (o OrbStack / Colima como alternativa compatible con Docker CLI)
brew install --cask docker

# 4. (Opcional) Visual Studio Code
brew install --cask visual-studio-code
```

Abre **Docker Desktop** desde Aplicaciones para iniciar el daemon antes de lanzar un escaneo.

### Verificación rápida

Comprueba que todo esté listo en tu terminal antes de continuar:

```bash
git --version
python3 --version   # o `python --version` en Windows (debe ser >= 3.11)
uv --version
docker info         # Debe responder sin error (daemon activo)
```

---

## Guía Paso a Paso para Pruebas Manuales

> **Recomendación en Windows**: Abre **Windows Terminal** o la **terminal integrada de VS Code** (evita `mintty` de Git Bash para la TUI interactiva, ya que Textual aprovecha mejor el motor de Windows Terminal / VS Code).

### 1. Instalar dependencias del entorno virtual y correr los tests

Desde PowerShell o Bash en la raíz del proyecto:

```powershell
# Crear entorno local en ./dashboard/.venv e instalar dependencias + pytest
uv sync --project ./dashboard --extra dev

# Ejecutar la suite automatizada de pruebas (sin tocar Docker ni tus repos)
uv run --project ./dashboard pytest ./dashboard -v
```

*(Opcional)* Si quieres dejar el comando `secdash` disponible globalmente en tu usuario en modo editable:

```powershell
uv tool install --editable ./dashboard
```

### 2. Inicializar `~/.secdash/config` y `~/.secdash/scanignore`

```powershell
uv run --project ./dashboard secdash init
```

Edita `C:\Users\<tu-usuario>\.secdash\config` para confirmar que `SCAN_ROOTS` apunte a la carpeta donde tienes tus repositorios Git.

### 3. Probar detección de repositorios (`--dry-run`, sin ejecutar contenedores)

Desde **Git Bash** (o invocando Git Bash desde PowerShell):

```powershell
& "C:\Program Files\Git\bin\bash.exe" bin/run-all.sh --dry-run
```

Verás la tabla `ACCIÓN | REPO_ID | REL_PATH | HOST_PATH` indicando qué repositorios se escanearán (`SCAN`) y cuáles se omiten por `scanignore` (`SKIP`).

### 4. Ejecutar un primer escaneo controlado sobre un solo repositorio

Asegúrate de tener **Docker Desktop** abierto (o deja que `run-all.sh` lo inicie) y prueba primero con un repositorio puntual usando `--only`:

```powershell
& "C:\Program Files\Git\bin\bash.exe" bin/run-all.sh --only "C:/ruta/a/un/repo-git" --no-notify
```

Esto generará:
- `<repo>/analysis/<rama>_<timestamp>/summary.json` y los `.md` habituales.
- `~/.secdash/runs/<run_id>/run.tsv` e `index.json`.

#### Selección de herramientas (`--tools` / `--all-tools`)

Por defecto se ejecutan todas las herramientas aplicables (`all`). Puedes limitar el escaneo a un subconjunto concreto con `--tools` (o con la variable de entorno `SECURITY_SCAN_TOOLS`):

```powershell
# Solo gitleaks y trivy en un repositorio puntual
& "C:\Program Files\Git\bin\bash.exe" bin/run-all.sh --only "C:/ruta/a/un/repo-git" --tools gitleaks,trivy --no-notify

# Forzar todas las herramientas explícitamente
& "C:\Program Files\Git\bin\bash.exe" bin/security-scan.sh --all-tools
```

IDs válidos: `trivy`, `gitleaks`, `semgrep`, `npm-audit`, `composer-audit`, `osv-scanner`, `hadolint`.

En la **TUI**, al pulsar **`r`** (tanto en la vista principal como en el explorador de directorios) se abre el modal **Opciones de Escaneo**, donde el modo por defecto es *Escaneo completo (todas las herramientas)* y puedes cambiar a *Seleccionar herramientas específicas* (la última selección se recuerda durante la sesión). Además, los escaneos con un subconjunto de herramientas **no** marcan como corregidos (`fixed`) los hallazgos de las herramientas omitidas.

### 5. Consultar el estado rápido y abrir el Dashboard TUI

```powershell
# Vista rápida en consola (o añade --json / --check-tools)
uv run --project ./dashboard secdash status

# Verificar si todas las imágenes Docker, escáneres y dependencias están en su última versión
# (añade --pull para actualizar automáticamente contenedores desactualizados)
uv run --project ./dashboard secdash tools

# Abrir el Dashboard interactivo TUI (comprueba actualizaciones en segundo plano en la barra de estado)
uv run --project ./dashboard secdash
```

*(Opcional)* Para abrir exactamente el mismo dashboard en tu navegador web:

```powershell
uv sync --project ./dashboard --extra web
uv run --project ./dashboard secdash web --port 8080
```

### 6. Revisar e instalar la tarea programada diaria

Primero inspecciona qué registrará en el Programador de Tareas sin instalar nada:

```powershell
& "C:\Program Files\Git\bin\bash.exe" bin/install-schedule.sh --time 09:00 --dry-run
```

Cuando quieras dejarla activa diariamente:

```powershell
& "C:\Program Files\Git\bin\bash.exe" bin/install-schedule.sh --time 09:00
```

*(Para eliminarla en cualquier momento: `& "C:\Program Files\Git\bin\bash.exe" bin/install-schedule.sh --uninstall`).*

---

## Explorador de Directorios y Escaneo desde la TUI (`d`)

Puedes elegir cualquier carpeta de tu disco directamente desde la TUI (incluso si todavía no hiciste ninguna ejecución por consola), ver qué repositorios Git contiene, saber cuáles ya fueron analizados y lanzar escaneos en vivo desde esa misma lista:

1. Abre la TUI (`uv run --project ./dashboard secdash`) y pulsa la tecla **`d`** (**Directorios**).
2. **Elige el directorio a inspeccionar** de cualquiera de estas formas:
   - Navegando por el árbol de subcarpetas del panel izquierdo y pulsando `Enter`.
   - Pulsando **`l`** para escribir o pegar cualquier ruta en la barra superior y presionando `Enter` (o el botón **Explorar**).
   - Pulsando **`u`** (o **↑ Nivel sup.**) para subir a la carpeta padre, o desplegando **Raíces rápidas** (`SCAN_ROOTS`).
3. **Revisa el estado de cada repositorio** en la tabla derecha:
   - `✔ Analizado`: Ya está indexado en `~/.secdash` (muestra rama, conteo/severidad de hallazgos y fecha del último escaneo).
   - `✔ Analizado (local)`: Tiene un `<repo>/analysis/<rama>_<ts>/summary.json` previo en disco aún no indexado en `~/.secdash`.
   - `○ No analizado`: Repositorio Git detectado que nunca ha sido escaneado.
   - `✖ Falló` / `⏱ Timeout`: El último intento de escaneo registró error o superó `SCAN_TIMEOUT`.
   - `⊘ Ignorado`: Coincide con un patrón de `~/.secdash/scanignore`.
4. **Lanza escaneos desde la lista**:
   - Pulsa **`Espacio`** sobre uno o varios repositorios para marcarlos (`[✓]`) y luego **`r`** para escanear el lote en vivo (si no marcas ninguno, **`r`** escanea el repositorio bajo el cursor).
   - Pulsa **`p`** para escanear únicamente todos los repositorios **no analizados** del directorio actual.
   - Pulsa **`a`** para escanear **todos** los repositorios activos (no ignorados) del directorio actual.
   - Pulsa **`Enter`** sobre un repositorio `✔ Analizado` para saltar directo a sus hallazgos en el dashboard principal (o sobre uno pendiente para iniciar su escaneo).

---

## Auditoría de dependencias Node.js y PHP (multi-carpeta)

`security-scan.sh` descubre **todos** los `package.json` y `composer.json` del repositorio (raíz y subcarpetas, incluidas `test/`, `tests/`, `fixtures/` y `examples/`, que **no** se excluyen porque pueden esconder secretos o dependencias vulnerables). Solo se podan carpetas de dependencias o generadas: `.git`, `node_modules`, `vendor`, `.venv`/`venv`, `site-packages`, `__pycache__`, `.tox` y `analysis`.

| Herramienta | Detecta | Requiere | Comando (en Docker, repo montado de solo lectura) |
|---|---|---|---|
| `npm audit` | `package.json` | `package-lock.json` o `npm-shrinkwrap.json` | `npm audit --json` |
| `composer audit` | `composer.json` | `composer.lock` | `composer audit --locked --format=json` |

Cada carpeta se clasifica así (nunca se ejecuta `install` ni `update`):

- **audit**: tiene su propio lockfile y se audita en su propio contenedor (`raw/npm-audit/<n>_<carpeta>.json`, `raw/composer-audit/...`).
- **covered**: no tiene lockfile, pero una carpeta ancestro con el mismo manifiesto sí (workspaces / monorepos); no es un error.
- **skipped**: no hay lockfile en ningún ancestro (o se superó `MAX_AUDIT_DIRS`).

`npm-audit.md` y `composer-audit.md` incluyen una tabla "Projects" con el estado de cada carpeta y una sección por proyecto. En `composer-audit.md` los paquetes abandonados se listan solo como información. OSV-Scanner también analiza `composer.lock`, y los hallazgos de Trivy, OSV-Scanner, `composer audit` y `npm audit` se fusionan por `archivo|paquete` (IDs CVE, GHSA y `PKSA-…` de Packagist).

Variables (`~/.secdash/config` o entorno): `COMPOSER_IMAGE` (por defecto `composer:latest`) y `MAX_AUDIT_DIRS` (por defecto `50`, tope de proyectos auditados por herramienta y repositorio).

> Si Composer no informa la severidad de un advisory, se muestra como `INFO` y se eleva cuando Trivy u OSV-Scanner reportan el mismo CVE.

---

## Atajos de Teclado en la TUI

| Tecla | Acción |
| :--- | :--- |
| `↑` / `↓` / `Tab` | Navegar entre repositorios, hallazgos y pestañas |
| `d` | Abrir **Explorador de Directorios** (ver repos analizados/pendientes y lanzar escaneos) |
| `/` | Mostrar barra de búsqueda instantánea (`Esc` limpia y oculta) |
| `n` | Alternar vista **Solo hallazgos nuevos** respecto al escaneo anterior |
| `h` | Mostrar u ocultar hallazgos clasificados en **Triage** |
| `g` | Abrir **Vista Global por regla** transversal a todos tus repositorios |
| `o` | Abrir archivo y línea exacta en **VS Code** (`code -g archivo:línea`) |
| `c` | Copiar `archivo:línea` (o `git show <commit>:<archivo>` si fue borrado) |
| `f` | Abrir ventana de **Triage** (`false_positive` / `accepted` / quitar + nota) |
| `r` | **Re-escanear en vivo** el repositorio seleccionado mostrando logs en tiempo real |
| `u` | Abrir panel de **Herramientas y Contenedores** (ver versiones instaladas vs últimas y ejecutar `docker pull`) |
| `t` | Alternar **tema visual** en caliente (`secops-neon` / `tokyo-night-sec` / `phosphor-amber`) |
| `R` | Recargar datos manualmente desde `~/.secdash` |
| `?` | Abrir guía rápida de ayuda |
| `q` | Salir |

### Atajos dentro del Explorador de Directorios (`d`)

| Tecla | Acción |
| :--- | :--- |
| `Espacio` | Marcar / desmarcar repositorios (`[✓]`) para escaneo en lote |
| `r` | Escanear los repositorios marcados (o el repositorio actual si no hay marcas) |
| `p` | Escanear todos los repositorios **pendientes / no analizados** del directorio |
| `a` | Escanear **todos** los repositorios activos del directorio |
| `Enter` | Ir al repositorio en el dashboard (si ya fue analizado) o lanzar su escaneo |
| `u` | Subir al directorio padre |
| `l` | Enfocar el campo de texto para escribir o pegar una ruta manualmente |
| `Esc` / `q` | Cerrar el explorador y volver al dashboard actualizado |

### Sintaxis de Filtros (`/`)

Todas las condiciones se combinan con **AND**:
- `sev:high` · `sev:>=medium` · `sev:crit,high`
- `tool:semgrep` · `tool:gitleaks,trivy` · `tool:osv` · `tool:hadolint` · `tool:npm` · `tool:composer`
- `scope:history` · `scope:worktree`
- `file:src/auth` · `rule:cve-2026` · `rule:ghsa-`
- `is:new` · `is:fp` · `is:accepted`
- Cualquier término libre busca en regla, alias CVE/GHSA, ruta de archivo, nombre de paquete y descripción.

---

## Códigos de Salida de `bin/run-all.sh`

- `0`: Todos los repositorios escaneados finalizaron correctamente (tengan o no hallazgos).
- `1`: Al menos un repositorio falló, quedó parcial o alcanzó `SCAN_TIMEOUT`.
- `2`: Falta un prerrequisito (`git`, `docker`, `find`) o error de configuración.
- `3`: Ejecución bloqueada porque ya hay otro escaneo activo (`~/.secdash/run.lock`).
