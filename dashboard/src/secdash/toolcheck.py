"""Verificación de versiones y actualizaciones de herramientas, contenedores Docker y paquetes Python."""

from __future__ import annotations

import concurrent.futures
import importlib.metadata
import io
import json
import os
import platform
import re
import shutil
import ssl
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from secdash.config import DEFAULT_DOCKER_IMAGES, SecDashConfig, load_config
from secdash.store import write_json_atomic

ToolKind = Literal["docker", "python", "host"]
ToolCheckStatus = Literal[
    "up_to_date",
    "update_available",
    "upstream_ahead",
    "not_pulled",
    "missing",
    "offline",
    "docker_unavailable",
]

_OCI_ACCEPT = ", ".join(
    [
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    ]
)

_USER_AGENT = "SecDash-ToolChecker/0.1"
_SEMVER_RE = re.compile(r"v?(\d+)\.(\d+)(?:\.(\d+))?")


@dataclass(frozen=True, slots=True)
class DockerToolSpec:
    """Especificación de una herramienta que corre en contenedor Docker dentro de SecDash."""

    id: str
    label: str
    role: str
    default_image: str
    github_repo: str | None
    version_cmd: tuple[str, ...]
    env_version_key: str | None = None


DOCKER_TOOL_SPECS: tuple[DockerToolSpec, ...] = (
    DockerToolSpec(
        id="trivy",
        label="Trivy",
        role="CVEs en lockfiles + IaC",
        default_image=DEFAULT_DOCKER_IMAGES["trivy"],
        github_repo="aquasecurity/trivy",
        version_cmd=("--version",),
    ),
    DockerToolSpec(
        id="gitleaks",
        label="Gitleaks",
        role="Secretos en árbol e historial Git",
        default_image=DEFAULT_DOCKER_IMAGES["gitleaks"],
        github_repo="gitleaks/gitleaks",
        version_cmd=("version",),
    ),
    DockerToolSpec(
        id="semgrep",
        label="Semgrep",
        role="Análisis estático SAST",
        default_image=DEFAULT_DOCKER_IMAGES["semgrep"],
        github_repo="semgrep/semgrep",
        version_cmd=("semgrep", "--version"),
    ),
    DockerToolSpec(
        id="osv-scanner",
        label="OSV-Scanner",
        role="Vulnerabilidades vía osv.dev",
        default_image=DEFAULT_DOCKER_IMAGES["osv-scanner"],
        github_repo="google/osv-scanner",
        version_cmd=("--version",),
    ),
    DockerToolSpec(
        id="hadolint",
        label="Hadolint",
        role="Linter de seguridad Dockerfile",
        default_image=DEFAULT_DOCKER_IMAGES["hadolint"],
        github_repo="hadolint/hadolint",
        version_cmd=("hadolint", "--version"),
    ),
    DockerToolSpec(
        id="node",
        label="Node.js / npm",
        role="npm audit + generador de reportes",
        default_image=DEFAULT_DOCKER_IMAGES["node"],
        github_repo=None,
        version_cmd=("sh", "-c", 'printf "%s (npm %s)" "$(node -v)" "$(npm -v)"'),
        env_version_key="NODE_VERSION",
    ),
    DockerToolSpec(
        id="composer",
        label="Composer",
        role="composer audit (PHP / Packagist)",
        default_image=DEFAULT_DOCKER_IMAGES["composer"],
        github_repo="composer/composer",
        version_cmd=("composer", "--version"),
        env_version_key="COMPOSER_VERSION",
    ),
)

PYTHON_PACKAGE_SPECS: tuple[tuple[str, str, str, bool], ...] = (
    ("textual", "Textual", "Framework TUI del dashboard", True),
    ("rich", "Rich", "Renderizado y tablas en terminal", True),
    ("textual-serve", "textual-serve", "Servidor web opcional (`secdash web`)", False),
)


@dataclass(slots=True)
class ToolVersionItem:
    """Resultado de comprobación individual para un contenedor, paquete Python o binario local."""

    id: str
    label: str
    kind: ToolKind
    role: str
    target: str  # ej. 'aquasec/trivy:latest', 'pypi:textual' o 'host'
    status: ToolCheckStatus
    local_version: str = "—"
    latest_version: str = "—"
    local_digest: str = ""
    remote_digest: str = ""
    detail: str = ""

    @property
    def needs_pull(self) -> bool:
        return self.kind == "docker" and self.status in ("update_available", "not_pulled")

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "label": self.label,
            "kind": self.kind,
            "role": self.role,
            "target": self.target,
            "status": self.status,
            "local_version": self.local_version,
            "latest_version": self.latest_version,
            "local_digest": self.local_digest,
            "remote_digest": self.remote_digest,
            "detail": self.detail,
            "needs_pull": self.needs_pull,
        }


@dataclass(slots=True)
class ToolCheckReport:
    """Informe completo del estado de actualización de todas las herramientas de SecDash."""

    checked_at_iso: str
    docker_available: bool
    docker_daemon_running: bool
    items: list[ToolVersionItem] = field(default_factory=list)

    @property
    def docker_items(self) -> list[ToolVersionItem]:
        return [it for it in self.items if it.kind == "docker"]

    @property
    def python_items(self) -> list[ToolVersionItem]:
        return [it for it in self.items if it.kind == "python"]

    @property
    def host_items(self) -> list[ToolVersionItem]:
        return [it for it in self.items if it.kind == "host"]

    @property
    def outdated_docker(self) -> list[ToolVersionItem]:
        return [it for it in self.docker_items if it.status == "update_available"]

    @property
    def missing_docker(self) -> list[ToolVersionItem]:
        return [it for it in self.docker_items if it.status == "not_pulled"]

    @property
    def upstream_ahead_docker(self) -> list[ToolVersionItem]:
        return [it for it in self.docker_items if it.status == "upstream_ahead"]

    @property
    def outdated_python(self) -> list[ToolVersionItem]:
        return [it for it in self.python_items if it.status == "update_available"]

    @property
    def pullable_images(self) -> list[str]:
        seen: list[str] = []
        for it in self.docker_items:
            if it.needs_pull and it.target not in seen:
                seen.append(it.target)
        return seen

    @property
    def all_up_to_date(self) -> bool:
        return (
            self.docker_daemon_running
            and not self.outdated_docker
            and not self.missing_docker
            and not self.outdated_python
            and all(it.status in ("up_to_date", "upstream_ahead") for it in self.docker_items)
        )

    def summary_headline(self) -> tuple[str, Literal["ok", "warn", "info"]]:
        """Construye un resumen compacto de una línea y su tono visual ('ok', 'warn', 'info')."""
        if not self.docker_available:
            return ("⚠ Docker no está instalado — no se pudieron verificar los contenedores", "warn")
        if not self.docker_daemon_running:
            return ("⚠ Docker daemon inactivo — inicia Docker para verificar imágenes de escáneres", "warn")

        issues: list[str] = []
        if self.outdated_docker:
            names = ", ".join(it.label for it in self.outdated_docker[:3])
            extra = f" +{len(self.outdated_docker) - 3}" if len(self.outdated_docker) > 3 else ""
            issues.append(f"{len(self.outdated_docker)} imagen(es) con actualización ({names}{extra})")
        if self.missing_docker:
            issues.append(f"{len(self.missing_docker)} imagen(es) pendiente(s) de descarga")
        if self.outdated_python:
            names = ", ".join(it.label for it in self.outdated_python)
            issues.append(f"{len(self.outdated_python)} paquete(s) Python ({names})")

        if issues:
            return ("⬆ Actualizaciones disponibles: " + " · ".join(issues), "warn")

        offline_cnt = sum(1 for it in self.docker_items if it.status == "offline")
        if offline_cnt > 0:
            return (
                f"ℹ Imágenes locales presentes ({len(self.docker_items) - offline_cnt}/{len(self.docker_items)} verificadas online; sin red para {offline_cnt})",
                "info",
            )

        if self.upstream_ahead_docker:
            ahead = self.upstream_ahead_docker[0]
            more = f" +{len(self.upstream_ahead_docker) - 1}" if len(self.upstream_ahead_docker) > 1 else ""
            return (
                f"✔ Contenedores en su último tag ({len(self.docker_items)}/{len(self.docker_items)}) · "
                f"ℹ {ahead.label} {ahead.latest_version} publicado upstream (pendiente en tag){more}",
                "ok",
            )

        return (
            f"✔ Herramientas al día ({len(self.docker_items)}/{len(self.docker_items)} contenedores Docker y dependencias Python en última versión)",
            "ok",
        )

    def to_dict(self) -> dict[str, Any]:
        headline, tone = self.summary_headline()
        return {
            "checked_at_iso": self.checked_at_iso,
            "docker_available": self.docker_available,
            "docker_daemon_running": self.docker_daemon_running,
            "all_up_to_date": self.all_up_to_date,
            "headline": headline,
            "tone": tone,
            "counts": {
                "docker_total": len(self.docker_items),
                "docker_outdated": len(self.outdated_docker),
                "docker_not_pulled": len(self.missing_docker),
                "docker_upstream_ahead": len(self.upstream_ahead_docker),
                "python_outdated": len(self.outdated_python),
            },
            "items": [it.to_dict() for it in self.items],
        }


def parse_semver_tuple(raw: str) -> tuple[int, int, int] | None:
    """Extrae `(major, minor, patch)` del primer patrón semver presente en `raw`."""
    if not raw or raw == "—":
        return None
    # Descartar sufijos pre-release explícitos como -rc1 / -alpha / -canary
    cleaned = raw.strip()
    match = _SEMVER_RE.search(cleaned)
    if not match:
        return None
    after = cleaned[match.end() :]
    if after.startswith(("-alpha", "-beta", "-rc", "-dev", "-canary", "a", "b", "rc")):
        return None
    major = int(match.group(1))
    minor = int(match.group(2))
    patch = int(match.group(3) or 0)
    return (major, minor, patch)


def normalize_version_str(raw: str) -> str:
    """Extrae una versión limpia (ej. '0.77.0') a partir de la salida de `--version`."""
    if not raw:
        return "—"
    match = _SEMVER_RE.search(raw)
    if not match:
        first_line = raw.strip().splitlines()[0].strip()
        return first_line[:32] if first_line else "—"
    if match.group(3) is not None:
        return f"{match.group(1)}.{match.group(2)}.{match.group(3)}"
    return f"{match.group(1)}.{match.group(2)}"


def is_remote_version_newer(local_ver: str, remote_ver: str) -> bool:
    """Devuelve True si `remote_ver` tiene un semver estrictamente mayor que `local_ver`."""
    lv = parse_semver_tuple(local_ver)
    rv = parse_semver_tuple(remote_ver)
    if lv is None or rv is None:
        return False
    return rv > lv


def parse_docker_image_ref(image_ref: str) -> tuple[str, str, str]:
    """Descompone una referencia Docker en `(registry, repository, tag)`.

    Ejemplos:
      - `aquasec/trivy:latest` -> `('docker.io', 'aquasec/trivy', 'latest')`
      - `node:alpine` -> `('docker.io', 'library/node', 'alpine')`
      - `ghcr.io/google/osv-scanner:latest` -> `('ghcr.io', 'google/osv-scanner', 'latest')`
    """
    ref_clean = image_ref.strip().split("@", 1)[0]
    if "/" in ref_clean:
        first_part, remainder = ref_clean.split("/", 1)
        if "." in first_part or ":" in first_part or first_part == "localhost":
            registry, rest = first_part, remainder
        else:
            registry, rest = "docker.io", ref_clean
    else:
        registry, rest = "docker.io", ref_clean

    last_segment = rest.rsplit("/", 1)[-1]
    if ":" in last_segment:
        repo, tag = rest.rsplit(":", 1)
    else:
        repo, tag = rest, "latest"

    if registry == "docker.io" and "/" not in repo:
        repo = f"library/{repo}"
    return registry, repo, tag


def short_digest(digest: str) -> str:
    """Acorta `sha256:abcdef123456...` a `sha256:abcdef123456` para mostrar en UI."""
    if not digest:
        return "—"
    clean = digest.split("@")[-1]
    if clean.startswith("sha256:") and len(clean) > 19:
        return clean[:19]
    return clean[:19]


def _https_request(
    host: str,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    timeout: float = 5.0,
) -> tuple[int, dict[str, str], bytes]:
    """Realiza una petición HTTPS usando un OpenerDirector restringido exclusivamente a HTTPS."""
    ctx = ssl.create_default_context()
    req_headers = {"User-Agent": _USER_AGENT}
    if headers:
        req_headers.update(headers)

    url = f"https://{host}{path}"
    req = urllib.request.Request(url, method=method, headers=req_headers)
    opener = urllib.request.OpenerDirector()
    opener.add_handler(urllib.request.HTTPSHandler(context=ctx))
    opener.add_handler(urllib.request.HTTPDefaultErrorHandler())
    try:
        with opener.open(req, timeout=timeout) as resp:
            body = resp.read()
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            return int(resp.status), resp_headers, body
    except urllib.error.HTTPError as err:
        body = err.read()
        resp_headers = {k.lower(): v for k, v in err.headers.items()}
        return int(err.code), resp_headers, body


def fetch_remote_oci_digests(image_ref: str, *, timeout: float = 5.0) -> tuple[str | None, set[str]]:
    """Obtiene `(primary_digest, all_valid_digests)` del registro OCI remoto sin hacer `docker pull`.

    Usa `HEAD` sobre el manifiesto v2/OCI para no consumir cuota de descargas en Docker Hub.
    Si se necesita validar manifiestos hijos multi-arquitectura, puede consultar el índice JSON.
    """
    registry, repo, tag = parse_docker_image_ref(image_ref)
    q_repo = urllib.parse.quote(repo, safe="/")
    q_tag = urllib.parse.quote(tag, safe="")

    token: str | None = None
    if registry == "docker.io":
        st, _, raw = _https_request(
            "auth.docker.io",
            "GET",
            f"/token?service=registry.docker.io&scope=repository:{q_repo}:pull",
            timeout=timeout,
        )
        if st != 200:
            return None, set()
        tok_payload = json.loads(raw.decode("utf-8", errors="replace"))
        token = str(tok_payload.get("token") or tok_payload.get("access_token") or "")
        reg_host = "registry-1.docker.io"
    elif registry == "ghcr.io":
        st, _, raw = _https_request(
            "ghcr.io",
            "GET",
            f"/token?service=ghcr.io&scope=repository:{q_repo}:pull",
            timeout=timeout,
        )
        if st != 200:
            return None, set()
        tok_payload = json.loads(raw.decode("utf-8", errors="replace"))
        token = str(tok_payload.get("token") or "")
        reg_host = "ghcr.io"
    else:
        reg_host = registry

    headers = {"Accept": _OCI_ACCEPT}
    if token:
        headers["Authorization"] = f"Bearer {token}"

    manifest_path = f"/v2/{q_repo}/manifests/{q_tag}"
    st, resp_headers, _ = _https_request(reg_host, "HEAD", manifest_path, headers=headers, timeout=timeout)
    if st != 200:
        return None, set()

    primary = (resp_headers.get("docker-content-digest") or "").strip()
    valid: set[str] = {primary} if primary else set()
    return (primary or None), valid


def fetch_remote_child_digests(image_ref: str, *, timeout: float = 5.0) -> set[str]:
    """Obtiene los digests de plataforma hijos de un índice multi-arch cuando el digest raíz difiere."""
    registry, repo, tag = parse_docker_image_ref(image_ref)
    q_repo = urllib.parse.quote(repo, safe="/")
    q_tag = urllib.parse.quote(tag, safe="")

    token: str | None = None
    if registry == "docker.io":
        st, _, raw = _https_request(
            "auth.docker.io",
            "GET",
            f"/token?service=registry.docker.io&scope=repository:{q_repo}:pull",
            timeout=timeout,
        )
        if st != 200:
            return set()
        token = str(json.loads(raw.decode("utf-8", errors="replace")).get("token") or "")
        reg_host = "registry-1.docker.io"
    elif registry == "ghcr.io":
        st, _, raw = _https_request(
            "ghcr.io",
            "GET",
            f"/token?service=ghcr.io&scope=repository:{q_repo}:pull",
            timeout=timeout,
        )
        if st != 200:
            return set()
        token = str(json.loads(raw.decode("utf-8", errors="replace")).get("token") or "")
        reg_host = "ghcr.io"
    else:
        reg_host = registry

    headers = {"Accept": _OCI_ACCEPT}
    if token:
        headers["Authorization"] = f"Bearer {token}"

    st, resp_headers, body = _https_request(
        reg_host,
        "GET",
        f"/v2/{q_repo}/manifests/{q_tag}",
        headers=headers,
        timeout=timeout,
    )
    if st != 200:
        return set()

    digests: set[str] = set()
    hdr_digest = (resp_headers.get("docker-content-digest") or "").strip()
    if hdr_digest:
        digests.add(hdr_digest)
    try:
        parsed = json.loads(body.decode("utf-8", errors="replace"))
        if isinstance(parsed, dict):
            for entry in parsed.get("manifests") or []:
                if isinstance(entry, dict) and entry.get("digest"):
                    digests.add(str(entry["digest"]))
    except json.JSONDecodeError:
        pass
    return digests


def fetch_github_latest_release(github_repo: str, *, timeout: float = 5.0) -> str | None:
    """Consulta la última versión publicada en GitHub Releases (`owner/repo`)."""
    safe_repo = "/".join(urllib.parse.quote(part, safe="") for part in github_repo.split("/", 1))
    st, _, body = _https_request(
        "api.github.com",
        "GET",
        f"/repos/{safe_repo}/releases/latest",
        headers={"Accept": "application/vnd.github+json"},
        timeout=timeout,
    )
    if st != 200:
        return None
    data = json.loads(body.decode("utf-8", errors="replace"))
    tag = str(data.get("tag_name") or "").strip()
    return normalize_version_str(tag) if tag else None


def fetch_pypi_latest_version(package_name: str, *, timeout: float = 5.0) -> str | None:
    """Consulta la última versión estable de un paquete en PyPI."""
    safe_pkg = urllib.parse.quote(package_name.strip(), safe="")
    st, _, body = _https_request("pypi.org", "GET", f"/pypi/{safe_pkg}/json", timeout=timeout)
    if st != 200:
        return None
    data = json.loads(body.decode("utf-8", errors="replace"))
    info = data.get("info") if isinstance(data, dict) else None
    ver = str(info.get("version") or "").strip() if isinstance(info, dict) else ""
    return ver or None


def _run_quiet_cmd(argv: Sequence[str], *, timeout: float = 8.0) -> tuple[int, str]:
    popen_kwargs: dict[str, Any] = {}
    if os.name == "nt":
        popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.run(
            list(argv),
            capture_output=True,
            timeout=timeout,
            check=False,
            **popen_kwargs,
        )
    except (OSError, subprocess.TimeoutExpired):
        return 1, ""
    out = (proc.stdout + proc.stderr).decode("utf-8", errors="replace").strip()
    return proc.returncode, out


def _load_version_cache(home: Path) -> dict[str, str]:
    cache_path = home / "tool-versions-cache.json"
    if not cache_path.is_file():
        return {}
    try:
        data = json.loads(cache_path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("by_digest"), dict):
            return {str(k): str(v) for k, v in data["by_digest"].items()}
    except (OSError, json.JSONDecodeError):
        pass
    return {}


def _save_version_cache(home: Path, mapping: dict[str, str]) -> None:
    try:
        write_json_atomic(home / "tool-versions-cache.json", {"by_digest": mapping})
    except OSError:
        pass


def save_last_tool_report(home: Path, report: ToolCheckReport) -> None:
    """Persiste el último informe de herramientas en `~/.secdash/tool-check-last.json`."""
    try:
        write_json_atomic(home / "tool-check-last.json", report.to_dict())
    except OSError:
        pass


def load_last_tool_report(home: Path) -> dict[str, Any] | None:
    """Lee `~/.secdash/tool-check-last.json` si existe para vistas rápidas como `secdash status`."""
    path = home / "tool-check-last.json"
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, json.JSONDecodeError):
        return None


@dataclass(slots=True)
class _LocalImageMetadata:
    present: bool
    image_id: str = ""
    digests: set[str] = field(default_factory=set)
    primary_digest: str = ""
    detected_version: str = ""


def _inspect_local_docker_image(image_ref: str, spec: DockerToolSpec) -> _LocalImageMetadata:
    rc, out = _run_quiet_cmd(["docker", "image", "inspect", image_ref], timeout=6.0)
    if rc != 0 or not out:
        return _LocalImageMetadata(present=False)
    try:
        parsed = json.loads(out)
    except json.JSONDecodeError:
        return _LocalImageMetadata(present=False)
    if not isinstance(parsed, list) or not parsed or not isinstance(parsed[0], dict):
        return _LocalImageMetadata(present=False)

    info = parsed[0]
    image_id = str(info.get("Id") or "")
    digests: set[str] = set()
    primary_digest = ""
    for rd in info.get("RepoDigests") or []:
        rd_str = str(rd)
        digest_part = rd_str.split("@", 1)[1] if "@" in rd_str else rd_str
        if digest_part.startswith("sha256:"):
            digests.add(digest_part)
            if not primary_digest:
                primary_digest = digest_part
    if not primary_digest and image_id.startswith("sha256:"):
        primary_digest = image_id

    config_block = info.get("Config") if isinstance(info.get("Config"), dict) else {}
    labels = config_block.get("Labels") if isinstance(config_block.get("Labels"), dict) else {}
    env_list = config_block.get("Env") if isinstance(config_block.get("Env"), list) else []

    detected = ""
    oci_ver = str(labels.get("org.opencontainers.image.version") or "").strip()
    if oci_ver:
        detected = normalize_version_str(oci_ver)
    elif spec.env_version_key:
        prefix = f"{spec.env_version_key}="
        for entry in env_list:
            e_str = str(entry)
            if e_str.startswith(prefix):
                detected = normalize_version_str(e_str[len(prefix) :])
                break

    return _LocalImageMetadata(
        present=True,
        image_id=image_id,
        digests=digests,
        primary_digest=primary_digest,
        detected_version=detected,
    )


def _probe_container_version(image_ref: str, spec: DockerToolSpec) -> str:
    rc, out = _run_quiet_cmd(["docker", "run", "--rm", image_ref, *spec.version_cmd], timeout=12.0)
    if rc != 0 or not out:
        return ""
    if spec.id == "node":
        first = out.splitlines()[0].strip()
        return first[:36] if first else ""
    return normalize_version_str(out)


def check_all_tools(
    config: SecDashConfig | None = None,
    *,
    on_progress: Callable[[int, int, str], None] | None = None,
    probe_containers: bool = True,
    network_timeout: float = 5.0,
) -> ToolCheckReport:
    """Comprueba las versiones locales y remotas de contenedores Docker, paquetes Python y entorno host."""
    cfg = config if config is not None else load_config()
    now_iso = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")

    docker_bin = shutil.which("docker")
    docker_available = docker_bin is not None
    docker_daemon_running = False
    docker_ver = "—"
    if docker_available:
        rc_v, out_v = _run_quiet_cmd(["docker", "--version"], timeout=4.0)
        if rc_v == 0 and out_v:
            docker_ver = normalize_version_str(out_v)
        rc_info, _ = _run_quiet_cmd(["docker", "info"], timeout=5.0)
        docker_daemon_running = rc_info == 0

    active_py_specs: list[tuple[str, str, str, str]] = []
    for pkg_name, label, role, required in PYTHON_PACKAGE_SPECS:
        try:
            installed_ver = importlib.metadata.version(pkg_name)
        except importlib.metadata.PackageNotFoundError:
            if required:
                active_py_specs.append((pkg_name, label, role, ""))
            continue
        active_py_specs.append((pkg_name, label, role, installed_ver))

    total_steps = len(DOCKER_TOOL_SPECS) + len(active_py_specs) + 1
    completed = 0

    def _step(label: str) -> None:
        nonlocal completed
        completed += 1
        if on_progress is not None:
            on_progress(min(completed, total_steps), total_steps, label)

    digest_ver_cache = _load_version_cache(cfg.home)
    cache_dirty = False

    # 1) Inspección local rápida de imágenes Docker
    local_meta_by_id: dict[str, _LocalImageMetadata] = {}
    if docker_daemon_running:
        for spec in DOCKER_TOOL_SPECS:
            image_ref = cfg.docker_images.get(spec.id, spec.default_image)
            meta = _inspect_local_docker_image(image_ref, spec)
            if meta.present and (not meta.detected_version or spec.id == "node"):
                cache_key = f"{spec.id}:{meta.primary_digest or meta.image_id}"
                cached_v = digest_ver_cache.get(cache_key, "")
                if cached_v:
                    meta.detected_version = cached_v
                elif probe_containers:
                    probed = _probe_container_version(image_ref, spec)
                    if probed:
                        meta.detected_version = probed
                        digest_ver_cache[cache_key] = probed
                        cache_dirty = True
            local_meta_by_id[spec.id] = meta

    if cache_dirty:
        _save_version_cache(cfg.home, digest_ver_cache)

    # 2) Consultas remotas en paralelo (OCI Registry v2 + GitHub Releases + PyPI)
    def _check_docker_remote(spec: DockerToolSpec) -> tuple[str | None, set[str], str | None]:
        image_ref = cfg.docker_images.get(spec.id, spec.default_image)
        remote_primary: str | None = None
        remote_set: set[str] = set()
        upstream_ver: str | None = None
        try:
            remote_primary, remote_set = fetch_remote_oci_digests(image_ref, timeout=network_timeout)
        except Exception:
            remote_primary, remote_set = None, set()

        meta = local_meta_by_id.get(spec.id)
        if (
            remote_primary
            and meta is not None
            and meta.present
            and meta.digests
            and not (meta.digests & remote_set)
        ):
            try:
                remote_set |= fetch_remote_child_digests(image_ref, timeout=network_timeout)
            except Exception:
                pass

        if spec.github_repo:
            try:
                upstream_ver = fetch_github_latest_release(spec.github_repo, timeout=network_timeout)
            except Exception:
                upstream_ver = None
        return remote_primary, remote_set, upstream_ver

    def _check_pypi_remote(pkg_name: str) -> str | None:
        try:
            return fetch_pypi_latest_version(pkg_name, timeout=network_timeout)
        except Exception:
            return None

    docker_futures: dict[str, concurrent.futures.Future[tuple[str | None, set[str], str | None]]] = {}
    pypi_futures: dict[str, concurrent.futures.Future[str | None]] = {}

    items: list[ToolVersionItem] = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        for spec in DOCKER_TOOL_SPECS:
            docker_futures[spec.id] = pool.submit(_check_docker_remote, spec)
        for pkg_name, _, _, _ in active_py_specs:
            pypi_futures[pkg_name] = pool.submit(_check_pypi_remote, pkg_name)
        uv_pypi_future = pool.submit(_check_pypi_remote, "uv") if shutil.which("uv") else None

        for spec in DOCKER_TOOL_SPECS:
            image_ref = cfg.docker_images.get(spec.id, spec.default_image)
            remote_primary, remote_set, upstream_ver = docker_futures[spec.id].result()
            _step(spec.label)

            if not docker_available or not docker_daemon_running:
                items.append(
                    ToolVersionItem(
                        id=spec.id,
                        label=spec.label,
                        kind="docker",
                        role=spec.role,
                        target=image_ref,
                        status="docker_unavailable",
                        local_version="—",
                        latest_version=upstream_ver or "—",
                        remote_digest=remote_primary or "",
                        detail="Docker inactivo; inicia el daemon para inspeccionar la imagen local",
                    )
                )
                continue

            meta = local_meta_by_id.get(spec.id, _LocalImageMetadata(present=False))
            local_ver = meta.detected_version or "instalada"

            if not meta.present:
                items.append(
                    ToolVersionItem(
                        id=spec.id,
                        label=spec.label,
                        kind="docker",
                        role=spec.role,
                        target=image_ref,
                        status="not_pulled",
                        local_version="no descargada",
                        latest_version=upstream_ver or (short_digest(remote_primary) if remote_primary else "—"),
                        remote_digest=remote_primary or "",
                        detail="Imagen no presente en caché local (se descargará con docker pull)",
                    )
                )
                continue

            if not remote_primary:
                items.append(
                    ToolVersionItem(
                        id=spec.id,
                        label=spec.label,
                        kind="docker",
                        role=spec.role,
                        target=image_ref,
                        status="offline",
                        local_version=local_ver,
                        latest_version=upstream_ver or "sin conexión",
                        local_digest=meta.primary_digest,
                        detail=f"Caché local lista ({short_digest(meta.primary_digest)}); registro remoto no accesible",
                    )
                )
                continue

            digest_matches = bool(meta.digests & remote_set)
            if not digest_matches:
                items.append(
                    ToolVersionItem(
                        id=spec.id,
                        label=spec.label,
                        kind="docker",
                        role=spec.role,
                        target=image_ref,
                        status="update_available",
                        local_version=local_ver,
                        latest_version=upstream_ver or "nueva imagen",
                        local_digest=meta.primary_digest,
                        remote_digest=remote_primary,
                        detail=(
                            f"Nuevo digest en registro ({short_digest(meta.primary_digest)} → "
                            f"{short_digest(remote_primary)})"
                        ),
                    )
                )
            elif upstream_ver and is_remote_version_newer(local_ver, upstream_ver):
                items.append(
                    ToolVersionItem(
                        id=spec.id,
                        label=spec.label,
                        kind="docker",
                        role=spec.role,
                        target=image_ref,
                        status="upstream_ahead",
                        local_version=local_ver,
                        latest_version=upstream_ver,
                        local_digest=meta.primary_digest,
                        remote_digest=remote_primary,
                        detail=(
                            f"Imagen '{image_ref}' al día ({short_digest(meta.primary_digest)}); "
                            f"release {upstream_ver} publicada upstream aún no promovida a este tag"
                        ),
                    )
                )
            else:
                items.append(
                    ToolVersionItem(
                        id=spec.id,
                        label=spec.label,
                        kind="docker",
                        role=spec.role,
                        target=image_ref,
                        status="up_to_date",
                        local_version=local_ver,
                        latest_version=upstream_ver or local_ver,
                        local_digest=meta.primary_digest,
                        remote_digest=remote_primary,
                        detail=f"Imagen sincronizada ({short_digest(meta.primary_digest)})",
                    )
                )

        for pkg_name, label, role, installed_ver in active_py_specs:
            latest_pypi = pypi_futures[pkg_name].result()
            _step(label)
            if not installed_ver:
                items.append(
                    ToolVersionItem(
                        id=f"py:{pkg_name}",
                        label=label,
                        kind="python",
                        role=role,
                        target=f"pypi:{pkg_name}",
                        status="missing",
                        local_version="no instalado",
                        latest_version=latest_pypi or "—",
                        detail="Dependencia de Python no encontrada en el entorno actual",
                    )
                )
            elif latest_pypi is None:
                items.append(
                    ToolVersionItem(
                        id=f"py:{pkg_name}",
                        label=label,
                        kind="python",
                        role=role,
                        target=f"pypi:{pkg_name}",
                        status="offline",
                        local_version=installed_ver,
                        latest_version="sin conexión",
                        detail="Instalado localmente; no se pudo consultar PyPI",
                    )
                )
            elif is_remote_version_newer(installed_ver, latest_pypi):
                items.append(
                    ToolVersionItem(
                        id=f"py:{pkg_name}",
                        label=label,
                        kind="python",
                        role=role,
                        target=f"pypi:{pkg_name}",
                        status="update_available",
                        local_version=installed_ver,
                        latest_version=latest_pypi,
                        detail=f"Actualizable con `uv lock --upgrade-package {pkg_name} && uv sync`",
                    )
                )
            else:
                items.append(
                    ToolVersionItem(
                        id=f"py:{pkg_name}",
                        label=label,
                        kind="python",
                        role=role,
                        target=f"pypi:{pkg_name}",
                        status="up_to_date",
                        local_version=installed_ver,
                        latest_version=latest_pypi,
                        detail="Última versión estable en PyPI",
                    )
                )

        # 3) Herramientas del host (Docker, Git, uv, Python)
        uv_latest = uv_pypi_future.result() if uv_pypi_future is not None else None
        _step("Entorno Host")

    items.append(
        ToolVersionItem(
            id="host:docker",
            label="Docker Engine",
            kind="host",
            role="Ejecución aislada de escáneres",
            target="host:docker",
            status="up_to_date" if docker_daemon_running else ("docker_unavailable" if docker_available else "missing"),
            local_version=docker_ver if docker_available else "no instalado",
            latest_version="activo" if docker_daemon_running else "inactivo",
            detail="Daemon operativo" if docker_daemon_running else "Inicia Docker Desktop / dockerd",
        )
    )

    git_bin = shutil.which("git")
    git_ver = "—"
    if git_bin:
        rc_g, out_g = _run_quiet_cmd(["git", "--version"], timeout=4.0)
        if rc_g == 0 and out_g:
            git_ver = normalize_version_str(out_g)
    items.append(
        ToolVersionItem(
            id="host:git",
            label="Git",
            kind="host",
            role="Descubrimiento de repositorios e historial",
            target="host:git",
            status="up_to_date" if git_bin else "missing",
            local_version=git_ver if git_bin else "no instalado",
            latest_version=git_ver if git_bin else "requerido",
            detail="Disponible en PATH" if git_bin else "Instala Git para poder escanear",
        )
    )

    uv_bin = shutil.which("uv")
    if uv_bin:
        rc_u, out_u = _run_quiet_cmd(["uv", "--version"], timeout=4.0)
        uv_ver = normalize_version_str(out_u) if (rc_u == 0 and out_u) else "instalado"
        uv_outdated = bool(uv_latest and is_remote_version_newer(uv_ver, uv_latest))
        items.append(
            ToolVersionItem(
                id="host:uv",
                label="uv",
                kind="host",
                role="Gestor de entorno Python del dashboard",
                target="host:uv",
                status="update_available" if uv_outdated else "up_to_date",
                local_version=uv_ver,
                latest_version=uv_latest or uv_ver,
                detail="Actualizable con `uv self update`" if uv_outdated else "Gestor uv listo",
            )
        )

    py_ver = platform.python_version()
    items.append(
        ToolVersionItem(
            id="host:python",
            label="Python",
            kind="host",
            role="Runtime de SecDash (>= 3.11)",
            target="host:python",
            status="up_to_date",
            local_version=py_ver,
            latest_version=">= 3.11",
            detail="Compatible con SecDash",
        )
    )

    report = ToolCheckReport(
        checked_at_iso=now_iso,
        docker_available=docker_available,
        docker_daemon_running=docker_daemon_running,
        items=items,
    )
    save_last_tool_report(cfg.home, report)
    return report


def pull_docker_images(
    images: Sequence[str],
    *,
    on_line: Callable[[str], None] | None = None,
) -> int:
    """Ejecuta `docker pull` para cada imagen de la lista transmitiendo la salida en vivo."""
    if not images:
        if on_line:
            on_line("No hay imágenes pendientes de actualizar.")
        return 0

    popen_kwargs: dict[str, Any] = {}
    if os.name == "nt":
        popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)

    any_failed = False
    total = len(images)
    for idx, img in enumerate(images, start=1):
        if on_line:
            on_line(f"━━━ [{idx}/{total}] docker pull {img} ━━━")
        try:
            proc = subprocess.Popen(
                ["docker", "pull", img],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                **popen_kwargs,
            )
        except OSError as exc:
            if on_line:
                on_line(f"ERROR al ejecutar docker pull {img}: {exc}")
            return 2

        assert proc.stdout is not None
        with io.TextIOWrapper(proc.stdout, encoding="utf-8", errors="replace") as stream:
            for raw_line in stream:
                if on_line:
                    on_line(raw_line.rstrip("\r\n"))
        rc = proc.wait()
        if rc != 0:
            any_failed = True
            if on_line:
                on_line(f"⚠ Falló docker pull {img} (exit {rc})")
        elif on_line:
            on_line(f"✔ Imagen actualizada: {img}")

    return 1 if any_failed else 0
