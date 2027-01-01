"""Actualizador de SIEM-LXC (servicio `siem-update.service`, root).

La consola web no se actualiza dentro de su propio proceso: sólo escribe una
petición en `data/updates/request.json` y arranca `siem-update.service`, que
ejecuta este módulo (`python -m app.updater`). El proceso:

  1. Descarga el release de GitHub (tag `vX.Y.Z`) y lo extrae de forma segura.
  2. Hace backup obligatorio del código y de SQLite en `data/backups/`.
  3. Instala dependencias sólo si cambia `requirements.txt`.
  4. Valida el código nuevo con `python -m app.selfcheck` (copia temporal de la
     BD + ClickHouse en solo lectura) antes de tocar producción.
  5. Sustituye el código conservando `.env`, `data/`, `venv/` y
     `config/config.yaml`, re-renderiza las unidades systemd y aplica
     migraciones.
  6. Reinicia `siem-web.service` y comprueba `/healthz`; si algo falla hace
     rollback automático (código + BD + dependencias) y reinicia la versión
     anterior.

También atiende peticiones `restore` (restaurar código y, opcionalmente, la
BD desde un backup), creando antes una copia del estado actual.

Estado: `data/updates/status.json` (lo lee la consola), historial en
`data/updates/history.jsonl` y log en `data/updates/updater.log`.
"""
from __future__ import annotations

import json
import logging
import os
import re
import shutil
import sqlite3
import subprocess
import tarfile
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

import httpx

from app.timeutils import ensure_utc, iso_z, utcnow
from app.version import TAG_RE as STRICT_TAG_RE
from app.version import current_version, is_newer, normalize_version

logger = logging.getLogger("siem.updater")

DEFAULT_REPO = "alex-milla/cyber-siem"
GITHUB_API = "https://api.github.com"
TAG_RE = re.compile(r"^v[0-9][0-9A-Za-z._-]{0,40}$")
BACKUP_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,120}$")
KEEP_BACKUPS = 5
MAX_DOWNLOAD_BYTES = 50 * 1024 * 1024
MAX_EXTRACT_MEMBERS = 5000
MAX_EXTRACT_BYTES = 300 * 1024 * 1024
RELEASE_CACHE_TTL = 600  # segundos
TERMINAL_STATES = ("success", "failed", "rolled_back")
PROTECTED_NAMES = (".env", "data", "venv", ".venv", ".git", ".scratch")

BACKUP_ITEMS = [
    "app", "ai", "ingest", "detection", "deploy", "sql", "config", "tests",
    "reports",  # plantillas del informe (se excluye reports/out en el respaldo)
    "requirements.txt", "requirements-dev.txt", "pytest.ini",
    "install.sh", "VERSION", "README.md", "config_loader.py", ".env.example",
]
REPLACE_DIRS = ("app", "ai", "ingest", "detection", "tests")

Unit = Callable[..., subprocess.CompletedProcess]


class UpdateFailed(RuntimeError):
    """Fallo controlado de una fase (provoca rollback si ya se hizo el swap)."""


# --------------------------------------------------------------------------- rutas/estado


def _env_base_dir() -> Path:
    override = (os.environ.get("SIEM_UPDATER_BASE_DIR") or "").strip()
    if override:
        return Path(override)
    from config_loader import BASE_DIR

    return BASE_DIR


@dataclass
class UpdaterPaths:
    base_dir: Path

    def __post_init__(self) -> None:
        self.base_dir = Path(self.base_dir).resolve()

    @property
    def data_dir(self) -> Path:
        return self.base_dir / "data"

    @property
    def updates_dir(self) -> Path:
        return self.data_dir / "updates"

    @property
    def staging_dir(self) -> Path:
        return self.updates_dir / "staging"

    @property
    def backups_dir(self) -> Path:
        return self.data_dir / "backups"

    @property
    def status_file(self) -> Path:
        return self.updates_dir / "status.json"

    @property
    def request_file(self) -> Path:
        return self.updates_dir / "request.json"

    @property
    def history_file(self) -> Path:
        return self.updates_dir / "history.jsonl"

    @property
    def log_file(self) -> Path:
        return self.updates_dir / "updater.log"

    @property
    def lock_file(self) -> Path:
        return self.updates_dir / "run.lock"

    @property
    def release_cache_file(self) -> Path:
        return self.updates_dir / "latest_release.json"

    @property
    def venv_python(self) -> Path:
        return self.base_dir / "venv" / "bin" / "python"

    @property
    def venv_pip(self) -> Path:
        return self.base_dir / "venv" / "bin" / "pip"

    @property
    def db_file(self) -> Path:
        raw = (os.environ.get("SQLITE_PATH") or "").strip()
        return Path(raw) if raw else self.data_dir / "siem.db"


def updater_paths(base_dir: Path | str | None = None) -> UpdaterPaths:
    return UpdaterPaths(Path(base_dir) if base_dir is not None else _env_base_dir())


def _iso_now() -> str:
    return iso_z(utcnow())


def _write_json_atomic(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def _read_json(path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def idle_status() -> dict[str, Any]:
    return {
        "state": "idle",
        "phase": "",
        "running": False,
        "action": "",
        "message": "No se ha ejecutado ninguna actualización desde la consola.",
        "error": None,
        "from_version": current_version(),
        "to_version": None,
        "target": None,
        "backup_id": None,
        "requested_by": None,
        "started_at": None,
        "updated_at": None,
        "finished_at": None,
    }


def read_status(paths: UpdaterPaths | None = None) -> dict[str, Any]:
    paths = paths or updater_paths()
    status = idle_status()
    stored = _read_json(paths.status_file)
    if stored:
        status.update(stored)
    status["running"] = bool(status.get("running")) and _lock_active(paths)
    if stored and stored.get("state") == "running" and not status["running"]:
        status["state"] = "failed"
        status["message"] = status.get("message") or "La actualización anterior se interrumpió."
        status["error"] = status.get("error") or "Proceso interrumpido (sin bloqueo activo)."
    return status


def write_request(paths: UpdaterPaths, request: dict[str, Any]) -> None:
    _write_json_atomic(paths.request_file, request)


def read_request(paths: UpdaterPaths) -> dict[str, Any] | None:
    return _read_json(paths.request_file)


def read_history(paths: UpdaterPaths | None = None, limit: int = 20) -> list[dict[str, Any]]:
    paths = paths or updater_paths()
    try:
        lines = paths.history_file.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    out: list[dict[str, Any]] = []
    for line in lines[-limit:]:
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if isinstance(item, dict):
            out.append(item)
    return out


def read_log_tail(paths: UpdaterPaths | None = None, lines: int = 40) -> str:
    paths = paths or updater_paths()
    try:
        with paths.log_file.open("rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            fh.seek(max(0, size - 64 * 1024))
            data = fh.read().decode("utf-8", errors="replace")
    except OSError:
        return ""
    return "\n".join(data.splitlines()[-lines:])


# --------------------------------------------------------------------------- bloqueo


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if pid == os.getpid():
        return True
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def _lock_active(paths: UpdaterPaths) -> bool:
    try:
        pid = int(paths.lock_file.read_text(encoding="utf-8").strip().split()[0])
    except (OSError, ValueError, IndexError):
        return False
    return _pid_alive(pid)


def acquire_lock(paths: UpdaterPaths) -> bool:
    paths.updates_dir.mkdir(parents=True, exist_ok=True)
    for _ in range(2):
        try:
            fd = os.open(paths.lock_file, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except FileExistsError:
            if _lock_active(paths):
                return False
            try:
                paths.lock_file.unlink()
            except OSError:
                pass
            continue
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(f"{os.getpid()}\n")
        return True
    return False


def release_lock(paths: UpdaterPaths) -> None:
    try:
        paths.lock_file.unlink()
    except OSError:
        pass


def is_running(paths: UpdaterPaths | None = None) -> bool:
    return _lock_active(paths or updater_paths())


# --------------------------------------------------------------------------- GitHub


def _http_get_json(url: str, token: str | None = None, timeout: float = 15.0) -> dict[str, Any]:
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "siem-lxc-updater"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    resp = httpx.get(url, headers=headers, timeout=timeout, follow_redirects=True)
    resp.raise_for_status()
    data = resp.json()
    if not isinstance(data, dict):
        raise ValueError("Respuesta inesperada de GitHub")
    return data


def download_tarball(
    url: str,
    dest: Path,
    *,
    token: str | None = None,
    timeout: float = 120.0,
    max_bytes: int = MAX_DOWNLOAD_BYTES,
) -> Path:
    """Descarga el tarball del release con límite de tamaño."""
    if not url.startswith("https://"):
        raise ValueError("URL de descarga no permitida")
    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    headers = {"User-Agent": "siem-lxc-updater"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    total = 0
    with httpx.stream("GET", url, headers=headers, follow_redirects=True, timeout=timeout) as resp:
        resp.raise_for_status()
        with dest.open("wb") as fh:
            for chunk in resp.iter_bytes(65536):
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError("El tarball del release supera el tamaño máximo permitido")
                fh.write(chunk)
    return dest


def read_latest_release(paths: UpdaterPaths | None = None) -> dict[str, Any] | None:
    """Última release conocida (caché en disco), sin tocar la red."""
    data = _read_json((paths or updater_paths()).release_cache_file)
    if not data or not data.get("tag"):
        return None
    return {**data, "cached": True}


def fetch_latest_release(
    *,
    base_dir: Path | str | None = None,
    repo: str | None = None,
    token: str | None = None,
    force: bool = False,
    ttl: int = RELEASE_CACHE_TTL,
    http_get: Callable[..., dict[str, Any]] | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Consulta la última release publicada en GitHub (con caché en disco)."""
    paths = updater_paths(base_dir)
    cached = _read_json(paths.release_cache_file)
    now = ensure_utc(now or utcnow())
    if not force and cached:
        try:
            fetched_at = ensure_utc(datetime.fromisoformat(str(cached.get("fetched_at"))))
            if (now - fetched_at).total_seconds() < ttl and cached.get("tag"):
                return {**cached, "cached": True}
        except (TypeError, ValueError):
            pass

    repo = repo or os.environ.get("UPDATE_GITHUB_REPO") or DEFAULT_REPO
    token = token or os.environ.get("UPDATE_GITHUB_TOKEN") or None
    data = (http_get or _http_get_json)(f"{GITHUB_API}/repos/{repo}/releases/latest", token)
    tag = str(data.get("tag_name") or "").strip()
    if not TAG_RE.match(tag) or not normalize_version(tag):
        raise ValueError(f"Tag de release no válido: {tag!r}")
    release = {
        "tag": tag,
        "version": normalize_version(tag),
        "name": str(data.get("name") or tag),
        "body": str(data.get("body") or ""),
        "html_url": str(data.get("html_url") or ""),
        "published_at": str(data.get("published_at") or ""),
        "tarball_url": f"https://github.com/{repo}/archive/refs/tags/{tag}.tar.gz",
        "repo": repo,
        "fetched_at": iso_z(now),
        "cached": False,
    }
    _write_json_atomic(paths.release_cache_file, release)
    return release


# --------------------------------------------------------------------------- tar


def safe_extract_tar(
    tarball: Path,
    dest_dir: Path,
    *,
    max_members: int = MAX_EXTRACT_MEMBERS,
    max_bytes: int = MAX_EXTRACT_BYTES,
) -> Path:
    """Extrae un tar.gz rechazando rutas absolutas, `..`, enlaces y tamaños excesivos."""
    dest = Path(dest_dir)
    dest.mkdir(parents=True, exist_ok=True)
    count = 0
    total = 0
    with tarfile.open(tarball, "r:gz") as tf:
        members = tf.getmembers()
        for member in members:
            name = member.name.replace("\\", "/")
            parts = [p for p in name.split("/") if p not in ("", ".")]
            if name.startswith("/") or ".." in parts or (parts and re.match(r"^[A-Za-z]:", parts[0])):
                raise ValueError(f"Ruta no segura en el archivo: {member.name}")
            if not (member.isfile() or member.isdir()):
                raise ValueError(f"Tipo de entrada no permitido en el archivo: {member.name}")
            count += 1
            total += max(0, member.size)
            if count > max_members:
                raise ValueError("Demasiados ficheros en el archivo")
            if total > max_bytes:
                raise ValueError("El contenido del archivo es demasiado grande")
        try:
            tf.extractall(dest, filter="data")
        except TypeError:  # Python < 3.12 sin filter
            tf.extractall(dest)
    return dest


def extract_release(tarball: Path, staging_dir: Path) -> Path:
    """Extrae el tarball de GitHub en staging y devuelve la carpeta `source/`."""
    extract_dir = Path(staging_dir) / "extract"
    if extract_dir.exists():
        shutil.rmtree(extract_dir)
    safe_extract_tar(tarball, extract_dir)
    top = [p for p in extract_dir.iterdir() if p.is_dir()]
    if len(top) != 1:
        raise ValueError("Estructura del release inesperada")
    src = top[0] / "source"
    if not src.is_dir():
        raise ValueError("El release no contiene la carpeta source/")
    for required in ("VERSION", "app/main.py", "requirements.txt"):
        if not (src / required).is_file():
            raise ValueError(f"Al release le falta {required}")
    return src


# --------------------------------------------------------------------------- backups


def _sqlite_copy(src: Path, dst: Path) -> None:
    """Copia consistente de SQLite (API de backup; válida con WAL)."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    src_conn = sqlite3.connect(str(src), timeout=30)
    try:
        dst_conn = sqlite3.connect(str(dst), timeout=30)
        try:
            with dst_conn:
                src_conn.backup(dst_conn)
        finally:
            dst_conn.close()
    finally:
        src_conn.close()


def _sha256(path: Path) -> str:
    import hashlib

    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _iter_backup_files(base_dir: Path):
    for item in BACKUP_ITEMS:
        path = base_dir / item
        if path.is_file() and not path.is_symlink():
            yield path, item
        elif path.is_dir():
            for root, dirs, files in os.walk(path):
                dirs[:] = sorted(
                    d for d in dirs
                    if d not in ("__pycache__", ".pytest_cache", ".git")
                    and not (item == "reports" and d == "out")  # informes generados: no van al backup
                )
                for name in sorted(files):
                    if name.endswith(".pyc"):
                        continue
                    fp = Path(root) / name
                    if fp.is_symlink():
                        continue
                    yield fp, str(fp.relative_to(base_dir)).replace("\\", "/")


def create_backup(
    paths: UpdaterPaths,
    db_path: Path,
    *,
    reason: str = "pre-update",
    version: str = "",
    to_version: str | None = None,
    tag: str | None = None,
    include_db: bool = True,
    keep: int = KEEP_BACKUPS,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Crea un backup (código en tar.gz + copia SQLite + manifest) y poda antiguos."""
    paths.backups_dir.mkdir(parents=True, exist_ok=True)
    moment = ensure_utc(now or utcnow())
    base_id = f"{moment.strftime('%Y%m%d-%H%M%S')}-{reason}"
    backup_id = base_id
    suffix = 2
    while any((paths.backups_dir / f"{backup_id}{ext}").exists() for ext in (".tar.gz", ".json", ".db")):
        backup_id = f"{base_id}-{suffix}"
        suffix += 1

    tar_path = paths.backups_dir / f"{backup_id}.tar.gz"
    count = 0
    with tarfile.open(tar_path, "w:gz") as tf:
        for fp, arcname in _iter_backup_files(paths.base_dir):
            tf.add(fp, arcname=arcname, recursive=False)
            count += 1
    try:
        os.chmod(tar_path, 0o600)
    except OSError:
        pass

    db_file = paths.backups_dir / f"{backup_id}.db"
    db_bytes = 0
    has_db = False
    if include_db and Path(db_path).is_file():
        _sqlite_copy(Path(db_path), db_file)
        try:
            os.chmod(db_file, 0o600)
        except OSError:
            pass
        db_bytes = db_file.stat().st_size
        has_db = True

    manifest = {
        "id": backup_id,
        "created_at": iso_z(moment),
        "version": version,
        "to_version": to_version,
        "tag": tag,
        "reason": reason,
        "include_db": has_db,
        "has_db": has_db,
        "files": count,
        "code_bytes": tar_path.stat().st_size,
        "db_bytes": db_bytes,
        "sha256_tar": _sha256(tar_path),
        "sha256_db": _sha256(db_file) if has_db else None,
    }
    _write_json_atomic(paths.backups_dir / f"{backup_id}.json", manifest)
    prune_backups(paths, keep=keep, protect=backup_id)
    return manifest


def list_backups(paths: UpdaterPaths | None = None) -> list[dict[str, Any]]:
    paths = paths or updater_paths()
    if not paths.backups_dir.is_dir():
        return []
    items: list[dict[str, Any]] = []
    for manifest_path in paths.backups_dir.glob("*.json"):
        data = _read_json(manifest_path)
        if not data or not data.get("id"):
            continue
        backup_id = str(data["id"])
        if not BACKUP_ID_RE.match(backup_id):
            continue
        tar_path = paths.backups_dir / f"{backup_id}.tar.gz"
        if not tar_path.is_file():
            continue
        data["has_db"] = bool(data.get("include_db")) and (paths.backups_dir / f"{backup_id}.db").is_file()
        data["total_bytes"] = int(data.get("code_bytes") or 0) + int(data.get("db_bytes") or 0)
        data["size_bytes"] = tar_path.stat().st_size
        items.append(data)
    items.sort(key=lambda m: (str(m.get("created_at") or ""), str(m.get("id") or "")), reverse=True)
    return items


def prune_backups(paths: UpdaterPaths, *, keep: int = KEEP_BACKUPS, protect: str | None = None) -> list[str]:
    """Borra los backups más antiguos dejando `keep` (nunca borra `protect`)."""
    if keep < 1:
        keep = 1
    removed: list[str] = []
    backups = list_backups(paths)
    kept = 0
    for manifest in backups:
        backup_id = str(manifest["id"])
        if backup_id == protect:
            kept += 1
            continue
        if kept < keep:
            kept += 1
            continue
        for ext in (".tar.gz", ".db", ".json"):
            try:
                (paths.backups_dir / f"{backup_id}{ext}").unlink()
            except OSError:
                pass
        removed.append(backup_id)
    return removed


# --------------------------------------------------------------------------- systemd / código


def render_systemd_units(base_dir: Path, systemd_dir: Path | None) -> list[str]:
    """Renderiza deploy/*.{service,timer} sustituyendo __APP_DIR__."""
    if systemd_dir is None:
        return []
    deploy = Path(base_dir) / "deploy"
    if not deploy.is_dir():
        return []
    systemd_dir = Path(systemd_dir)
    systemd_dir.mkdir(parents=True, exist_ok=True)
    rendered: list[str] = []
    for pattern in ("*.service", "*.timer"):
        for unit in sorted(deploy.glob(pattern)):
            text = unit.read_text(encoding="utf-8").replace("__APP_DIR__", str(base_dir))
            (systemd_dir / unit.name).write_text(text, encoding="utf-8")
            rendered.append(unit.name)
    return rendered


def _copy_tree_merge(
    src_dir: Path,
    dst_dir: Path,
    *,
    preserve: set[str] | None = None,
    preserve_dirs: set[str] | None = None,
) -> None:
    preserve = preserve or set()
    preserve_dirs = preserve_dirs or set()
    dst_dir.mkdir(parents=True, exist_ok=True)
    for item in src_dir.rglob("*"):
        rel = item.relative_to(src_dir)
        if "__pycache__" in rel.parts or item.suffix == ".pyc":
            continue
        if item.is_dir():
            (dst_dir / rel).mkdir(parents=True, exist_ok=True)
            continue
        target = dst_dir / rel
        if target.exists() and (rel.as_posix() in preserve or (rel.parts and rel.parts[0] in preserve_dirs)):
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(item, target)


def swap_code(src: Path, base_dir: Path) -> None:
    """Sustituye el código de `base_dir` por el de `src` preservando datos y secretos."""
    base_dir = Path(base_dir)
    for dirname in REPLACE_DIRS:
        origin = src / dirname
        if origin.is_dir():
            dest = base_dir / dirname
            if dest.exists():
                shutil.rmtree(dest)
            shutil.copytree(origin, dest, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    for item in src.iterdir():
        name = item.name
        if name in REPLACE_DIRS or name in PROTECTED_NAMES:
            continue
        if item.is_dir():
            if name == "config":
                # No pisar la configuración del usuario: config.yaml, ai.yaml, la matriz
                # de campos generada por el sondeo y las reglas existentes
                _copy_tree_merge(
                    item, base_dir / name,
                    preserve={"config.yaml", "ai.yaml", "field_availability.yaml"},
                    preserve_dirs={"rules"},
                )
            else:
                _copy_tree_merge(item, base_dir / name)
        elif item.is_file():
            shutil.copy2(item, base_dir / name)


def restore_code_from_tar(tar_path: Path, base_dir: Path) -> None:
    """Restaura el código de un backup sobre `base_dir` (sin tocar .env/data/venv)."""
    tmp = Path(tempfile.mkdtemp(prefix="siem-restore-"))
    try:
        safe_extract_tar(tar_path, tmp)
        base_dir = Path(base_dir)
        for dirname in REPLACE_DIRS:
            origin = tmp / dirname
            if origin.is_dir():
                dest = base_dir / dirname
                if dest.exists():
                    shutil.rmtree(dest)
                shutil.copytree(origin, dest, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        for item in tmp.iterdir():
            name = item.name
            if name in REPLACE_DIRS or name in PROTECTED_NAMES:
                continue
            if item.is_dir():
                _copy_tree_merge(item, base_dir / name)
            elif item.is_file():
                shutil.copy2(item, base_dir / name)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _sqlite_restore(db_backup: Path, live_db: Path) -> None:
    """Restaura la BD de producción desde un fichero de backup (API de backup, válida con WAL)."""
    live_db.parent.mkdir(parents=True, exist_ok=True)
    src_conn = sqlite3.connect(str(db_backup), timeout=30)
    try:
        dst_conn = sqlite3.connect(str(live_db), timeout=30)
        try:
            with dst_conn:
                src_conn.backup(dst_conn)
        finally:
            dst_conn.close()
    finally:
        src_conn.close()


# --------------------------------------------------------------------------- actualizador


class Updater:
    """Orquesta backup, validación, swap, reinicio y rollback."""

    def __init__(
        self,
        base_dir: Path | str | None = None,
        *,
        db_path: Path | str | None = None,
        systemd_dir: Path | str | None = None,
        runner: Unit | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        health_attempts: int = 30,
        health_interval: float = 1.0,
        health_url: str = "http://127.0.0.1:8000/healthz",
        keep_backups: int = KEEP_BACKUPS,
        repo: str | None = None,
        token: str | None = None,
    ) -> None:
        base = Path(base_dir) if base_dir is not None else _env_base_dir()
        self.paths = UpdaterPaths(base)
        self.db_path = Path(db_path) if db_path is not None else self.paths.db_file
        self.systemd_dir: Path | None = Path(systemd_dir) if systemd_dir is not None else Path("/etc/systemd/system")
        self.runner: Unit = runner or self._default_runner
        self.sleep = sleep_fn
        self.health_attempts = health_attempts
        self.health_interval = health_interval
        self.health_url = health_url
        self.keep_backups = keep_backups
        self.repo = repo or os.environ.get("UPDATE_GITHUB_REPO") or DEFAULT_REPO
        self.token = token or os.environ.get("UPDATE_GITHUB_TOKEN") or None
        self.status: dict[str, Any] = idle_status()

    # -- utilidades ---------------------------------------------------------

    @staticmethod
    def _default_runner(cmd: list[str], timeout: int = 600, cwd: str | None = None, env: dict[str, str] | None = None):
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=cwd, env=env, check=False)

    def _attach_log(self) -> logging.Handler:
        self.paths.updates_dir.mkdir(parents=True, exist_ok=True)
        handler = logging.FileHandler(self.paths.log_file, encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
        logger.setLevel(logging.INFO)
        logger.propagate = False
        logger.addHandler(handler)
        return handler

    def _detach_log(self, handler: logging.Handler) -> None:
        logger.removeHandler(handler)
        try:
            handler.close()
        except Exception:
            pass

    def log(self, message: str, level: int = logging.INFO) -> None:
        logger.log(level, message)

    def _run(self, cmd: list[str], *, timeout: int = 600, cwd: str | None = None, env: dict[str, str] | None = None):
        self.log("Ejecutando: " + " ".join(str(c) for c in cmd))
        try:
            res = self.runner([str(c) for c in cmd], timeout=timeout, cwd=cwd, env=env)
        except Exception as exc:  # p. ej. binario inexistente
            self.log(f"Error ejecutando {cmd[0]}: {exc}", logging.ERROR)
            return subprocess.CompletedProcess([str(c) for c in cmd], 127, "", str(exc))
        out = ((res.stdout or "") + "\n" + (res.stderr or "")).strip()
        if out:
            self.log(f"  salida ({res.returncode}): {out[-1500:]}")
        return res

    def _ok(self, res) -> bool:
        return int(getattr(res, "returncode", 1)) == 0

    def _set(self, **fields: Any) -> None:
        self.status.update(fields)
        self.status["updated_at"] = _iso_now()
        _write_json_atomic(self.paths.status_file, self.status)

    def _finish(self, state: str, message: str, *, error: str | None = None) -> None:
        now = _iso_now()
        self._set(
            state=state,
            phase="done",
            running=False,
            message=message,
            error=error,
            finished_at=now,
        )
        entry = {
            "finished_at": now,
            "action": self.status.get("action"),
            "from_version": self.status.get("from_version"),
            "to_version": self.status.get("to_version"),
            "target": self.status.get("target"),
            "state": state,
            "backup_id": self.status.get("backup_id"),
            "message": message,
            "error": error,
            "requested_by": self.status.get("requested_by"),
        }
        try:
            self.paths.updates_dir.mkdir(parents=True, exist_ok=True)
            with self.paths.history_file.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        except OSError:
            pass
        level = logging.INFO if state == "success" else logging.ERROR
        self.log(f"RESULTADO [{state}]: {message}" + (f" — {error}" if error else ""), level)

    # -- salud del servicio ------------------------------------------------

    def health_ok(self) -> bool:
        try:
            resp = httpx.get(self.health_url, timeout=2.0)
            return resp.status_code == 200 and resp.json().get("status") == "ok"
        except Exception:
            return False

    def wait_healthy(self) -> bool:
        for attempt in range(max(1, self.health_attempts)):
            if self.health_ok():
                return True
            if attempt < self.health_attempts - 1:
                self.sleep(self.health_interval)
        return False

    # -- operaciones de sistema --------------------------------------------

    def _enable_timers(self) -> None:
        """Habilita los timers de `deploy/` (p. ej. si una versión nueva añade uno)."""
        deploy = self.paths.base_dir / "deploy"
        timers = sorted(p.name for p in deploy.glob("*.timer")) if deploy.is_dir() else []
        if not timers:
            return
        res = self._run(["systemctl", "enable", "--now", *timers], timeout=60)
        if not self._ok(res):
            self.log("Aviso: no se pudieron habilitar los timers: " + ", ".join(timers), logging.WARNING)
            return
        # Re-aplicar la programación (p. ej. si cambió el intervalo por defecto del poller);
        # si existe un override.conf puesto desde Admin → Ajustes, systemd lo respeta.
        res2 = self._run(["systemctl", "restart", *timers], timeout=60)
        if not self._ok(res2):
            self.log("Aviso: no se pudieron reiniciar los timers: " + ", ".join(timers), logging.WARNING)

    def _render_units(self) -> None:
        units = render_systemd_units(self.paths.base_dir, self.systemd_dir)
        if units:
            self.log("Unidades systemd actualizadas: " + ", ".join(units))
        self._run(["systemctl", "daemon-reload"], timeout=60)
        self._enable_timers()

    def _restart_web(self) -> None:
        self._run(["systemctl", "restart", "siem-web.service"], timeout=60)

    def _pip_install(self, requirements: Path) -> bool:
        res = self._run(
            [str(self.paths.venv_pip), "install", "--disable-pip-version-check", "-q", "-r", str(requirements)],
            timeout=600,
        )
        return self._ok(res)

    def _run_migrations(self) -> bool:
        res = self._run(
            [str(self.paths.venv_python), "-m", "app.migrations"],
            timeout=120,
            cwd=str(self.paths.base_dir),
        )
        return self._ok(res)

    def _child_env(self) -> dict[str, str]:
        env = os.environ.copy()
        env["SQLITE_PATH"] = str(self.db_path)
        return env

    def _run_selfcheck(self, staging_src: Path, selfcheck_db: Path) -> bool:
        res = self._run(
            [
                str(self.paths.venv_python), "-m", "app.selfcheck",
                "--db", str(selfcheck_db), "--json",
            ],
            timeout=240,
            cwd=str(staging_src),
            env=self._child_env(),
        )
        return self._ok(res)

    # -- flujo principal ----------------------------------------------------

    def run(self, request: dict[str, Any] | None = None, *, force: bool = False) -> int:
        """Ejecuta la petición (de `request.json` o pasada a mano). Devuelve 0 si OK."""
        paths = self.paths
        if not acquire_lock(paths):
            logger.error("Ya hay una actualización/restauración en curso")
            return 2
        handler = self._attach_log()
        code = 1
        try:
            if request is None:
                request = read_request(paths)
                try:
                    paths.request_file.unlink()
                except OSError:
                    pass
            if not request:
                self.log("Sin petición de actualización; nada que hacer.")
                return 0
            action = str(request.get("action") or "update").strip().lower()
            self.status = {
                **idle_status(),
                "state": "running",
                "phase": "",
                "running": True,
                "action": action,
                "message": "Iniciando…",
                "from_version": current_version(paths.base_dir),
                "requested_by": request.get("requested_by"),
                "started_at": _iso_now(),
                "updated_at": _iso_now(),
                "finished_at": None,
            }
            _write_json_atomic(paths.status_file, self.status)
            if action == "update":
                tag = str(request.get("tag") or "").strip()
                if not tag:
                    release = fetch_latest_release(base_dir=paths.base_dir, repo=self.repo, token=self.token, force=True)
                    tag = release["tag"]
                code = self.update(tag, force=force)
            elif action == "restore":
                code = self.restore(
                    str(request.get("backup_id") or ""),
                    restore_db=bool(request.get("restore_db")),
                )
            else:
                self._finish("failed", f"Acción desconocida: {action}", error="Acción no soportada")
                code = 1
        except Exception as exc:  # noqa: BLE001
            logger.exception("Error inesperado en el actualizador")
            if self.status.get("state") == "running":
                self._finish("failed", "Error inesperado en el actualizador", error=f"{type(exc).__name__}: {exc}")
            code = 1
        finally:
            release_lock(paths)
            self._detach_log(handler)
        return code

    def update(self, tag: str, *, force: bool = False) -> int:
        paths = self.paths
        base = paths.base_dir
        current = current_version(base)
        target = normalize_version(tag)
        if not TAG_RE.match(tag) or not target or not STRICT_TAG_RE.match(tag.lstrip("v")):
            self._finish("failed", f"Tag no válido: {tag!r}", error="Tag no válido")
            return 1
        self._set(to_version=target, target=tag)
        if not force and not is_newer(target, current):
            self._finish(
                "failed",
                f"La versión {target} no es más nueva que la instalada ({current}).",
                error="No hay actualización disponible",
            )
            return 1

        backup_id: str | None = None
        deps_changed = False
        swapped = False
        staging_src: Path | None = None
        try:
            # 1) Descarga y extracción segura
            self._set(phase="downloading", message=f"Descargando release {tag}…")
            if paths.staging_dir.exists():
                shutil.rmtree(paths.staging_dir, ignore_errors=True)
            paths.staging_dir.mkdir(parents=True, exist_ok=True)
            tarball = paths.staging_dir / "release.tar.gz"
            url = f"https://github.com/{self.repo}/archive/refs/tags/{tag}.tar.gz"
            download_tarball(url, tarball, token=self.token)
            staging_src = extract_release(tarball, paths.staging_dir)
            tar_version = normalize_version((staging_src / "VERSION").read_text(encoding="utf-8").strip())
            if tar_version != target:
                raise UpdateFailed(f"VERSION del release ({tar_version or '?'}) no coincide con el tag {tag}")
            self.log(f"Release {tag} descargado y extraído en staging")

            # 2) Backup obligatorio
            self._set(phase="backing_up", message="Creando copia de seguridad…")
            manifest = create_backup(
                paths,
                self.db_path,
                reason="pre-update",
                version=current,
                to_version=target,
                tag=tag,
                include_db=True,
                keep=self.keep_backups,
            )
            backup_id = manifest["id"]
            self._set(backup_id=backup_id)
            self.log(f"Backup creado: {backup_id}")

            # 3) Dependencias (sólo si cambian)
            self._set(phase="installing_deps", message="Revisando dependencias…")
            old_req = base / "requirements.txt"
            new_req = staging_src / "requirements.txt"
            deps_changed = (not old_req.is_file()) or old_req.read_bytes() != new_req.read_bytes()
            if deps_changed:
                self.log("requirements.txt ha cambiado; instalando dependencias nuevas…")
                if not self._pip_install(new_req):
                    raise UpdateFailed("pip install falló con los requirements nuevos")
            else:
                self.log("requirements.txt sin cambios; no se reinstalan dependencias")

            # 4) Validación sobre staging (sin tocar producción)
            self._set(phase="validating", message="Validando el código nuevo…")
            res = self._run(
                [str(paths.venv_python), "-m", "compileall", "-q", str(staging_src / "app"), str(staging_src / "ingest")],
                timeout=120,
            )
            if not self._ok(res):
                raise UpdateFailed("El código nuevo no compila")
            selfcheck_db = paths.staging_dir / "selfcheck.db"
            if self.db_path.is_file():
                _sqlite_copy(self.db_path, selfcheck_db)
            if not self._run_selfcheck(staging_src, selfcheck_db):
                raise UpdateFailed("La comprobación de humo (selfcheck) del código nuevo ha fallado")
            self.log("Validación del código nuevo superada")

            # 5) Swap del código y unidades
            self._set(phase="swapping", message="Instalando el código nuevo…")
            swap_code(staging_src, base)
            swapped = True
            self._render_units()

            # 6) Migraciones sobre la BD real
            self._set(phase="migrating", message="Aplicando migraciones…")
            if not self._run_migrations():
                raise UpdateFailed("Las migraciones de la BD han fallado")

            # 7) Reinicio y verificación de salud
            self._set(phase="restarting", message="Reiniciando el servicio…")
            self._restart_web()
            if not self.wait_healthy():
                raise UpdateFailed("siem-web no responde a /healthz tras el reinicio")

            self._set(to_version=target, backup_id=backup_id)
            self._finish("success", f"Actualizado de {current} a {target} (backup {backup_id}).")
            shutil.rmtree(paths.staging_dir, ignore_errors=True)
            return 0

        except UpdateFailed as exc:
            self.log(f"Fallo de actualización: {exc}", logging.ERROR)
            if swapped and backup_id is not None:
                rolled = self._rollback(backup_id, deps_changed=deps_changed)
                if rolled:
                    self._finish(
                        "rolled_back",
                        f"La actualización a {target} ha fallado; se ha restaurado la versión {current}.",
                        error=str(exc),
                    )
                else:
                    self._finish(
                        "failed",
                        f"La actualización a {target} ha fallado y el rollback automático no ha podido confirmar el servicio.",
                        error=f"{exc}; rollback incompleto (backup {backup_id})",
                    )
            else:
                self._finish("failed", f"La actualización a {target} ha fallado antes de modificar la instalación.", error=str(exc))
            return 1
        except Exception as exc:  # noqa: BLE001 (p. ej. red caída al descargar)
            self.log(f"Error inesperado durante la actualización: {type(exc).__name__}: {exc}", logging.ERROR)
            if swapped and backup_id is not None:
                rolled = self._rollback(backup_id, deps_changed=deps_changed)
                state = "rolled_back" if rolled else "failed"
                self._finish(state, f"La actualización a {target} ha fallado; se ha restaurado la versión anterior.", error=f"{type(exc).__name__}: {exc}")
            else:
                self._finish("failed", f"La actualización a {target} ha fallado antes de modificar la instalación.", error=f"{type(exc).__name__}: {exc}")
            return 1
        finally:
            if staging_src is not None:
                shutil.rmtree(paths.staging_dir, ignore_errors=True)

    def _rollback(self, backup_id: str, *, deps_changed: bool) -> bool:
        """Restaura código + BD del backup indicado, dependencias y servicio."""
        paths = self.paths
        base = paths.base_dir
        tar_path = paths.backups_dir / f"{backup_id}.tar.gz"
        db_backup = paths.backups_dir / f"{backup_id}.db"
        self.log(f"ROLLBACK al backup {backup_id}…", logging.ERROR)
        self._set(phase="rolling_back", message="Restaurando la versión anterior…")
        try:
            self._run(["systemctl", "stop", "siem-web.service"], timeout=60)
            restore_code_from_tar(tar_path, base)
            if db_backup.is_file():
                _sqlite_restore(db_backup, self.db_path)
            if deps_changed:
                self._pip_install(base / "requirements.txt")
            self._render_units()
            self._run_migrations()
            self._restart_web()
            healthy = self.wait_healthy()
            if not healthy:
                self.log("El servicio no responde tras el rollback", logging.ERROR)
            return healthy
        except Exception as exc:  # noqa: BLE001
            self.log(f"Error durante el rollback: {exc}", logging.ERROR)
            return False

    # -- restauración de backups -------------------------------------------

    def restore(self, backup_id: str, *, restore_db: bool = False) -> int:
        paths = self.paths
        base = paths.base_dir
        if not BACKUP_ID_RE.match(backup_id):
            self._finish("failed", "Identificador de backup no válido", error="Backup no válido")
            return 1
        manifest = next((m for m in list_backups(paths) if m.get("id") == backup_id), None)
        if manifest is None:
            self._finish("failed", f"El backup {backup_id} no existe", error="Backup no encontrado")
            return 1
        tar_path = paths.backups_dir / f"{backup_id}.tar.gz"
        db_backup = paths.backups_dir / f"{backup_id}.db"
        if restore_db and not db_backup.is_file():
            self._finish("failed", f"El backup {backup_id} no incluye base de datos", error="Backup sin BD")
            return 1

        current = current_version(base)
        self._set(action="restore", target=f"restore:{backup_id}", to_version=manifest.get("version") or None)

        # Copia del estado actual para poder deshacer la restauración
        self._set(phase="backing_up", message="Guardando copia del estado actual…")
        pre = create_backup(
            paths,
            self.db_path,
            reason="pre-restore",
            version=current,
            include_db=True,
            keep=self.keep_backups,
        )
        pre_id = pre["id"]
        self._set(backup_id=pre_id)
        self.log(f"Copia previa a la restauración: {pre_id}")

        try:
            self._set(phase="swapping", message=f"Restaurando backup {backup_id}…")
            self._run(["systemctl", "stop", "siem-web.service"], timeout=60)
            restore_code_from_tar(tar_path, base)
            self._apply_restored_state(restore_db_from=db_backup if restore_db else None)
            self._render_units()
            self._set(phase="restarting", message="Reiniciando el servicio…")
            self._restart_web()
            if not self.wait_healthy():
                raise UpdateFailed("siem-web no responde a /healthz tras restaurar")
            restored_version = current_version(base)
            self._set(to_version=restored_version)
            self._finish("success", f"Backup {backup_id} restaurado (versión {restored_version}{' + BD' if restore_db else ''}).")
            return 0
        except Exception as exc:  # noqa: BLE001
            self.log(f"Fallo al restaurar {backup_id}: {exc}", logging.ERROR)
            self._set(phase="rolling_back", message="Deshaciendo la restauración…")
            rolled = False
            try:
                pre_tar = paths.backups_dir / f"{pre_id}.tar.gz"
                pre_db = paths.backups_dir / f"{pre_id}.db"
                self._run(["systemctl", "stop", "siem-web.service"], timeout=60)
                restore_code_from_tar(pre_tar, base)
                self._apply_restored_state(restore_db_from=pre_db if pre_db.is_file() else None)
                self._render_units()
                self._restart_web()
                rolled = self.wait_healthy()
            except Exception as rexc:  # noqa: BLE001
                self.log(f"Error al deshacer la restauración: {rexc}", logging.ERROR)
            if rolled:
                self._finish(
                    "rolled_back",
                    f"No se pudo restaurar {backup_id}; se mantiene la versión anterior (copia {pre_id}).",
                    error=str(exc),
                )
            else:
                self._finish(
                    "failed",
                    f"Fallo al restaurar {backup_id} y al deshacer; revisa el servicio (copias: {pre_id}).",
                    error=str(exc),
                )
            return 1

    def _apply_restored_state(self, *, restore_db_from: Path | None) -> None:
        """Reinstala dependencias, restaura BD (si procede) y aplica migraciones."""
        paths = self.paths
        base = paths.base_dir
        if restore_db_from is not None and Path(restore_db_from).is_file():
            _sqlite_restore(Path(restore_db_from), self.db_path)
            self.log(f"Base de datos restaurada desde {Path(restore_db_from).name}")
        self._pip_install(base / "requirements.txt")
        res = self._run_migrations()
        if not res:
            raise UpdateFailed("Las migraciones de la base de datos restaurada han fallado")


# --------------------------------------------------------------------------- CLI


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Actualizador de SIEM-LXC (helper de siem-update.service)")
    parser.add_argument("--tag", default=None, help="Actualiza directamente a este tag (sin request.json)")
    parser.add_argument("--force", action="store_true", help="Permite reinstalar la misma versión")
    args = parser.parse_args(argv)

    updater = Updater()
    request = {"action": "update", "tag": args.tag} if args.tag else None
    return updater.run(request, force=args.force)


if __name__ == "__main__":
    raise SystemExit(main())
