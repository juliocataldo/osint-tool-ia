"""Clients and their routine settings, kept next to the saved investigations.

Security properties (all enforced here, not in the UI):

* A client is created DISABLED. Nothing runs for a client until someone enables
  it, and enabling needs an authorization reference (a contract, ticket or
  e-mail id that covers the OSINT scope). Fail secure: no reference, no run.
* Seeds are validated: short, plain characters only. No braces (they break the
  prompt templates), no newlines (prompt injection), bounded counts (cost).
* The file is written atomically, mode 0600. A corrupt file raises instead of
  being replaced by an empty one.
* Every enable, disable, delete and run is appended to an audit log. The log
  holds client ids and counts, never seeds, titles or links.

Seeds can identify people (executives, e-mail addresses). Keep them to what the
client's authorization covers.
"""
import json
import logging
import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

import store
from config import RobinConfig
from prompts import PRESETS

logger = logging.getLogger(__name__)

CLIENTS_FILE = "clients.json"
AUDIT_FILE = "audit.log"

MAX_CLIENTS = 50
MAX_SEEDS = 10
MAX_PRESETS = 3
MAX_JOBS = 20          # seeds x presets: one LLM investigation each
MAX_SEEN = 5000        # hashed source links kept for the monitoring diff
MIN_AUTH_REF_CHARS = 3
MAX_AUTH_REF_CHARS = 200

_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")
# Unicode letters and digits, plus a few characters real seeds need.
_SEED_RE = re.compile(r"^[\w.@\- ]{3,100}$")


class WatchlistError(ValueError):
    """A request the watchlist refuses; the message is safe to show a user."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _directory(directory=None, cfg: Optional[RobinConfig] = None) -> Path:
    return store.resolve_dir(directory, cfg)


def slugify(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", (name or "").lower()).strip("-")[:40].strip("-")
    if not _ID_RE.match(slug):
        raise WatchlistError("The client name must contain letters or digits.")
    return slug


def validate_seeds(seeds) -> List[str]:
    cleaned, seen = [], set()
    for raw in seeds or []:
        seed = re.sub(r"\s+", " ", str(raw)).strip()
        if not seed:
            continue
        if not _SEED_RE.match(seed):
            raise WatchlistError(
                "Seed {!r} is not allowed: use 3-100 letters, digits, spaces and . @ - _ only."
                .format(seed[:40]))
        if seed.lower() not in seen:
            seen.add(seed.lower())
            cleaned.append(seed)
    if not cleaned:
        raise WatchlistError("Add at least one seed (a domain, brand or product name).")
    if len(cleaned) > MAX_SEEDS:
        raise WatchlistError("At most {} seeds per client.".format(MAX_SEEDS))
    return cleaned


def validate_presets(presets) -> List[str]:
    cleaned = []
    for key in presets or []:
        if key not in PRESETS:
            raise WatchlistError("Unknown preset: {!r}.".format(str(key)[:40]))
        if key not in cleaned:
            cleaned.append(key)
    if not cleaned:
        raise WatchlistError("Pick at least one preset.")
    if len(cleaned) > MAX_PRESETS:
        raise WatchlistError("At most {} presets per client.".format(MAX_PRESETS))
    return cleaned


def clean_authorization_ref(ref) -> str:
    ref = re.sub(r"\s+", " ", str(ref or "")).strip()
    return ref[:MAX_AUTH_REF_CHARS]


def has_authorization(client: dict) -> bool:
    return len(clean_authorization_ref(client.get("authorization_ref"))) >= MIN_AUTH_REF_CHARS


# ---------- storage ----------

def _clients_path(directory: Path) -> Path:
    return directory / CLIENTS_FILE


def load_clients(directory=None, cfg: Optional[RobinConfig] = None) -> Dict[str, dict]:
    path = _clients_path(_directory(directory, cfg))
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        # Do not return {}: the next save would overwrite the real file.
        raise WatchlistError("{} is unreadable ({}). Fix or move it; nothing was changed."
                             .format(CLIENTS_FILE, type(exc).__name__)) from exc
    clients = data.get("clients") if isinstance(data, dict) else None
    if not isinstance(clients, dict):
        raise WatchlistError("{} has an unexpected shape; nothing was changed.".format(CLIENTS_FILE))
    return clients


def _save_all(clients: Dict[str, dict], directory: Path) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".clients-", suffix=".tmp", dir=str(directory))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump({"version": 1, "clients": clients}, handle, indent=2)
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, _clients_path(directory))
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def audit(event: str, client_id: str, directory=None, cfg: Optional[RobinConfig] = None,
          **fields) -> None:
    """Append one audit line. Only scalar values; never seeds, titles or links."""
    safe = {k: v for k, v in fields.items() if isinstance(v, (str, int, float, bool)) or v is None}
    line = json.dumps({"ts": _now(), "event": event, "client": client_id, **safe})
    try:
        d = _directory(directory, cfg)
        d.mkdir(parents=True, exist_ok=True)
        with (d / AUDIT_FILE).open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")
    except OSError as exc:
        logger.warning("Could not write the audit log (%s).", type(exc).__name__)


# ---------- operations ----------

def save_client(client_id: str, name: str, seeds, presets, authorization_ref="",
                directory=None, cfg: Optional[RobinConfig] = None) -> dict:
    """Create a client (disabled) or update one, keeping its switches and state."""
    if not _ID_RE.match(client_id or ""):
        raise WatchlistError("Invalid client id.")
    name = re.sub(r"\s+", " ", str(name or "")).strip()[:80]
    if not name:
        raise WatchlistError("The client needs a name.")
    seeds = validate_seeds(seeds)
    presets = validate_presets(presets)
    if len(seeds) * len(presets) > MAX_JOBS:
        raise WatchlistError(
            "{} seeds x {} presets is {} investigations; the limit is {}. Remove some."
            .format(len(seeds), len(presets), len(seeds) * len(presets), MAX_JOBS))

    d = _directory(directory, cfg)
    clients = load_clients(d)
    existing = clients.get(client_id)
    if existing is None and len(clients) >= MAX_CLIENTS:
        raise WatchlistError("At most {} clients.".format(MAX_CLIENTS))

    client = dict(existing or {
        "id": client_id, "created_at": _now(), "enabled": False, "monitoring": False,
        "seen": [], "last_run": None,
    })
    client.update(name=name, seeds=seeds, presets=presets,
                  authorization_ref=clean_authorization_ref(authorization_ref),
                  updated_at=_now())
    if client["enabled"] and not has_authorization(client):
        client["enabled"] = False  # an enabled client can never lose its authorization
        audit("auto_disabled_no_authorization", client_id, d)
    clients[client_id] = client
    _save_all(clients, d)
    audit("saved" if existing else "created", client_id, d)
    return client


def set_enabled(client_id: str, enabled: bool, directory=None,
                cfg: Optional[RobinConfig] = None) -> dict:
    d = _directory(directory, cfg)
    clients = load_clients(d)
    client = clients.get(client_id)
    if client is None:
        raise WatchlistError("Unknown client.")
    if enabled and not has_authorization(client):
        audit("enable_refused_no_authorization", client_id, d)
        raise WatchlistError(
            "Enter the authorization reference (contract, ticket or e-mail id) "
            "that covers this OSINT scope before enabling the client.")
    client["enabled"] = bool(enabled)
    client["updated_at"] = _now()
    _save_all(clients, d)
    audit("enabled" if enabled else "disabled", client_id, d)
    return client


def set_monitoring(client_id: str, monitoring: bool, directory=None,
                   cfg: Optional[RobinConfig] = None) -> dict:
    d = _directory(directory, cfg)
    clients = load_clients(d)
    client = clients.get(client_id)
    if client is None:
        raise WatchlistError("Unknown client.")
    client["monitoring"] = bool(monitoring)
    if not monitoring:
        client["seen"] = []  # leaving monitoring forgets the baseline
    client["updated_at"] = _now()
    _save_all(clients, d)
    audit("monitoring_on" if monitoring else "monitoring_off", client_id, d)
    return client


def delete_client(client_id: str, directory=None, cfg: Optional[RobinConfig] = None) -> None:
    d = _directory(directory, cfg)
    clients = load_clients(d)
    if clients.pop(client_id, None) is None:
        raise WatchlistError("Unknown client.")
    _save_all(clients, d)
    audit("deleted", client_id, d)


def record_run(client_id: str, summary: dict, seen_hashes: Optional[List[str]] = None,
               directory=None, cfg: Optional[RobinConfig] = None) -> None:
    """Store the run's counts and, in monitoring mode, the updated baseline."""
    d = _directory(directory, cfg)
    clients = load_clients(d)
    client = clients.get(client_id)
    if client is None:
        return
    client["last_run"] = summary
    if seen_hashes is not None:
        client["seen"] = list(seen_hashes)[-MAX_SEEN:]
    _save_all(clients, d)
