"""Локальная панель kyrsach со встроенным каталогом сайтов.

Установка пакетов: python kyrsach.py --install-deps
Запуск панели: python kyrsach.py
"""

from __future__ import annotations

import hmac
import ipaddress
import json
import os
import re
import secrets
import socket
import sqlite3
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeoutError
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from difflib import SequenceMatcher
from functools import cache
from pathlib import Path
from typing import Any, Callable, Iterable, Literal
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request as URLRequest, urlopen
from xml.sax.saxutils import escape

APP_REQUIREMENTS = (
    "fastapi>=0.115,<1",
    "huawei-lte-api>=1.10,<2",
    "python-dotenv>=1.0,<2",
    "uvicorn[standard]>=0.34,<1",
)

if __name__ == "__main__" and sys.argv[1:] == ["--install-deps"]:
    command = [sys.executable, "-m", "pip", "install"]
    if sys.prefix == sys.base_prefix:
        command.append("--user")
    raise SystemExit(subprocess.call([*command, *APP_REQUIREMENTS]))

try:
    import uvicorn
    from fastapi import Depends, FastAPI, HTTPException, Request
    from fastapi.responses import HTMLResponse, JSONResponse
    from pydantic import BaseModel, Field
except ModuleNotFoundError:
    if __name__ == "__main__":
        raise SystemExit("Установи пакеты командой python kyrsach.py --install-deps.") from None
    raise


# Настройки приложения

try:
    from dotenv import load_dotenv
except ImportError:  # pragma: no cover
    load_dotenv = None


ROOT_DIR = Path(__file__).resolve().parent
DATA_DIR = ROOT_DIR / "data"

if load_dotenv is not None:
    load_dotenv(ROOT_DIR / ".env")


def _int_env(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


def _bool_env(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    root_dir: Path = ROOT_DIR
    data_dir: Path = DATA_DIR
    router_url: str = os.getenv("HUAWEI_URL", "http://192.168.8.1/")
    router_username: str = os.getenv("HUAWEI_USERNAME", "admin")
    router_password: str = os.getenv("HUAWEI_PASSWORD", "")
    admin_password: str = os.getenv("SMARTDPI_ADMIN_PASSWORD", "admin")
    host: str = os.getenv("SMARTDPI_HOST", "127.0.0.1")
    port: int = _int_env("SMARTDPI_PORT", 8000)
    router_timeout: int = _int_env("HUAWEI_TIMEOUT", 8)
    max_router_rules: int = _int_env("HUAWEI_MAX_URL_RULES", 16)
    full_site_blocking: bool = _bool_env("HUAWEI_FULL_SITE_BLOCKING", True)
    max_ip_filter_rules: int = _int_env("HUAWEI_MAX_IP_RULES", 16)
    dns_timeout: int = _int_env("HUAWEI_DNS_TIMEOUT", 4)
    dns_refresh_seconds: int = _int_env("HUAWEI_DNS_REFRESH_SECONDS", 300)
    lmstudio_url: str = os.getenv("LMSTUDIO_URL", "http://127.0.0.1:1234").rstrip("/")
    lmstudio_model: str = os.getenv("LMSTUDIO_MODEL", "").strip()
    lmstudio_api_token: str = os.getenv("LMSTUDIO_API_TOKEN", "")
    lmstudio_connect_timeout: int = _int_env("LMSTUDIO_CONNECT_TIMEOUT", 5)
    lmstudio_timeout: int = _int_env("LMSTUDIO_TIMEOUT", 120)


settings = Settings()


# Проверка доменов

DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", re.IGNORECASE)


def normalize_domain(value: str) -> str:
    """Return a canonical hostname; reject IP literals and malformed hosts."""
    if not isinstance(value, str):
        raise ValueError("Домен должен быть строкой")
    raw = value.strip()
    if not raw:
        raise ValueError("Домен не может быть пустым")

    try:
        parsed = urlparse(raw if "://" in raw else f"//{raw}", scheme="")
    except ValueError as exc:
        raise ValueError(f"Некорректный домен: {value}") from exc
    domain = (parsed.hostname or "").rstrip(".").lower()
    if domain.startswith("www."):
        domain = domain[4:]
    try:
        domain = domain.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(f"Некорректный домен: {value}") from exc

    try:
        ipaddress.ip_address(domain)
    except ValueError:
        pass
    else:
        raise ValueError("Нужен домен сайта, а не IP-адрес")

    labels = domain.split(".")
    if (
        len(domain) > 253
        or len(labels) < 2
        or any(not DOMAIN_LABEL_RE.fullmatch(label) for label in labels)
    ):
        raise ValueError(f"Некорректный домен: {value}")
    return domain


# Правила и журнал в SQLite

DB_PATH = settings.data_dir / "smartdpi.db"


def iso_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _connect() -> sqlite3.Connection:
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DB_PATH, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def init_db() -> None:
    with _connect() as connection:
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS policies (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                category TEXT NOT NULL,
                action TEXT NOT NULL DEFAULT 'block',
                duration_minutes INTEGER,
                created_at TEXT NOT NULL,
                expires_at TEXT,
                status TEXT NOT NULL DEFAULT 'active',
                domains_json TEXT NOT NULL,
                classifications_json TEXT NOT NULL,
                router_applied INTEGER NOT NULL DEFAULT 0,
                router_error TEXT
            );

            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                event TEXT NOT NULL,
                details_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS app_state (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            """
        )


def _row_to_policy(row: sqlite3.Row) -> dict[str, Any]:
    result = dict(row)
    result["domains"] = json.loads(result.pop("domains_json"))
    result["classifications"] = json.loads(result.pop("classifications_json"))
    result["router_applied"] = bool(result["router_applied"])
    return result


def insert_policy(
    *,
    category: str,
    action: str,
    duration_minutes: int | None,
    created_at: str,
    expires_at: str | None,
    domains: list[str],
    classifications: list[dict[str, Any]],
) -> dict[str, Any]:
    with _connect() as connection:
        cursor = connection.execute(
            """
            INSERT INTO policies
                (category, action, duration_minutes, created_at, expires_at,
                 status, domains_json, classifications_json)
            VALUES (?, ?, ?, ?, ?, 'active', ?, ?)
            """,
            (
                category,
                action,
                duration_minutes,
                created_at,
                expires_at,
                json.dumps(domains, ensure_ascii=False),
                json.dumps(classifications, ensure_ascii=False),
            ),
        )
        policy_id = cursor.lastrowid
    policy = get_policy(int(policy_id))
    assert policy is not None
    return policy


def get_policy(policy_id: int) -> dict[str, Any] | None:
    with _connect() as connection:
        row = connection.execute("SELECT * FROM policies WHERE id = ?", (policy_id,)).fetchone()
    return _row_to_policy(row) if row else None


def list_policies() -> list[dict[str, Any]]:
    with _connect() as connection:
        rows = connection.execute("SELECT * FROM policies ORDER BY id DESC").fetchall()
    return [_row_to_policy(row) for row in rows]


def expire_due_policies() -> list[int]:
    now = iso_now()
    with _connect() as connection:
        rows = connection.execute(
            "SELECT id FROM policies WHERE status = 'active' AND expires_at IS NOT NULL AND expires_at <= ?",
            (now,),
        ).fetchall()
        if rows:
            connection.execute(
                "UPDATE policies SET status = 'expired' WHERE status = 'active' AND expires_at IS NOT NULL AND expires_at <= ?",
                (now,),
            )
    return [int(row["id"]) for row in rows]


def cancel_policy(policy_id: int) -> dict[str, Any] | None:
    with _connect() as connection:
        connection.execute(
            "UPDATE policies SET status = 'cancelled' WHERE id = ? AND status = 'active'",
            (policy_id,),
        )
    return get_policy(policy_id)


def cancel_all_active_policies() -> list[int]:
    """Cancel all active application block policies in one transaction."""
    with _connect() as connection:
        connection.execute("BEGIN IMMEDIATE")
        rows = connection.execute(
            "SELECT id FROM policies WHERE status = 'active' AND action = 'block'"
        ).fetchall()
        if rows:
            connection.execute(
                "UPDATE policies SET status = 'cancelled' WHERE status = 'active' AND action = 'block'"
            )
    return [int(row["id"]) for row in rows]


def active_block_domains() -> list[str]:
    now = iso_now()
    domains: set[str] = set()
    with _connect() as connection:
        rows = connection.execute(
            """
            SELECT domains_json FROM policies
            WHERE status = 'active' AND action = 'block'
              AND (expires_at IS NULL OR expires_at > ?)
            """,
            (now,),
        ).fetchall()
    for row in rows:
        domains.update(json.loads(row["domains_json"]))
    return sorted(domains)


def set_router_result(success: bool, error: str | None = None) -> None:
    with _connect() as connection:
        connection.execute(
            "UPDATE policies SET router_applied = ?, router_error = ? WHERE status = 'active'",
            (1 if success else 0, error),
        )


def add_audit(event: str, details: dict[str, Any] | None = None) -> None:
    with _connect() as connection:
        connection.execute(
            "INSERT INTO audit_log (created_at, event, details_json) VALUES (?, ?, ?)",
            (iso_now(), event, json.dumps(details or {}, ensure_ascii=False)),
        )


def list_audit(limit: int = 50) -> list[dict[str, Any]]:
    with _connect() as connection:
        rows = connection.execute(
            "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    result = []
    for row in rows:
        item = dict(row)
        item["details"] = json.loads(item.pop("details_json"))
        result.append(item)
    return result


def get_state(key: str, default: str | None = None) -> str | None:
    with _connect() as connection:
        row = connection.execute("SELECT value FROM app_state WHERE key = ?", (key,)).fetchone()
    return str(row["value"]) if row else default


def set_state(key: str, value: str) -> None:
    with _connect() as connection:
        connection.execute(
            "INSERT INTO app_state(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, value),
        )


# Обмен с Huawei B315 и DNS

class RouterError(RuntimeError):
    """Ошибка, которую можно показать администратору."""


@dataclass
class RouterSnapshot:
    switch: dict[str, Any]
    filters: dict[str, Any]
    ip_filters: dict[str, Any]


def build_blacklist_payload(domains: list[str]) -> dict[str, Any]:
    """Точный формат payload из штатного js/urlfilter.js Huawei."""
    return {
        "urlfilterpolicy": 0,
        "urlfilters": {
            "urlfilter": [
                {"value": domain, "status": 1}
                for domain in domains
            ]
        },
    }


def resolve_domain_ips(domains: Iterable[str]) -> tuple[list[str], dict[str, str]]:
    """Resolve IPv4 addresses used by the router's full-site fallback.

    The B315 URL filter cannot express a path wildcard.  Its IP filter can
    block every port, so the application resolves the current A records and
    sends those addresses to the router as a second blocking layer.
    """
    def resolve_with_nslookup(domain: str) -> list[str]:
        """Use the Windows resolver with a real process timeout."""
        try:
            completed = subprocess.run(
                ["nslookup.exe", "-type=A", domain],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=max(1, settings.dns_timeout),
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                check=False,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
            if isinstance(exc, subprocess.TimeoutExpired):
                raise TimeoutError from exc
            raise OSError("nslookup.exe is unavailable") from exc

        # Only parse addresses after the answer's Name line; the first
        # Address line in nslookup output is the DNS server itself.
        answer_started = False
        addresses: set[str] = set()
        for line in completed.stdout.splitlines():
            if re.match(r"^\s*Name\s*:", line, re.IGNORECASE):
                answer_started = True
                continue
            if answer_started and (
                re.search(r"\bAddress(?:es)?\s*:", line, re.IGNORECASE)
                or line.startswith(" ")
                or line.startswith("\t")
            ):
                for candidate in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", line):
                    try:
                        if ipaddress.ip_address(candidate).version == 4:
                            addresses.add(candidate)
                    except ValueError:
                        continue
        if not addresses:
            raise OSError("IPv4 address was not returned by DNS")
        return sorted(addresses)

    def resolve_with_system(domain: str) -> list[str]:
        """Use Windows' configured DNS client before the slower nslookup CLI."""
        records = socket.getaddrinfo(
            domain,
            443,
            family=socket.AF_INET,
            type=socket.SOCK_STREAM,
        )
        addresses = sorted({record[4][0] for record in records})
        if not addresses:
            raise OSError("IPv4 address was not returned by DNS")
        return addresses

    def resolve_one(domain: str) -> tuple[str, list[str], str | None]:
        try:
            # getaddrinfo uses the configured Windows DNS client and is often
            # faster/more reliable than nslookup when a tunnel adapter has a
            # slow first DNS server. Keep nslookup as a fallback for hosts the
            # system resolver cannot answer.
            addresses_for_domain = resolve_with_system(domain)
            return domain, addresses_for_domain, None
        except (OSError, socket.gaierror) as system_error:
            try:
                addresses_for_domain = resolve_with_nslookup(domain)
                return domain, addresses_for_domain, None
            except TimeoutError:
                return domain, [], f"DNS timeout ({settings.dns_timeout}s)"
            except (OSError, socket.gaierror) as nslookup_error:
                error = str(nslookup_error) or str(system_error)
                return domain, [], error or "DNS lookup failed"

    addresses: set[str] = set()
    errors: dict[str, str] = {}
    unique_domains = sorted(set(domains))
    if not unique_domains:
        return [], {}

    # Resolve in parallel and impose an application-level deadline. Windows'
    # resolver does not provide a per-call timeout for getaddrinfo().
    executor = ThreadPoolExecutor(max_workers=min(16, len(unique_domains)))
    futures = {
        executor.submit(resolve_one, domain): domain
        for domain in unique_domains
    }
    total_timeout = 2 * max(1, settings.dns_timeout)
    deadline = time.monotonic() + total_timeout
    try:
        for future, domain in futures.items():
            remaining = max(0.0, deadline - time.monotonic())
            try:
                resolved_domain, domain_addresses, error = future.result(timeout=remaining)
            except FutureTimeoutError:
                errors[domain] = f"DNS timeout ({total_timeout}s)"
                continue
            if error:
                errors[resolved_domain] = error
            else:
                addresses.update(domain_addresses)
    finally:
        executor.shutdown(wait=False, cancel_futures=True)

    return sorted(addresses, key=lambda value: tuple(int(part) for part in value.split("."))), errors


def _normalise_ip_filters(response: dict[str, Any] | None) -> list[dict[str, Any]]:
    if not response:
        return []
    container = response.get("IPFilters") or {}
    if not isinstance(container, dict):
        return []
    filters = container.get("IPFilter")
    if filters is None:
        return []
    if isinstance(filters, list):
        return [dict(item) for item in filters if isinstance(item, dict)]
    return [dict(filters)] if isinstance(filters, dict) else []


def _canonical_ip_filter(rule: dict[str, Any]) -> str:
    normalized = dict(rule)
    # B315 reads an empty range end back as the start address. Treat that
    # router-normalized representation as the same rule we submitted.
    for start, end in (
        ("LanIPFilterLanStartAddress", "LanIPFilterLanEndAddress"),
        ("LanIPFilterWanStartAddress", "LanIPFilterWanEndAddress"),
    ):
        if not normalized.get(end) or str(normalized.get(end)) == str(normalized.get(start)):
            normalized[end] = ""

    fields = (
        "LanIPFilterProtocol",
        "LanIPFilterStatus",
        "LanIPFilterLanStartAddress",
        "LanIPFilterLanEndAddress",
        "LanIPFilterLanStartPort",
        "LanIPFilterLanEndPort",
        "LanIPFilterWanStartAddress",
        "LanIPFilterWanEndAddress",
        "LanIPFilterWanStartPort",
        "LanIPFilterWanEndPort",
        "LanIPFilterSrcStartIPMask",
        "LanIPFilterDestStartIPMask",
        "LanIPFilterPolicy",
    )
    return "|".join(str(normalized.get(field, "")) for field in fields)


def build_ip_filter_source_scope(
    lan_ip_filter_config: dict[str, Any],
    dhcp_settings: dict[str, Any],
) -> dict[str, str]:
    """Return the source range required by this B315 firmware's IP filter."""
    if str(lan_ip_filter_config.get("wan", "0")) != "1":
        raise ValueError("прошивка не включает фильтрацию по WAN-адресу")

    if str(lan_ip_filter_config.get("lan_enable", "1")) == "0":
        return {"lan_start_address": "0.0.0.0", "lan_mask": "4"}

    try:
        lan_address = ipaddress.IPv4Address(dhcp_settings["DhcpIPAddress"])
        netmask = ipaddress.IPv4Address(dhcp_settings["DhcpLanNetmask"])
        network = ipaddress.IPv4Network(f"{lan_address}/{netmask}", strict=False)
    except (KeyError, ipaddress.AddressValueError, ipaddress.NetmaskValueError) as exc:
        raise ValueError("не удалось прочитать IPv4-адрес и маску LAN DHCP") from exc

    # The B315 WebUI encodes wildcard masks as a count of trailing `*`
    # octets, so only byte-aligned subnet masks can be represented exactly.
    if network.prefixlen % 8:
        raise ValueError(
            f"маска LAN /{network.prefixlen} не представима фильтром B315 без расширения диапазона"
        )

    return {
        "lan_start_address": str(network.network_address),
        "lan_mask": str((32 - network.prefixlen) // 8),
    }


def build_ip_blacklist_rule(
    address: str,
    *,
    lan_start_address: str,
    lan_mask: str | int,
) -> dict[str, str]:
    """Build a B315 rule for every port from the configured LAN to one IPv4."""
    parsed = ipaddress.ip_address(address)
    if parsed.version != 4:
        raise ValueError(f"Only IPv4 is supported by the B315 fallback: {address}")
    lan_address = ipaddress.IPv4Address(lan_start_address)
    parsed_lan_mask = int(lan_mask)
    if not 0 <= parsed_lan_mask <= 4:
        raise ValueError(f"Invalid B315 LAN wildcard mask: {lan_mask}")

    return {
        "LanIPFilterProtocol": "0",  # TCP and UDP
        "LanIPFilterStatus": "1",
        "LanIPFilterLanStartAddress": str(lan_address),
        "LanIPFilterLanEndAddress": "",
        "LanIPFilterLanStartPort": "1",
        "LanIPFilterLanEndPort": "65535",
        "LanIPFilterWanStartAddress": str(parsed),
        "LanIPFilterWanEndAddress": "",
        "LanIPFilterWanStartPort": "1",
        "LanIPFilterWanEndPort": "65535",
        "LanIPFilterSrcStartIPMask": str(parsed_lan_mask),
        "LanIPFilterDestStartIPMask": "0",
        "LanIPFilterPolicy": "0",  # blacklist
    }


def build_ip_blacklist_payload(
    addresses: Iterable[str],
    preserved_filters: Iterable[dict[str, Any]] = (),
    policy: str | int = "0",
    *,
    lan_start_address: str | None = None,
    lan_mask: str | int | None = None,
) -> dict[str, Any]:
    """Build the exact XML-object shape used by ``lanipfilter.js``."""
    rules: list[dict[str, Any]] = [dict(rule) for rule in preserved_filters]
    existing = {_canonical_ip_filter(rule) for rule in rules}

    for address in addresses:
        if lan_start_address is None or lan_mask is None:
            raise ValueError("B315 LAN filter scope is required when adding IP rules")
        rule = build_ip_blacklist_rule(
            address,
            lan_start_address=lan_start_address,
            lan_mask=lan_mask,
        )
        if _canonical_ip_filter(rule) not in existing:
            rules.append(rule)
            existing.add(_canonical_ip_filter(rule))

    return {
        "FireWallLanIPFilterPolicy": int(policy),
        "IPFilters": {"IPFilter": rules},
    }


def _as_bool(value: Any, default: bool = False) -> bool:
    try:
        return bool(int(value))
    except (TypeError, ValueError):
        return default


class HuaweiB315Client:
    def __init__(self) -> None:
        self._connection_class: Any | None = None
        self._client_class: Any | None = None

    def _load_library(self) -> tuple[Any, Any]:
        if self._connection_class is None or self._client_class is None:
            try:
                from huawei_lte_api.Client import Client
                from huawei_lte_api.Connection import Connection
            except ImportError as exc:  # pragma: no cover
                raise RouterError(
                    "Не установлен huawei-lte-api. Выполни .\\setup.ps1"
                ) from exc
            self._connection_class = Connection
            self._client_class = Client
        return self._connection_class, self._client_class

    def _run(self, operation: Callable[[Any], Any]) -> Any:
        if not settings.router_password:
            raise RouterError("Не задан HUAWEI_PASSWORD в файле .env")

        connection_class, client_class = self._load_library()
        try:
            with connection_class(
                settings.router_url,
                username=settings.router_username,
                password=settings.router_password,
                timeout=settings.router_timeout,
            ) as connection:
                return operation(client_class(connection))
        except RouterError:
            raise
        except Exception as exc:
            message = str(exc).strip() or exc.__class__.__name__
            raise RouterError(f"Huawei API: {message}") from exc

    def snapshot(self) -> RouterSnapshot:
        def operation(client: Any) -> RouterSnapshot:
            return RouterSnapshot(
                switch=client.security.get_firewall_switch(),
                filters=client.security.url_filter(),
                ip_filters=client.security.lan_ip_filter(),
            )

        return self._run(operation)

    def _set_url_filter(self, security: Any, payload: dict[str, Any]) -> Any:
        setter = getattr(security, "set_url_filter", None)
        if setter is not None:
            return setter(payload)

        # Совместимость со старыми версиями huawei-lte-api.
        session = getattr(security, "_session", None)
        if session is None:
            raise RouterError(
                "Установленная версия huawei-lte-api не умеет записывать URL-фильтр"
            )
        return session.post_set("security/url-filter", payload)

    def _set_lan_ip_filter(self, security: Any, payload: dict[str, Any]) -> Any:
        # Match the B315 WebUI: it posts raw XML with jQuery's default form
        # content type (not application/xml).
        session = getattr(security, "_session", None)
        if session is None:
            raise RouterError(
                "Установленная версия huawei-lte-api не умеет записывать IP-фильтр"
            )

        def xml_node(name: str, value: Any) -> str:
            if isinstance(value, dict):
                children = "".join(xml_node(key, item) for key, item in value.items())
                return f"<{name}>{children}</{name}>"
            if isinstance(value, list):
                return "".join(xml_node(name, item) for item in value)
            return f"<{name}>{escape(str(value))}</{name}>"

        xml = '<?xml version="1.0" encoding="UTF-8"?>' + xml_node("request", payload)
        headers = {"Content-Type": "application/x-www-form-urlencoded; charset=UTF-8"}
        tokens = getattr(session, "request_verification_tokens", [])
        if tokens:
            token = tokens.pop(0) if len(tokens) > 1 else tokens[0]
            headers["__RequestVerificationToken"] = token

        response = session.requests_session.post(
            session._build_final_url("security/lan-ip-filter"),
            data=xml.encode("utf-8"),
            headers=headers,
            timeout=session.timeout,
        )
        response.raise_for_status()

        if "__RequestVerificationTokenone" in response.headers:
            tokens.append(response.headers["__RequestVerificationTokenone"])
            if "__RequestVerificationTokentwo" in response.headers:
                tokens.append(response.headers["__RequestVerificationTokentwo"])
        elif "__RequestVerificationToken" in response.headers:
            tokens.append(response.headers["__RequestVerificationToken"])

        data = session._process_response_data(response)
        return session._check_response_status(data)

    def apply_blacklist(
        self,
        domains: list[str],
        *,
        resolved_ips: list[str] | None = None,
        previous_managed_ip_filters: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        unique_domains = sorted(set(domains))
        if len(unique_domains) > settings.max_router_rules:
            raise RouterError(
                f"Huawei B315 поддерживает максимум {settings.max_router_rules} доменов"
            )

        payload = build_blacklist_payload(unique_domains)
        resolved_ips = sorted(set(resolved_ips or [])) if settings.full_site_blocking else []
        previous_managed_ip_filters = previous_managed_ip_filters or []

        def operation(client: Any) -> dict[str, Any]:
            security = client.security
            current_switch = security.get_firewall_switch()
            current_ip_response = security.lan_ip_filter()
            current_ip_filters = _normalise_ip_filters(current_ip_response)
            previous_managed = {
                _canonical_ip_filter(rule)
                for rule in previous_managed_ip_filters
            }
            preserved_ip_filters = [
                rule
                for rule in current_ip_filters
                if _canonical_ip_filter(rule) not in previous_managed
            ]
            warnings: list[str] = []
            source_scope: dict[str, str] | None = None
            if resolved_ips:
                try:
                    web_config = client.config_web_ui_cfg.config().get("config", {})
                    lan_ip_filter_config = web_config.get("lanipfilter", {})
                    dhcp_settings = client.dhcp.settings()
                    source_scope = build_ip_filter_source_scope(
                        lan_ip_filter_config,
                        dhcp_settings,
                    )
                except Exception as exc:
                    warnings.append(f"Полный IP-режим не настроен: {exc}")

            candidate_ip_filters: list[dict[str, str]] = []
            if source_scope is not None:
                try:
                    candidate_ip_filters = [
                        build_ip_blacklist_rule(address, **source_scope)
                        for address in resolved_ips
                    ]
                except (TypeError, ValueError) as exc:
                    source_scope = None
                    warnings.append(f"Полный IP-режим не настроен: {exc}")

            combined_ip_filters = list(preserved_ip_filters)
            known_ip_filters = {
                _canonical_ip_filter(rule) for rule in combined_ip_filters
            }
            new_managed_ip_filters: list[dict[str, str]] = []
            for rule in candidate_ip_filters:
                canonical = _canonical_ip_filter(rule)
                if canonical not in known_ip_filters:
                    combined_ip_filters.append(rule)
                    known_ip_filters.add(canonical)
                    new_managed_ip_filters.append(rule)

            black_count = sum(
                str(rule.get("LanIPFilterPolicy", "0")) == "0"
                for rule in combined_ip_filters
            )
            update_ip_filter = True
            if black_count > settings.max_ip_filter_rules:
                update_ip_filter = False
                warnings.append(
                    "IP-фильтр не обновлён: требуется "
                    f"{black_count} чёрных правил Huawei, доступно "
                    f"{settings.max_ip_filter_rules}. Уменьши список доменов "
                    "или отключи HUAWEI_FULL_SITE_BLOCKING."
                )

            self._set_url_filter(security, payload)

            ip_filter_enabled = _as_bool(
                current_switch.get("FirewallIPFilterSwitch")
            )
            ip_filter_changed = bool(previous_managed_ip_filters or candidate_ip_filters)
            applied_managed_ip_filters = [dict(rule) for rule in previous_managed_ip_filters]
            if ip_filter_changed and update_ip_filter:
                ip_policy = (current_ip_response or {}).get(
                    "FirewallIpFilterPolicy", "0"
                )
                try:
                    ip_payload = build_ip_blacklist_payload(
                        (),
                        preserved_filters=combined_ip_filters,
                        policy=ip_policy,
                    )
                    self._set_lan_ip_filter(security, ip_payload)
                    ip_filter_enabled = bool(combined_ip_filters)
                    applied_managed_ip_filters = new_managed_ip_filters
                except Exception as exc:
                    warnings.append(f"IP-фильтр Huawei не обновлён: {exc}")

            # Preserve other Huawei switches while enabling the URL filter.
            security.set_firewall_switch(
                firewall=True,
                ip_filter=ip_filter_enabled,
                wan_ping_filter=_as_bool(current_switch.get("FirewallWanPortPingSwitch")),
                url_filter=bool(unique_domains),
                mac_filter=_as_bool(current_switch.get("firewallmacfilterswitch")),
            )

            return {
                "payload": payload,
                "switch": security.get_firewall_switch(),
                "filters": security.url_filter(),
                "ip_filters": security.lan_ip_filter(),
                "managed_ip_filters": applied_managed_ip_filters,
                "resolved_ips": resolved_ips,
                "ip_filter_complete": not warnings,
                "ip_filter_warning": "; ".join(warnings) if warnings else None,
            }

        return self._run(operation)


# Подбор сайтов через LM Studio

MAX_AI_DOMAINS = 16
MAX_MODEL_SITES = MAX_AI_DOMAINS
COMPACT_CATALOG_DOMAINS = 6
GROUP_WEIGHTS = {"russia": 0.5, "foreign": 0.3}
GROUP_LIMITS = {"russia": 5, "foreign": 3}
MODEL_PROMPT = """Ты подбираешь сайты для временной блокировки по запросу пользователя.
Выбирай только подходящие домены из каталога, приложенного ниже. Не придумывай домены и не добавляй неподходящие сайты ради количества.
Верни не более 16 уникальных доменов. Указывай только доменное имя без протокола, www, пути, порта и IP-адреса.
При одинаковой релевантности предпочитай российские сайты. Приложение само применит ограничения по группам.
СМИ — это новостные издания. Для запроса о киберспортивных СМИ используй категорию «Сайт киберспорта», а не «Новости спорта».
Ответь только корректным JSON-объектом с единственным полем sites — массивом строк с доменами. Не добавляй пояснения, Markdown или другие поля.
Если подходящих сайтов нет, верни строго {"sites":[]}."""

SITE_RESPONSE_FORMAT = {
    "type": "json_schema",
    "json_schema": {
        "name": "site_selection",
        "strict": True,
        "schema": {
            "type": "object",
            "properties": {"sites": {"type": "array", "items": {"type": "string"}, "maxItems": MAX_MODEL_SITES}},
            "required": ["sites"],
            "additionalProperties": False,
        },
    },
}


class ModelResponseError(ValueError):
    """A parse error that retains the local model's raw response for diagnostics."""

    def __init__(self, message: str, response: str) -> None:
        super().__init__(message)
        self.response = response


class LocalDomainAI:
    """Generate website candidates with LM Studio's local API and verify them via DNS."""

    def __init__(self) -> None:
        self.started = False
        self.model_ready = False
        self.model_error: str | None = None
        self._model_id: str | None = None
        self._lock = threading.RLock()
        self._inference_lock = threading.Lock()

    def start(self) -> None:
        """Check that a local chat model is available in LM Studio."""
        self.started = True
        self._ensure_model()

    def status(self) -> dict[str, Any]:
        return {
            "started": self.started,
            "ready": self.model_ready,
            "engine": "LM Studio local API",
            "source_model": self._model_id,
            "server": settings.lmstudio_url,
            "model_selection": "auto",
            "error": self.model_error,
        }

    def _ensure_model(self, requested_model: str | None = None) -> bool:
        with self._lock:
            try:
                self._check_lmstudio_model(requested_model)
                self.model_ready = True
                self.model_error = None
            except Exception as exc:  # pragma: no cover - native runtime/network dependent
                self._model_id = None
                self.model_error = str(exc).strip() or exc.__class__.__name__
                self.model_ready = False
        return self.model_ready

    def _request_json(
        self,
        path: str,
        payload: dict[str, Any] | None = None,
        timeout: int | None = None,
    ) -> dict[str, Any]:
        url = settings.lmstudio_url + path
        headers = {"Accept": "application/json"}
        data = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        if settings.lmstudio_api_token:
            headers["Authorization"] = f"Bearer {settings.lmstudio_api_token}"

        request = URLRequest(url, data=data, headers=headers)
        try:
            with urlopen(
                request,
                timeout=timeout or settings.lmstudio_timeout,
            ) as response:
                result = json.loads(response.read().decode("utf-8"))
        except HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:400]
            raise RuntimeError(f"LM Studio вернула HTTP {exc.code}: {detail}") from exc
        except URLError as exc:
            raise RuntimeError(
                f"LM Studio недоступна по {settings.lmstudio_url}: {exc.reason}"
            ) from exc
        except TimeoutError as exc:
            raise RuntimeError("Истекло время ожидания ответа LM Studio") from exc

        if not isinstance(result, dict):
            raise RuntimeError("LM Studio вернула ответ не в JSON-объекте")
        return result

    def loaded_models(self) -> list[dict[str, str]]:
        """Return only chat model instances currently loaded in LM Studio."""
        result = self._request_json(
            "/api/v1/models",
            timeout=settings.lmstudio_connect_timeout,
        )
        items = result.get("models")
        if not isinstance(items, list):
            raise RuntimeError("LM Studio вернула некорректный список моделей")
        models: list[dict[str, str]] = []
        seen: set[str] = set()
        for item in items:
            if not isinstance(item, dict) or item.get("type") != "llm":
                continue
            key = item.get("key")
            instances = item.get("loaded_instances")
            if not isinstance(key, str) or not isinstance(instances, list):
                continue
            name = item.get("display_name")
            for instance in instances:
                model_id = instance.get("id") if isinstance(instance, dict) else None
                if not isinstance(model_id, str) or not model_id or model_id in seen:
                    continue
                seen.add(model_id)
                models.append({"id": model_id, "key": key, "name": name if isinstance(name, str) and name else key})
        return models

    @staticmethod
    def _automatic_model(models: list[dict[str, str]]) -> str | None:
        configured = settings.lmstudio_model.strip()
        if configured:
            for model in models:
                if configured in (model["id"], model["key"]):
                    return model["id"]
        return models[0]["id"] if models else None

    def _check_lmstudio_model(self, requested_model: str | None = None) -> None:
        models = self.loaded_models()
        if not models:
            raise RuntimeError("В LM Studio нет загруженной чат-модели. Загрузи модель и обнови список.")
        if requested_model:
            if not any(model["id"] == requested_model for model in models):
                raise RuntimeError("Выбранная модель больше не загружена в LM Studio. Обнови список моделей.")
            self._model_id = requested_model
        else:
            self._model_id = self._automatic_model(models)

    @staticmethod
    def _explicit_domains(query: str) -> list[dict[str, str]]:
        """Preserve hostnames the user explicitly typed without maintaining aliases."""
        result: list[dict[str, str]] = []
        seen: set[str] = set()
        for token in re.findall(r"(?:https?://)?[^\s,;<>\"']+", query, re.IGNORECASE):
            token = token.rstrip(".,!?)]}")
            if "." not in token:
                continue
            try:
                domain = normalize_domain(token)
            except ValueError:
                continue
            if domain in seen:
                continue
            seen.add(domain)
            result.append({
                "domain": domain,
                "name": domain,
                "reason": "Домен указан в запросе.",
            })
        return result

    @staticmethod
    def _expand_query_for_model(query: str) -> str:
        """Keep the Russian wording and add useful English terms for the model."""
        expanded = re.sub(r"\bкиберспорт\w*\b", "esports", query, flags=re.IGNORECASE)
        expanded = re.sub(r"\bсми\b", "news media outlets", expanded, flags=re.IGNORECASE)
        expanded = re.sub(r"\bсоц\s*сет\w*\b", "социальная сеть", expanded, flags=re.IGNORECASE)
        expanded = re.sub(
            r"\b(?:ии|ai)\b|\bнейросет\w*\b",
            "искусственный интеллект нейросети artificial intelligence",
            expanded,
            flags=re.IGNORECASE,
        )
        if expanded == query:
            return query
        return f"{query} ({expanded})"

    @staticmethod
    def _catalog_match_score(query: str, category: str) -> float:
        ignored = {
            "для", "сайт", "сайта", "сайте", "сайты", "магазин", "магазина",
            "онлайн", "сеть", "сети", "сми", "the", "site", "sites", "online",
            "website", "websites", "news", "media", "outlets",
        }
        query_terms = [
            term for term in re.findall(r"[a-zа-яё]{4,}", query.lower())
            if term not in ignored
        ]
        category_terms = [
            term for term in re.findall(r"[a-zа-яё]{4,}", category.lower())
            if term not in ignored
        ]
        if not query_terms or not category_terms:
            return 0.0

        score = 0.0
        for query_term in query_terms:
            best = max(
                SequenceMatcher(None, query_term, category_term).ratio()
                for category_term in category_terms
            )
            if best >= 0.72:
                score += best
        return score

    @staticmethod
    def _domain_group(domain: str, russian_domains: frozenset[str]) -> str:
        domain = domain.lower().rstrip('.')
        parts = domain.split('.')
        if domain.endswith(('.ru', '.xn--p1ai')) or any(
            '.'.join(parts[index:]) in russian_domains for index in range(len(parts) - 1)
        ):
            return "russia"
        return "foreign"

    @staticmethod
    @cache
    def _catalog_data() -> tuple[dict[str, tuple[str, ...]], frozenset[str]]:
        """Normalize the editable catalogue built into this file."""
        grouped: dict[str, dict[str, None]] = {}
        for raw_category, raw_domains in SITE_CATALOG.items():
            category = " ".join(raw_category.replace(":", " ").split())
            if not category:
                continue
            for raw_domain in raw_domains:
                try:
                    domain = normalize_domain(raw_domain)
                except ValueError:
                    continue
                grouped.setdefault(category, {})[domain] = None
        if not grouped:
            raise RuntimeError("В каталоге сайтов нет корректных доменов")
        russian_domains = frozenset(
            domain for category, domains in grouped.items()
            if category.casefold().startswith("российские сайты")
            for domain in domains
        )
        return {category: tuple(domains) for category, domains in grouped.items()}, russian_domains

    @staticmethod
    def _balanced_candidates(
        candidates: list[dict[str, str]], russian_domains: frozenset[str], limit: int, query: str = "",
    ) -> list[dict[str, str]]:
        """Apply priority weights and group limits to relevant candidates."""
        groups: dict[str, list[dict[str, str]]] = {name: [] for name in GROUP_LIMITS}
        seen: set[str] = set()
        for item in candidates:
            domain = item["domain"]
            if domain in seen:
                continue
            seen.add(domain)
            group = LocalDomainAI._domain_group(domain, russian_domains)
            groups[group].append({**item, "region_group": group})

        if re.search(r"\bсоц\s*сет\w*\b|\bсоциальн\w*\s+сет\w*\b", query, re.IGNORECASE):
            groups["russia"].sort(key=lambda item: item["domain"] not in russian_domains)

        selected: dict[str, list[dict[str, str]]] = {name: [] for name in GROUP_LIMITS}
        required = [name for name in ("russia", "foreign") if groups[name]]
        if limit >= len(required):
            for name in required:
                selected[name].append(groups[name].pop(0))

        count = sum(len(items) for items in selected.values())
        for name in sorted(GROUP_WEIGHTS, key=GROUP_WEIGHTS.get, reverse=True):
            while groups[name] and len(selected[name]) < GROUP_LIMITS[name] and count < limit:
                selected[name].append(groups[name].pop(0))
                count += 1
        return [
            item
            for name in sorted(GROUP_WEIGHTS, key=GROUP_WEIGHTS.get, reverse=True)
            for item in selected[name]
        ]

    @staticmethod
    def _catalog_context(
        query: str | None = None,
        *,
        compact: bool = False,
    ) -> str:
        """Build model context from the built-in category/domain catalogue."""
        grouped, russian_domains = LocalDomainAI._catalog_data()
        categories: list[tuple[str, str]] = []
        for category, domains in grouped.items():
            ordered_domains = sorted(
                domains,
                key=lambda domain: -GROUP_WEIGHTS[LocalDomainAI._domain_group(domain, russian_domains)],
            )
            categories.append((category, f"{category}: {', '.join(ordered_domains)}"))

        if query and categories:
            scored = [
                (LocalDomainAI._catalog_match_score(query, category), category, row)
                for category, row in categories
            ]
            best_score = max(score for score, _, _ in scored)
            if best_score >= 0.72:
                categories = [
                    (category, row) for score, category, row in scored if score == best_score
                ]
            elif re.search(r"\bсми\b", query, flags=re.IGNORECASE):
                categories = [
                    (category, row)
                    for category, row in categories
                    if "новостной портал" in category.lower()
                ]

        if compact:
            cap = MAX_AI_DOMAINS if len(categories) == 1 else COMPACT_CATALOG_DOMAINS
            categories = [
                (category, f"{category}: {', '.join(row.split(':', 1)[1].strip().split(', ')[:cap])}")
                for category, row in categories
            ]
        return "\n".join(row for _, row in categories)

    @staticmethod
    def _parse_response(
        text: str,
        allowed_domains: set[str] | None = None,
    ) -> tuple[str, list[dict[str, str]], bool]:
        clean_text = text.strip()
        if clean_text.startswith("```"):
            clean_text = re.sub(r"^```(?:json)?\s*|\s*```$", "", clean_text, flags=re.IGNORECASE)
        start = clean_text.find("{")
        if start < 0:
            raise ValueError("Модель вернула ответ не в JSON-формате")

        partial = False
        try:
            payload, _ = json.JSONDecoder().raw_decode(clean_text[start:])
            if not isinstance(payload, dict):
                raise ValueError("Ответ модели должен быть JSON-объектом")
            answer = str(payload.get("answer", "")).strip()[:500]
            raw_sites = payload.get("sites", payload.get("websites", payload.get("domains", [])))
            if not isinstance(raw_sites, list):
                raise ValueError("В JSON модели не найден массив сайтов")
        except json.JSONDecodeError:
            partial = True
            answer = LocalDomainAI._extract_json_string(clean_text, "answer")
            raw_sites = LocalDomainAI._extract_complete_sites(clean_text)
            if not raw_sites:
                raise ValueError("Модель вернула неполный JSON без завершённых сайтов")

        sites: list[dict[str, str]] = []
        seen: set[str] = set()
        for item in raw_sites:
            if isinstance(item, str):
                raw_domain, name, reason = item, item, ""
            elif isinstance(item, dict):
                raw_domain = str(item.get("domain", item.get("url", "")))
                name = str(item.get("name", "")).strip()[:120]
                reason = str(item.get("reason", item.get("description", ""))).strip()[:240]
            else:
                continue
            if not LocalDomainAI._is_hostname_only(raw_domain):
                continue
            try:
                domain = normalize_domain(raw_domain)
            except ValueError:
                continue
            if allowed_domains is not None and domain not in allowed_domains:
                continue
            if domain in seen:
                continue
            seen.add(domain)
            sites.append({
                "domain": domain,
                "name": name or domain,
                "reason": reason,
            })
            if len(sites) >= MAX_MODEL_SITES:
                break

        return answer, sites, partial

    @staticmethod
    def _catalog_suggestions(query: str, limit: int) -> list[dict[str, str]]:
        """Offer labeled catalogue suggestions only when a category matches."""
        context = LocalDomainAI._catalog_context(query)
        result: list[dict[str, str]] = []
        seen: set[str] = set()
        for line in context.splitlines():
            category, raw_domains = line.split(":", 1)
            if LocalDomainAI._catalog_match_score(query, category) < 0.72:
                continue
            for domain in raw_domains.split(","):
                domain = domain.strip()
                if domain and domain not in seen:
                    result.append({
                        "domain": domain,
                        "name": domain,
                        "reason": f"Из категории каталога «{category}». Проверь вручную.",
                    })
                    seen.add(domain)
        _, russian_domains = LocalDomainAI._catalog_data()
        return LocalDomainAI._balanced_candidates(result, russian_domains, limit, query)

    @staticmethod
    def _is_hostname_only(value: str) -> bool:
        """Do not turn a model-generated URL path into a broader site rule."""
        raw = value.strip()
        return bool(raw) and not any(char in raw for char in "/\\?#:@") and not any(
            char.isspace() for char in raw
        )

    @staticmethod
    def _extract_json_string(text: str, key: str) -> str:
        match = re.search(rf'"{re.escape(key)}"\s*:\s*', text)
        if not match:
            return ""
        try:
            value, _ = json.JSONDecoder().raw_decode(text[match.end() :])
        except json.JSONDecodeError:
            return ""
        return str(value).strip()[:500] if isinstance(value, str) else ""

    @staticmethod
    def _extract_complete_sites(text: str) -> list[dict[str, Any]]:
        match = re.search(r'"(?:sites|websites|domains)"\s*:\s*\[', text)
        if not match:
            return []

        objects: list[dict[str, Any]] = []
        index = match.end()
        decoder = json.JSONDecoder()
        while index < len(text):
            while index < len(text) and (text[index].isspace() or text[index] == ","):
                index += 1
            if index >= len(text) or text[index] == "]":
                break

            if text[index] == '"':
                try:
                    domain, consumed = decoder.raw_decode(text[index:])
                except json.JSONDecodeError:
                    break
                if isinstance(domain, str):
                    objects.append({"domain": domain})
                index += consumed
                continue

            if text[index] != "{":
                break

            try:
                item, consumed = decoder.raw_decode(text[index:])
            except json.JSONDecodeError:
                # A truncated first object may still contain a complete hostname.
                domain = LocalDomainAI._extract_json_string(text[index:], "domain")
                if domain:
                    objects.append({"domain": domain})
                break
            if isinstance(item, dict):
                objects.append(item)
            index += consumed
        return objects

    def _ask_model(self, query: str, model_id: str | None = None) -> tuple[str, list[dict[str, str]], str, bool]:
        if not model_id and not self._model_id and not self._ensure_model():
            raise RuntimeError(self.model_error or "Модель LM Studio недоступна")
        selected_model = model_id or self._model_id
        if not selected_model:
            raise RuntimeError("LM Studio не выбрала модель для запроса")

        catalog_context = self._catalog_context(query)
        allowed_domains = {
            domain.strip()
            for line in catalog_context.splitlines()
            for domain in line.split(":", 1)[1].split(",")
        }
        with self._inference_lock:
            use_native_api = False
            include_reasoning = True
            while True:
                system_prompt = MODEL_PROMPT + "\n\nSITE CATALOGUE (category: allowed hostnames):\n" + catalog_context
                if use_native_api:
                    path = "/api/v1/chat"
                    chat_payload = {
                        "model": selected_model,
                        "system_prompt": system_prompt,
                        "input": query,
                        "max_output_tokens": 512,
                        "temperature": 0,
                        "store": False,
                    }
                    if include_reasoning:
                        chat_payload["reasoning"] = "off"
                else:
                    path = "/v1/chat/completions"
                    chat_payload = {
                        "model": selected_model,
                        "messages": [
                            {"role": "system", "content": system_prompt},
                            {"role": "user", "content": query},
                        ],
                        "response_format": SITE_RESPONSE_FORMAT,
                        "max_tokens": 512,
                        "temperature": 0,
                        "stream": False,
                    }
                try:
                    response = self._request_json(path, chat_payload)
                    if not use_native_api:
                        choices = response.get("choices", [])
                        first = choices[0] if isinstance(choices, list) and choices and isinstance(choices[0], dict) else {}
                        message = first.get("message", {})
                        content = message.get("content") if isinstance(message, dict) else None
                        if not isinstance(content, str) or not content.strip():
                            # Thinking models can exhaust the token budget before emitting JSON.
                            use_native_api = True
                            continue
                    break
                except RuntimeError as exc:
                    message = str(exc).lower()
                    # Small-context models may reject the full catalogue.
                    # Retry once with fewer domains per category.
                    if "context size" in message or "exceed_context" in message:
                        compact_context = self._catalog_context(query, compact=True)
                        if compact_context != catalog_context:
                            catalog_context = compact_context
                            allowed_domains = {
                                domain.strip()
                                for line in catalog_context.splitlines()
                                for domain in line.split(":", 1)[1].split(",")
                            }
                            continue
                    # Older servers or some models may not support JSON schemas.
                    if not use_native_api and any(
                        f"http {status}" in message for status in (400, 404, 405, 501)
                    ):
                        use_native_api = True
                        continue
                    # Not every LM Studio chat model exposes reasoning settings.
                    if use_native_api and include_reasoning and "reasoning" in message:
                        include_reasoning = False
                        continue
                    raise

        if use_native_api:
            messages = [
                item.get("content", "")
                for item in response.get("output", [])
                if isinstance(item, dict) and item.get("type") == "message"
            ]
            text = "\n".join(content for content in messages if isinstance(content, str)).strip()
        else:
            choices = response.get("choices", [])
            first = choices[0] if isinstance(choices, list) and choices and isinstance(choices[0], dict) else {}
            message = first.get("message", {})
            content = message.get("content", "") if isinstance(message, dict) else ""
            text = content.strip() if isinstance(content, str) else ""
        if not text:
            raise ModelResponseError("LM Studio не вернула текстовый ответ", "")
        if use_native_api:
            fenced = re.fullmatch(r"```(?:json)?\s*([\s\S]*?)\s*```", text, re.IGNORECASE)
            if fenced:
                text = fenced.group(1).strip()
        try:
            payload = json.loads(text)
            if not isinstance(payload, dict) or set(payload) != {"sites"}:
                raise ValueError("ожидался объект с единственным полем sites")
            sites = payload["sites"]
            if not isinstance(sites, list) or len(sites) > MAX_MODEL_SITES or not all(isinstance(item, str) for item in sites):
                raise ValueError("ожидался массив не более чем из 16 строк")
            answer, sites, partial = self._parse_response(text, allowed_domains)
        except json.JSONDecodeError as exc:
            if not re.match(r'^\s*\{\s*"sites"\s*:\s*\[', text):
                raise ModelResponseError(f"Модель вернула некорректный JSON: {exc}", text) from exc
            try:
                answer, sites, partial = self._parse_response(text, allowed_domains)
                if not partial or not sites:
                    raise ValueError("нет завершённых доменов из каталога")
            except ValueError as recovery_error:
                raise ModelResponseError(f"Модель вернула некорректный JSON: {recovery_error}", text) from recovery_error
        except ValueError as exc:
            raise ModelResponseError(f"Модель вернула некорректный JSON: {exc}", text) from exc
        return answer, sites, text, partial

    @staticmethod
    def _verify_dns(sites: list[dict[str, str]]) -> tuple[list[dict[str, Any]], dict[str, str]]:
        if not sites:
            return [], {}
        _, errors = resolve_domain_ips(site["domain"] for site in sites)
        verified = [
            {
                **site,
                "resolved": site["domain"] not in errors,
                "ip_filter_ready": site["domain"] not in errors,
                "recommended_for_blocking": True,
                "dns_error": errors.get(site["domain"]),
            }
            for site in sites
        ]
        return verified, errors

    def recommend(self, query: str, limit: int = MAX_AI_DOMAINS, model_id: str | None = None) -> dict[str, Any]:
        clean_query = " ".join(query.strip().split())
        if not clean_query:
            raise ValueError("Напиши, какие сайты нужно заблокировать")
        limit = max(1, min(MAX_AI_DOMAINS, int(limit)))
        explicit = self._explicit_domains(clean_query)
        warnings: list[str] = []
        answer = ""
        model_text = ""
        try:
            _, russian_domains = self._catalog_data()
        except RuntimeError as exc:
            russian_domains = frozenset()
            warnings.append(f"Не удалось определить категории сайтов: {exc}")

        with self._lock:
            ready = self._ensure_model(model_id)
            selected_model = self._model_id if ready else None
            selection_error = self.model_error

        if not ready:
            candidates = explicit
            warnings.append(
                "Локальная нейросеть недоступна: "
                + (selection_error or "модель не загружена")
            )
            if candidates:
                answer = "Показываю только домены, которые ты указал в запросе."
        else:
            try:
                expanded_query = self._expand_query_for_model(clean_query)
                answer, generated, model_text, partial = self._ask_model(
                    expanded_query, model_id=selected_model
                )
                if not explicit:
                    from_model = len(generated)
                    existing = {item["domain"] for item in generated}
                    supplement_domains: set[str] = set()
                    for item in self._catalog_suggestions(expanded_query, limit):
                        if item["domain"] not in existing:
                            generated.append(item)
                            existing.add(item["domain"])
                            supplement_domains.add(item["domain"])
                    generated = self._balanced_candidates(generated, russian_domains, limit, expanded_query)
                    added_count = sum(item["domain"] in supplement_domains for item in generated)
                    if added_count:
                        if not from_model:
                            answer = "Подходящие сайты из каталога. Проверь их перед блокировкой."
                        warnings.append(
                            f"Из подходящей категории каталога добавлено {added_count} сайтов. "
                            "Проверь список перед блокировкой."
                        )
                candidates = explicit + generated
                if partial:
                    warnings.append("Ответ модели оборвался; показаны только завершённые сайты.")
            except Exception as exc:  # pragma: no cover - native runtime dependent
                self.model_error = str(exc).strip() or exc.__class__.__name__
                if isinstance(exc, ModelResponseError):
                    model_text = exc.response
                else:
                    self.model_ready = False
                    ready = False
                candidates = explicit
                warnings.append("Не удалось получить список от модели: " + self.model_error)

        unique = self._balanced_candidates(candidates, russian_domains, limit, clean_query)
        shown_domains = {item["domain"] for item in unique}
        if explicit and any(item["domain"] not in shown_domains for item in explicit):
            warnings.append("Часть указанных доменов не показана из-за лимита для их группы.")

        verified, dns_errors = self._verify_dns(unique)
        resolved_count = sum(1 for item in verified if item["resolved"])
        if dns_errors:
            warnings.append(
                "Для части или всех сайтов DNS не нашёл IPv4; такие сайты не выбраны по умолчанию."
            )
        if not unique and not warnings:
            warnings.append("Модель не предложила проверяемых доменов. Попробуй уточнить запрос.")
        if not answer:
            answer = "Подбор выполнен локальной нейросетью." if ready else ""

        return {
            "answer": answer,
            "query": clean_query,
            "domains": verified,
            "count": resolved_count,
            "candidate_count": len(verified),
            "max_domains": min(MAX_AI_DOMAINS, sum(GROUP_LIMITS.values())),
            "engine": "LM Studio local API",
            "source_model": selected_model,
            "neural": ready,
            "neural_loaded": ready,
            "resource_mode": f"LM Studio local inference at {settings.lmstudio_url}; reasoning=off",
            "warning": " ".join(warnings) or None,
            "model_excerpt": model_text[:500] if warnings and model_text else None,
        }


domain_ai = LocalDomainAI()


# Синхронизация правил

class RouterSynchronizer:
    def __init__(self) -> None:
        self.router = HuaweiB315Client()
        self.lock = threading.RLock()
        self._dns_cache_domains: tuple[str, ...] = ()
        self._dns_cache_ips: list[str] = []
        self._dns_cache_errors: dict[str, str] = {}
        self._dns_cache_time = 0.0

    def desired_domains(self) -> list[str]:
        expire_due_policies()
        return active_block_domains()

    def sync(self, force: bool = False) -> dict[str, Any]:
        # Serialize reading desired rules and applying them so an older
        # scheduler run cannot overwrite a more recent cancellation.
        with self.lock:
            return self._sync_locked(force)

    def _sync_locked(self, force: bool = False) -> dict[str, Any]:
        domains = self.desired_domains()
        resolved_ips: list[str] = []
        resolution_errors: dict[str, str] = {}
        if settings.full_site_blocking and domains:
            domain_key = tuple(domains)
            cache_expired = (
                force
                or time.monotonic() - self._dns_cache_time
                >= max(1, settings.dns_refresh_seconds)
            )
            if domain_key != self._dns_cache_domains or cache_expired:
                (
                    self._dns_cache_ips,
                    self._dns_cache_errors,
                ) = resolve_domain_ips(domains)
                self._dns_cache_domains = domain_key
                self._dns_cache_time = time.monotonic()
            resolved_ips = list(self._dns_cache_ips)
            resolution_errors = dict(self._dns_cache_errors)

        desired_state = {
            "domains": domains,
            "resolved_ips": resolved_ips,
            "resolution_errors": resolution_errors,
        }
        desired_json = json.dumps(
            desired_state,
            ensure_ascii=False,
            sort_keys=True,
        )
        previous = get_state("last_router_state")
        previous_managed_raw = get_state("managed_router_ip_filters", "[]")
        try:
            previous_managed = json.loads(previous_managed_raw or "[]")
        except json.JSONDecodeError:
            previous_managed = []
        if not isinstance(previous_managed, list):
            previous_managed = []

        # Не трогаем штатный список Huawei при первом запуске без политик.
        # После создания или отмены политики force=True явно синхронизирует
        # даже пустой список.
        if not force and previous is None and not domains:
            return {
                "changed": False,
                "domains": domains,
                "router_applied": False,
                "ip_filter_complete": True,
            }

        if not force and previous == desired_json:
            previous_warning = get_state("last_router_warning") or None
            return {
                "changed": False,
                "domains": domains,
                "resolved_ips": resolved_ips,
                "router_applied": True,
                "ip_filter_complete": previous_warning is None,
                "router_warning": previous_warning,
            }

        warnings: list[str] = []
        if settings.full_site_blocking and resolution_errors:
            warnings.append(
                "IP-блокировка неполная: не удалось определить IPv4 для "
                + "; ".join(
                    f"{domain}: {message}"
                    for domain, message in resolution_errors.items()
                )
            )
        elif domains and not settings.full_site_blocking:
            warnings.append(
                "Полный IP-режим отключён; применяется только URL-фильтр доменов."
            )

        with self.lock:
            try:
                result = self.router.apply_blacklist(
                    domains,
                    resolved_ips=resolved_ips,
                    previous_managed_ip_filters=previous_managed,
                )
                if result.get("ip_filter_warning"):
                    warnings.append(str(result["ip_filter_warning"]))
                router_warning = "; ".join(warnings) if warnings else None
                set_state("last_router_state", desired_json)
                # Keep the old key for compatibility with installations made
                # before full-site mode was introduced.
                set_state("last_router_domains", json.dumps(domains, ensure_ascii=False))
                set_state(
                    "managed_router_ip_filters",
                    json.dumps(result.get("managed_ip_filters", []), ensure_ascii=False),
                )
                set_state("last_router_warning", router_warning or "")
                set_router_result(True, router_warning)
                add_audit(
                    "router_rules_applied",
                    {
                        "domains": domains,
                        "resolved_ips": resolved_ips,
                        "count": len(domains),
                        "ip_filter_complete": router_warning is None,
                        "warning": router_warning,
                    },
                )
                if resolution_errors:
                    add_audit(
                        "router_dns_resolution_partial",
                        {"domains": domains, "errors": resolution_errors},
                    )
                return {
                    "changed": True,
                    "domains": domains,
                    "resolved_ips": resolved_ips,
                    "router_applied": True,
                    "ip_filter_complete": router_warning is None,
                    "router_warning": router_warning,
                    "router": result,
                }
            except RouterError as exc:
                set_router_result(False, str(exc))
                set_state("last_router_warning", "")
                add_audit(
                    "router_rules_failed",
                    {"domains": domains, "error": str(exc)},
                )
                return {
                    "changed": True,
                    "domains": domains,
                    "resolved_ips": resolved_ips,
                    "router_applied": False,
                    "ip_filter_complete": False,
                    "router_error": str(exc),
                }


synchronizer = RouterSynchronizer()


# Маршруты веб-панели

SESSIONS: set[str] = set()
SCHEDULER_STOP = threading.Event()


class LoginRequest(BaseModel):
    password: str


class PolicyRequest(BaseModel):
    action: Literal["block"] = "block"
    duration_minutes: int | None = Field(default=60, ge=1, le=10080)
    domains: list[str] = Field(default_factory=list, max_length=16)


class AIQueryRequest(BaseModel):
    query: str = Field(min_length=1, max_length=500)
    limit: int = Field(default=MAX_AI_DOMAINS, ge=1, le=MAX_AI_DOMAINS)
    model_id: str | None = Field(default=None, max_length=512)


def _scheduler_loop() -> None:
    while not SCHEDULER_STOP.wait(10):
        try:
            synchronizer.sync()
        except Exception as exc:  # pragma: no cover
            add_audit("scheduler_error", {"error": str(exc)})


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    # Check that the configured model is already available in local LM Studio.
    domain_ai.start()
    SCHEDULER_STOP.clear()
    thread = threading.Thread(
        target=_scheduler_loop,
        name="smartdpi-scheduler",
        daemon=True,
    )
    thread.start()
    yield
    SCHEDULER_STOP.set()
    thread.join(timeout=2)


app = FastAPI(
    title="kyrsach",
    version="0.1.0",
    lifespan=lifespan,
)


def require_auth(request: Request) -> None:
    token = request.cookies.get("smartdpi_session")
    if not token or token not in SESSIONS:
        raise HTTPException(status_code=401, detail="Требуется вход администратора")


@app.get("/", include_in_schema=False)
def index() -> HTMLResponse:
    return HTMLResponse(INDEX_HTML)


@app.get("/api/health")
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "service": "smartdpi",
        "ai": domain_ai.status(),
    }


@app.post("/api/auth/login")
def login(payload: LoginRequest, request: Request) -> JSONResponse:
    if not hmac.compare_digest(payload.password, settings.admin_password):
        add_audit(
            "login_failed",
            {"client": request.client.host if request.client else None},
        )
        raise HTTPException(status_code=401, detail="Неверный пароль")

    token = secrets.token_urlsafe(32)
    SESSIONS.add(token)
    add_audit(
        "login",
        {"client": request.client.host if request.client else None},
    )
    response = JSONResponse({"authenticated": True})
    response.set_cookie(
        "smartdpi_session",
        token,
        httponly=True,
        samesite="strict",
        max_age=8 * 60 * 60,
    )
    return response


@app.post("/api/auth/logout", dependencies=[Depends(require_auth)])
def logout(request: Request) -> dict[str, bool]:
    token = request.cookies.get("smartdpi_session")
    if token:
        SESSIONS.discard(token)
    return {"authenticated": False}


@app.get("/api/auth/me")
def me(request: Request) -> dict[str, bool]:
    token = request.cookies.get("smartdpi_session")
    return {"authenticated": bool(token and token in SESSIONS)}


@app.get("/api/ai/models", dependencies=[Depends(require_auth)])
def ai_models() -> dict[str, Any]:
    try:
        models = domain_ai.loaded_models()
        return {"models": models, "automatic": domain_ai._automatic_model(models)}
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@app.post("/api/ai/query", dependencies=[Depends(require_auth)])
def ai_query(payload: AIQueryRequest) -> dict[str, Any]:
    try:
        return domain_ai.recommend(
            payload.query,
            limit=payload.limit,
            model_id=payload.model_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.get("/api/policies", dependencies=[Depends(require_auth)])
def policies() -> list[dict[str, Any]]:
    expire_due_policies()
    return list_policies()


@app.get("/api/audit", dependencies=[Depends(require_auth)])
def audit() -> list[dict[str, Any]]:
    return list_audit()


@app.post("/api/policies", dependencies=[Depends(require_auth)])
def create_policy(payload: PolicyRequest) -> dict[str, Any]:
    raw_domains = list(payload.domains)
    if not raw_domains:
        raise HTTPException(
            status_code=422,
            detail="Укажи хотя бы один домен сайта",
        )

    domains: list[str] = []
    for raw_domain in raw_domains:
        try:
            domain = normalize_domain(raw_domain)
            if domain in domains:
                continue
            domains.append(domain)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    expire_due_policies()
    total_domains = set(active_block_domains()) | set(domains)
    if len(total_domains) > settings.max_router_rules:
        raise HTTPException(
            status_code=422,
            detail=(
                f"Для всех активных правил нужно {len(total_domains)} URL-правил, "
                f"а доступно {settings.max_router_rules}. Отмени часть активных правил."
            ),
        )

    created = datetime.now(timezone.utc)
    expires = (
        created + timedelta(minutes=payload.duration_minutes)
        if payload.duration_minutes is not None
        else None
    )
    policy = insert_policy(
        category="unknown",
        action=payload.action,
        duration_minutes=payload.duration_minutes,
        created_at=created.isoformat(),
        expires_at=expires.isoformat() if expires else None,
        domains=domains,
        classifications=[],
    )
    add_audit("policy_created", {"policy_id": policy["id"], "domains": domains})

    sync_result = synchronizer.sync(force=True)
    policy = get_policy(int(policy["id"])) or policy
    return {"policy": policy, "sync": sync_result}


@app.post("/api/policies/{policy_id}/cancel", dependencies=[Depends(require_auth)])
def cancel(policy_id: int) -> dict[str, Any]:
    current = get_policy(policy_id)
    if current is None:
        raise HTTPException(status_code=404, detail="Политика не найдена")
    if current["status"] != "active":
        return {"policy": current, "sync": None}
    policy = cancel_policy(policy_id)
    if policy is None:
        raise HTTPException(status_code=404, detail="Политика не найдена")
    add_audit("policy_cancelled", {"policy_id": policy_id})
    sync_result = synchronizer.sync(force=True)
    return {"policy": get_policy(policy_id), "sync": sync_result}


@app.post("/api/policies/cancel-all", dependencies=[Depends(require_auth)])
def cancel_all() -> dict[str, Any]:
    expire_due_policies()
    ids = cancel_all_active_policies()
    if not ids:
        return {"cancelled_count": 0, "sync": None}
    add_audit("policies_cancelled", {"policy_ids": ids})
    sync_result = synchronizer.sync(force=True)
    return {"cancelled_count": len(ids), "sync": sync_result}


@app.get("/api/router/status", dependencies=[Depends(require_auth)])
def router_status() -> dict[str, Any]:
    try:
        snapshot = synchronizer.router.snapshot()
        return {
            "connected": True,
            "switch": snapshot.switch,
            "filters": snapshot.filters,
            "ip_filters": snapshot.ip_filters,
            "warning": get_state("last_router_warning") or None,
        }
    except RouterError as exc:
        return {"connected": False, "error": str(exc)}


@app.post("/api/router/sync", dependencies=[Depends(require_auth)])
def router_sync() -> dict[str, Any]:
    return synchronizer.sync(force=True)


# Интерфейс веб-панели

INDEX_HTML = r'''<!doctype html>
<html lang="ru">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Блокировка сайтов</title>
  <style>
    :root { color-scheme: light; font-family: "Segoe UI", Arial, sans-serif; color: #171717; background: #f5f5f5; }
    * { box-sizing: border-box; }
    body { margin: 0; background: #f5f5f5; color: #171717; font-size: 15px; line-height: 1.5; }
    .wrap { max-width: 1160px; margin: 0 auto; padding: 38px 22px 64px; }
    .dashboard-layout { display: grid; grid-template-columns: minmax(0, 1fr); align-items: start; }
    .dashboard-main { min-width: 0; }
    h1, h2, p { margin-top: 0; }
    h1 { font-size: 32px; line-height: 1.1; letter-spacing: -.03em; margin-bottom: 8px; }
    h2 { font-size: 19px; line-height: 1.3; margin-bottom: 12px; }
    p { margin-bottom: 14px; }
    .muted { color: #646464; }
    .top { position: sticky; top: 0; z-index: 20; display: flex; align-items: center; justify-content: flex-end; gap: 20px; margin-bottom: 28px; padding: 12px 0 22px; border-bottom: 2px solid #171717; background: #f5f5f5; }
    .grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 12px; margin-bottom: 16px; }
    .card, .panel { background: #fff; border: 1px solid #cfcfcf; border-radius: 4px; padding: 22px; }
    .panel { margin-bottom: 16px; }
    .metric { font-size: 27px; font-weight: 700; line-height: 1.2; margin-top: 9px; overflow-wrap: anywhere; }
    label { display: block; color: #333; font-size: 13px; font-weight: 600; margin-bottom: 6px; }
    input, select, textarea { width: 100%; border: 1px solid #aaa; border-radius: 3px; background: #fff; color: #171717; padding: 11px 12px; font: inherit; }
    input::placeholder, textarea::placeholder { color: #858585; }
    input:focus-visible, select:focus-visible, textarea:focus-visible, button:focus-visible, summary:focus-visible { outline: 2px solid #555; outline-offset: 2px; }
    textarea { min-height: 100px; resize: vertical; }
    .form-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; }
    .full { grid-column: 1 / -1; }
    button { border: 1px solid #171717; border-radius: 3px; background: #171717; color: #fff; padding: 10px 15px; cursor: pointer; font: inherit; font-size: 14px; font-weight: 600; transition: background-color .15s, border-color .15s, color .15s; }
    button.secondary, button.danger { background: #fff; color: #171717; border-color: #999; }
    button:hover:not(:disabled), button.secondary:hover:not(:disabled), button.danger:hover:not(:disabled) { background: #777; border-color: #777; color: #fff; }
    button:disabled { opacity: .45; cursor: not-allowed; }
    .actions { display: flex; gap: 10px; flex-wrap: wrap; }
    .notice { margin: 12px 0; border: 1px solid #c7c7c7; border-left: 3px solid #444; border-radius: 3px; padding: 11px 13px; background: #f4f4f4; color: #333; white-space: pre-wrap; overflow-wrap: anywhere; }
    .notice.warning, .error { border-left-color: #171717; background: #ededed; color: #171717; }
    .status-ok, .status-bad, .status-warning { color: #333; }
    .status-bad, .status-warning { text-decoration: underline; text-decoration-style: dotted; text-underline-offset: 3px; }
    .pill { display: inline-block; border: 1px solid #d5d5d5; border-radius: 3px; padding: 3px 7px; background: #f5f5f5; font-size: 12px; margin: 2px; overflow-wrap: anywhere; }
    table { width: 100%; border-collapse: collapse; }
    th, td { border-bottom: 1px solid #e0e0e0; text-align: left; padding: 12px 8px; vertical-align: top; }
    th { color: #666; font-size: 11px; letter-spacing: .04em; text-transform: uppercase; }
    pre { white-space: pre-wrap; overflow: auto; overflow-wrap: anywhere; }
    .ai-controls { display: flex; gap: 10px; align-items: stretch; }
    .ai-controls input { flex: 1; min-width: 0; }
    .model-controls { display: flex; align-items: stretch; gap: 10px; max-width: 700px; }
    .model-controls select { flex: 1; min-width: 0; }
    .model-info { margin: 6px 0 14px; font-size: 13px; }
    .ai-results { max-height: 360px; overflow-y: auto; display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px; margin-top: 12px; }
    .ai-domain-row { display: flex; align-items: flex-start; gap: 8px; border: 1px solid #d4d4d4; border-radius: 3px; padding: 10px; background: #fafafa; font-size: 13px; font-weight: 400; cursor: pointer; }
    .ai-domain-row input { width: auto; flex: 0 0 auto; margin-top: 3px; accent-color: #222; }
    .ai-domain-details { display: grid; gap: 3px; min-width: 0; flex: 1; }
    .ai-domain-title { overflow-wrap: anywhere; font-weight: 600; }
    .ai-domain-dns, .ai-domain-description { color: #666; font-size: 12px; line-height: 1.4; }
    .ai-block-controls { margin-top: 12px; padding: 14px; border: 1px solid #d4d4d4; border-radius: 3px; background: #fafafa; }
    .ai-duration-row { max-width: 320px; margin-bottom: 12px; }
    dialog { width: min(680px, calc(100% - 28px)); max-height: 85vh; overflow: auto; padding: 0; border: 1px solid #999; border-radius: 4px; background: #fff; color: #171717; }
    dialog::backdrop { background: rgba(0, 0, 0, .45); }
    .dialog-header { position: sticky; top: 0; z-index: 1; background: #fff; display: flex; align-items: center; justify-content: space-between; gap: 16px; padding: 20px 22px; border-bottom: 1px solid #ddd; }
    .dialog-header h2 { margin: 0; }
    .dialog-content { padding: 20px 22px; }
    .blocking-item { padding: 14px 0; border-bottom: 1px solid #ddd; display: flex; align-items: flex-start; justify-content: space-between; gap: 16px; }
    .blocking-domains { overflow-wrap: anywhere; font-weight: 600; }
    .blocking-meta { font-size: 13px; margin-top: 5px; }
    .blocking-actions { margin-top: 18px; }
    #login { max-width: 410px; margin: 15vh auto; padding: 30px; border-top: 4px solid #171717; }
    #login .actions button { width: 100%; }
    #app { display: none; }
    @media (max-width: 760px) {
      .wrap { padding: 24px 14px 40px; }
      .grid, .form-grid, .ai-results { grid-template-columns: 1fr; }
      .top { align-items: flex-start; flex-direction: column; }
      .ai-controls { flex-direction: column; }
      .model-controls { flex-direction: column; }
      .card, .panel { padding: 18px; }
      #login { margin: 10vh auto; padding: 22px; }
    }
  </style>
</head>
<body>
  <main class="wrap">
    <section id="login" class="panel">
      <h1>Вход</h1>
      <label for="login-password">Пароль панели</label>
      <input id="login-password" type="password" autocomplete="current-password">
      <div class="actions" style="margin-top:12px"><button id="login-button">Войти</button></div>
      <div id="login-message" class="notice error" style="display:none"></div>
    </section>

    <section id="app">
      <div class="dashboard-layout">
        <div class="dashboard-main">
      <header class="top">
        <div class="actions"><button class="secondary" id="blocking-open-button">Блокировки</button><button class="secondary" id="router-open-button">Состояние Huawei</button><button class="secondary" id="refresh-button">Обновить</button><button class="secondary" id="logout-button">Выйти</button></div>
      </header>

      <div id="message" class="notice" style="display:none"></div>

      <div class="grid">
        <div class="card"><div class="muted">Активные политики</div><div class="metric" id="active-count">—</div></div>
        <div class="card"><div class="muted">Сайтов в Huawei</div><div class="metric" id="router-count">—</div></div>
        <div class="card"><div class="muted">URL-фильтр</div><div class="metric" id="router-state">—</div></div>
      </div>

      <section class="panel">
        <h2>Локальная нейросеть для подбора блокировок</h2>
        <p class="muted">Опиши запрос обычными словами — например: «киберспортивные ресурсы» или «сайты с рецептами».</p>
        <label for="ai-model">Модель LM Studio</label>
        <div class="model-controls">
          <select id="ai-model"><option value="">Автоматически</option></select>
          <button class="secondary" id="ai-model-refresh" type="button">Обновить модели</button>
        </div>
        <p id="ai-model-info" class="muted model-info" role="status">Проверяем загруженные модели…</p>
        <div class="ai-controls">
          <input id="ai-query" type="text" maxlength="500" placeholder="Какие сайты нужно заблокировать?">
          <button id="ai-ask-button">Спросить ИИ</button>
        </div>
        <div id="ai-answer" class="notice" style="display:none"></div>
        <details id="ai-model-debug" class="muted" style="display:none;margin-top:8px">
          <summary>Технический фрагмент ответа модели</summary>
          <pre id="ai-model-excerpt" style="white-space:pre-wrap;overflow-wrap:anywhere"></pre>
        </details>
        <div id="ai-domain-list" class="ai-results"></div>
        <div id="ai-block-controls" class="ai-block-controls" style="display:none">
          <div class="ai-duration-row">
            <label for="ai-duration">На какой срок заблокировать выбранные сайты?</label>
            <select id="ai-duration">
              <option value="30">30 минут</option>
              <option value="60" selected>1 час</option>
              <option value="180">3 часа</option>
              <option value="1440">24 часа</option>
              <option value="">До отмены</option>
            </select>
          </div>
          <div class="actions">
            <button id="ai-block-all-button">Заблокировать все предложенные</button>
            <button class="secondary" id="ai-block-button" disabled>Заблокировать выбранные</button>
            <button class="secondary" id="ai-use-button" disabled>Перенести в форму</button>
            <span id="ai-selection-count" class="muted" style="align-self:center"></span>
          </div>
        </div>
      </section>

      <section class="panel">
        <h2>Новое правило блокировки</h2>
        <div class="form-grid">
          <div class="full">
            <label for="duration">Продолжительность</label>
            <select id="duration">
              <option value="30">30 минут</option>
              <option value="60" selected>1 час</option>
              <option value="180">3 часа</option>
              <option value="1440">24 часа</option>
              <option value="">До отмены</option>
            </select>
          </div>
          <div class="full">
            <label for="domains">Домены (по одному в строке или через запятую)</label>
            <textarea id="domains" placeholder="Укажи домены сайтов"></textarea>
          </div>
          <div class="full">
            <p class="muted">Полный режим блокирует URL и найденные IPv4 на всех портах, закрывая обходы через HTTPS-пути. IP может быть общим для нескольких сайтов, поэтому блокировка способна затронуть посторонние ресурсы; адреса могут меняться. Лимит роутера — до 16 URL-правил и до 16 IP-правил.</p>
          </div>
          <div class="full actions">
            <button id="create-button">Заблокировать на роутере</button>
          </div>
        </div>
      </section>

      <dialog id="blocking-dialog" aria-labelledby="blocking-dialog-title">
        <div class="dialog-header">
          <h2 id="blocking-dialog-title">Блокировки</h2>
          <button class="secondary" id="blocking-close-button" type="button">Закрыть</button>
        </div>
        <div class="dialog-content">
          <div id="blocking-message" class="notice" style="display:none" role="status"></div>
          <p class="muted">Активные правила приложения</p>
          <div id="blocking-list"></div>
          <p class="muted">При синхронизации список URL-фильтра роутера заменяется правилами приложения.</p>
          <div class="actions blocking-actions">
            <button class="secondary" id="blocking-all-button" type="button">Выключить все</button>
            <button class="secondary" id="router-sync-button" type="button">Синхронизировать</button>
            <button class="secondary" id="blocking-refresh-button" type="button">Обновить</button>
          </div>
        </div>
      </dialog>

      <dialog id="router-dialog" aria-labelledby="router-dialog-title">
        <div class="dialog-header">
          <h2 id="router-dialog-title">Состояние Huawei</h2>
          <button class="secondary" id="router-close-button" type="button">Закрыть</button>
        </div>
        <div class="dialog-content">
          <div id="router-warning" class="notice warning" style="display:none"></div>
          <pre id="router-details" class="muted"></pre>
        </div>
      </dialog>
       </div>
      </div>
    </section>
  </main>
  <script>
    const $ = id => document.getElementById(id);
    const state = { policies: [], router: null, aiDomains: [] };
    let blockingBusy = false;

    async function api(path, options = {}) {
      const response = await fetch(path, {
        credentials: 'same-origin',
        ...options,
        headers: { 'Content-Type': 'application/json', ...(options.headers || {}) }
      });
      const text = await response.text();
      let body = {};
      try { body = text ? JSON.parse(text) : {}; } catch (_) { body = { detail: text }; }
      if (!response.ok) throw new Error(body.detail || `HTTP ${response.status}`);
      return body;
    }

    function escapeHtml(value) {
      return String(value).replace(/[&<>'"]/g, char => ({ '&':'&amp;', '<':'&lt;', '>':'&gt;', "'":'&#39;', '"':'&quot;' }[char]));
    }

    function showMessage(text, error = false, warning = false) {
      const node = $('message');
      node.textContent = text;
      node.className = error ? 'notice error' : (warning ? 'notice warning' : 'notice');
      node.style.display = text ? 'block' : 'none';
    }

    function showLoginMessage(text) {
      const node = $('login-message');
      node.textContent = text;
      node.style.display = text ? 'block' : 'none';
    }

    function showApp(authenticated) {
      $('login').style.display = authenticated ? 'none' : 'block';
      $('app').style.display = authenticated ? 'block' : 'none';
    }

    function renderAiDomains() {
      const list = $('ai-domain-list');
      list.innerHTML = state.aiDomains.map(item => `
        <label class="ai-domain-row">
          <input type="checkbox" class="ai-domain-check" value="${escapeHtml(item.domain)}">
          <span class="ai-domain-details">
            <span class="ai-domain-title">${escapeHtml(item.domain)}${item.name && item.name !== item.domain ? ` <span class="muted">(${escapeHtml(item.name)})</span>` : ''}</span>
            <span class="muted">${escapeHtml(({ russia: 'Россия', foreign: 'Другие сайты' })[item.region_group] || '')}</span>
            <span class="ai-domain-dns">${item.resolved ? 'DNS: найден IPv4-адрес' : `DNS: IPv4 не найден${item.dns_error ? ` — ${escapeHtml(item.dns_error)}` : ''}; URL-фильтр всё равно доступен, IP-режим будет неполным`}</span>
            <span class="ai-domain-description">${escapeHtml(item.reason || '')}</span>
          </span>
        </label>`).join('');
      list.querySelectorAll('.ai-domain-check').forEach(input => input.addEventListener('change', updateAiSelection));
      updateAiSelection();
    }

    let aiBlocking = false;
    function updateAiSelection() {
      const selected = document.querySelectorAll('.ai-domain-check:checked').length;
      $('ai-selection-count').textContent = selected ? `Выбрано: ${selected}` : '';
      $('ai-use-button').disabled = aiBlocking || selected === 0;
      $('ai-block-button').disabled = aiBlocking || selected === 0;
      $('ai-block-all-button').disabled = aiBlocking || state.aiDomains.length === 0;
    }

    async function loadAiModels() {
      const select = $('ai-model');
      const previous = select.value;
      const button = $('ai-model-refresh');
      button.disabled = true;
      $('ai-model-info').textContent = 'Проверяем загруженные модели…';
      try {
        const result = await api('/api/ai/models');
        const models = result.models || [];
        select.replaceChildren(new Option('Автоматически', ''));
        models.forEach(model => select.add(new Option(`${model.name} (${model.id})`, model.id)));
        if (previous && models.some(model => model.id === previous)) select.value = previous;
        const automatic = models.find(model => model.id === result.automatic);
        $('ai-model-info').textContent = !models.length
          ? 'Нет загруженной чат-модели. Загрузи модель в LM Studio и обнови список.'
          : previous && !select.value
            ? 'Ранее выбранная модель больше не загружена. Включён автоматический выбор.'
            : `Загружено моделей: ${models.length}. Автоматически: ${automatic ? automatic.name : '—'}.`;
      } catch (error) {
        select.replaceChildren(new Option('Автоматически', ''));
        $('ai-model-info').textContent = `Не удалось получить модели: ${error.message}`;
      } finally { button.disabled = false; }
    }

    async function askAi() {
      const query = $('ai-query').value.trim();
      if (!query) { showMessage('Напиши запрос для ИИ.', true); return; }
      $('ai-ask-button').disabled = true;
      $('ai-ask-button').textContent = 'Модель думает…';
      try {
        const result = await api('/api/ai/query', { method: 'POST', body: JSON.stringify({ query, limit: 16, model_id: $('ai-model').value || null }) });
        if (result.source_model) $('ai-model-info').textContent = `Модель для последнего запроса: ${result.source_model}.`;
        state.aiDomains = result.domains || [];
        const warning = result.warning ? ` Предупреждение: ${result.warning}` : '';
        $('ai-answer').textContent = `${result.answer || 'Список сайтов готов.'} Кандидатов: ${result.candidate_count}; с IPv4: ${result.count}. Можно заблокировать все предложенные сайты или отметить только нужные. Без IPv4 IP-режим будет неполным. Лимит B315 — 16 URL-правил на все активные политики.${warning}`;
        $('ai-answer').style.display = 'block';
        $('ai-block-controls').style.display = state.aiDomains.length ? 'block' : 'none';
        $('ai-model-excerpt').textContent = result.model_excerpt || '';
        $('ai-model-debug').style.display = result.model_excerpt ? 'block' : 'none';
        renderAiDomains();
      } catch (error) { showMessage(error.message, true); }
      finally {
        $('ai-ask-button').disabled = false;
        $('ai-ask-button').textContent = 'Спросить ИИ';
      }
    }

    function useAiSelection() {
      const selected = [...document.querySelectorAll('.ai-domain-check:checked')].map(input => input.value);
      const textarea = $('domains');
      const domains = textarea.value.split(/[\n,;]+/).map(value => value.trim()).filter(Boolean);
      const seen = new Set(domains.map(domain => domain.toLowerCase()));
      let added = 0;
      selected.forEach(domain => {
        if (!seen.has(domain.toLowerCase())) {
          domains.push(domain);
          seen.add(domain.toLowerCase());
          added += 1;
        }
      });
      textarea.value = domains.join('\n');
      $('domains').focus();
      showMessage(`В форму добавлено новых доменов: ${added}. Проверь список и нажми «Заблокировать на роутере».`);
    }

    function routerEnabled(router) {
      return router && router.switch && String(router.switch.firewallurlfilterswitch) === '1';
    }

    function extractRouterRules(router) {
      const filters = router?.filters || {};
      const list = filters.blackurlfilters?.urlfilter || filters.urlfilters?.urlfilter || [];
      return Array.isArray(list) ? list : (list ? [list] : []);
    }

    function extractRouterIpRules(router) {
      const filters = router?.ip_filters?.IPFilters?.IPFilter || [];
      return Array.isArray(filters) ? filters : (filters ? [filters] : []);
    }

    function renderPolicies() {
      const active = state.policies.filter(policy => policy.status === 'active');
      $('active-count').textContent = active.length;
      $('blocking-all-button').disabled = blockingBusy || !active.length;
      $('blocking-refresh-button').disabled = blockingBusy;
      $('router-sync-button').disabled = blockingBusy;
      $('blocking-list').innerHTML = active.map(policy => {
        const domains = policy.domains.map(escapeHtml).join(', ');
        const expires = policy.expires_at ? new Date(policy.expires_at).toLocaleString('ru-RU') : 'до отмены';
        const applied = policy.router_applied
          ? (policy.router_error ? 'Применено с предупреждением' : 'Применено при последней синхронизации')
          : 'Не применено к роутеру';
        return `<div class="blocking-item"><div><div class="blocking-domains">${domains}</div><div class="blocking-meta muted">${escapeHtml(expires)} · ${escapeHtml(applied)}</div></div><button class="secondary" type="button" data-cancel-policy="${Number(policy.id)}" ${blockingBusy ? 'disabled' : ''}>Выключить</button></div>`;
      }).join('') || '<p class="muted">Активных блокировок нет.</p>';
    }

    function showBlockingMessage(text, error = false) {
      const node = $('blocking-message');
      node.textContent = text;
      node.className = error ? 'notice error' : 'notice';
      node.style.display = text ? 'block' : 'none';
    }

    async function cancelBlocking(path) {
      if (blockingBusy) return;
      blockingBusy = true;
      renderPolicies();
      showBlockingMessage('Выключаем блокировку…');
      try {
        const result = await api(path, { method: 'POST' });
        const sync = result.sync;
        if (!sync) {
          showBlockingMessage('Это правило уже выключено или активных правил нет.');
        } else if (!sync.router_applied) {
          showBlockingMessage(`Правила отменены в приложении, но роутер не обновлён: ${sync.router_error || 'нет связи'}. Повтори синхронизацию.`, true);
        } else if (sync.router_warning) {
          showBlockingMessage(`Правила отменены; проверь предупреждение роутера: ${sync.router_warning}`, true);
        } else {
          showBlockingMessage('Правило выключено. Если сайт есть в другом правиле, он останется заблокирован.');
        }
        await refresh();
      } catch (error) {
        showBlockingMessage(error.message, true);
      } finally {
        blockingBusy = false;
        renderPolicies();
      }
    }

    async function refresh() {
      try {
        state.policies = await api('/api/policies');
        renderPolicies();
        state.router = await api('/api/router/status');
        if (state.router.connected) {
          const rules = extractRouterRules(state.router);
          const ipRules = extractRouterIpRules(state.router);
          $('router-count').textContent = rules.length;
          const ipEnabled = state.router.switch && String(state.router.switch.FirewallIPFilterSwitch) === '1';
          $('router-state').textContent = routerEnabled(state.router) && ipEnabled ? 'Полный режим' : (routerEnabled(state.router) ? 'URL-фильтр' : 'Выключен');
          $('router-state').className = routerEnabled(state.router) ? 'metric status-ok' : 'metric status-bad';
          $('router-details').textContent = JSON.stringify({ switch: state.router.switch, url_filters: rules, ip_filters: ipRules }, null, 2);
          $('router-warning').textContent = state.router.warning ? `Предупреждение: ${state.router.warning}` : '';
          $('router-warning').style.display = state.router.warning ? 'block' : 'none';
        } else {
          $('router-count').textContent = '—';
          $('router-state').textContent = 'Ошибка';
          $('router-state').className = 'metric status-bad';
          $('router-details').textContent = state.router.error || 'Не удалось подключиться';
          $('router-warning').textContent = '';
          $('router-warning').style.display = 'none';
        }
      } catch (error) {
        showMessage(error.message, true);
        if ($('router-dialog').open) $('router-details').textContent = error.message;
        if ($('blocking-dialog').open) showBlockingMessage(error.message, true);
      }
    }

    async function login() {
      try {
        await api('/api/auth/login', { method: 'POST', body: JSON.stringify({ password: $('login-password').value }) });
        showLoginMessage('');
        showApp(true);
        loadAiModels();
        await refresh();
      } catch (error) { showLoginMessage(error.message); }
    }

    async function submitPolicy(domains, clearTextarea = false, durationValue = $('duration').value) {
      domains = domains.map(value => value.trim()).filter(Boolean);
      if (!domains.length) { showMessage('Выбери хотя бы один домен.', true); return false; }
      if (domains.length > 16) { showMessage('На Huawei можно задать не более 16 URL-правил.', true); return false; }
      try {
        const result = await api('/api/policies', {
          method: 'POST',
          body: JSON.stringify({ duration_minutes: durationValue ? Number(durationValue) : null, domains })
        });
        const sync = result.sync;
        showMessage(
          sync.router_applied
            ? `Правило сохранено и передано в Huawei.${sync.router_warning ? ` Предупреждение: ${sync.router_warning}` : ''}`
            : `Правило сохранено, но роутер не обновлён: ${sync.router_error || 'неизвестная ошибка'}`,
          !sync.router_applied,
          Boolean(sync.router_warning)
        );
        if (clearTextarea && sync.router_applied) $('domains').value = '';
        await refresh();
        return Boolean(sync.router_applied);
      } catch (error) { showMessage(error.message, true); }
      return false;
    }

    async function createPolicy() {
      const domains = $('domains').value.split(/[\n,;]+/).map(value => value.trim()).filter(Boolean);
      await submitPolicy(domains, true);
    }

    async function blockAiDomains(domains, button) {
      if (aiBlocking || !domains.length) return;
      aiBlocking = true;
      const originalLabel = button.textContent;
      updateAiSelection();
      button.textContent = 'Применяю правило…';
      try {
        if (await submitPolicy(domains, false, $('ai-duration').value)) {
          document.querySelectorAll('.ai-domain-check:checked').forEach(input => { input.checked = false; });
        }
      } finally {
        button.textContent = originalLabel;
        aiBlocking = false;
        updateAiSelection();
      }
    }

    async function quickBlockAiSelection() {
      const domains = [...document.querySelectorAll('.ai-domain-check:checked')].map(input => input.value);
      await blockAiDomains(domains, $('ai-block-button'));
    }

    async function quickBlockAllAi() {
      await blockAiDomains(state.aiDomains.map(item => item.domain), $('ai-block-all-button'));
    }

    $('login-button').addEventListener('click', login);
    $('login-password').addEventListener('keydown', event => { if (event.key === 'Enter') login(); });
    $('ai-ask-button').addEventListener('click', askAi);
    $('ai-model-refresh').addEventListener('click', loadAiModels);
    $('ai-query').addEventListener('keydown', event => { if (event.key === 'Enter') askAi(); });
    $('ai-use-button').addEventListener('click', useAiSelection);
    $('ai-block-button').addEventListener('click', quickBlockAiSelection);
    $('ai-block-all-button').addEventListener('click', quickBlockAllAi);
    $('create-button').addEventListener('click', createPolicy);
    $('refresh-button').addEventListener('click', refresh);
    $('blocking-open-button').addEventListener('click', () => {
      showBlockingMessage('');
      if (!$('blocking-dialog').open) $('blocking-dialog').showModal();
      refresh();
    });
    $('blocking-close-button').addEventListener('click', () => $('blocking-dialog').close());
    $('blocking-refresh-button').addEventListener('click', refresh);
    $('blocking-list').addEventListener('click', event => {
      const button = event.target.closest('button[data-cancel-policy]');
      if (button && !button.disabled) cancelBlocking(`/api/policies/${button.dataset.cancelPolicy}/cancel`);
    });
    $('blocking-all-button').addEventListener('click', () => cancelBlocking('/api/policies/cancel-all'));
    $('router-open-button').addEventListener('click', () => {
      if (!$('router-dialog').open) $('router-dialog').showModal();
      refresh();
    });
    $('router-close-button').addEventListener('click', () => $('router-dialog').close());
    $('router-sync-button').addEventListener('click', async () => {
      if (blockingBusy) return;
      blockingBusy = true;
      renderPolicies();
      showBlockingMessage('Синхронизируем…');
      try {
        const result = await api('/api/router/sync', { method: 'POST' });
        if (!result.router_applied) {
          showBlockingMessage(`Роутер не обновлён: ${result.router_error || 'нет связи'}.`, true);
        } else {
          showBlockingMessage(
            result.router_warning ? `Синхронизация завершена с предупреждением: ${result.router_warning}` : 'Синхронизация завершена.',
            Boolean(result.router_warning)
          );
        }
        await refresh();
      } catch (error) {
        showBlockingMessage(error.message, true);
      } finally {
        blockingBusy = false;
        renderPolicies();
      }
    });
    $('logout-button').addEventListener('click', async () => {
      await api('/api/auth/logout', { method: 'POST' });
      if ($('router-dialog').open) $('router-dialog').close();
      if ($('blocking-dialog').open) $('blocking-dialog').close();
      showApp(false);
    });

    api('/api/auth/me').then(async result => {
      showApp(result.authenticated);
      if (result.authenticated) {
        loadAiModels();
        await refresh();
      }
    });
  </script>
</body>
</html>
'''


# Встроенный каталог сайтов. Указывай домены в кавычках через запятую.
# Источники части записей и категорий:
# Curlie Domain-Level Multi-Label Content Classification Benchmark —
# Thomas Weiß и Timo Baumann, на основе Homepage2Vec (Lugeon, Piccardi, West).
# https://zenodo.org/records/19943663 (CC BY 4.0)
# NetAPI Top 1 Million Websites — https://netapi.com/top-1-mln-websites/ (CC BY 4.0)
# Дополнительные домены — SBUP, https://www.sbup.com/.
# Лицензия CC BY 4.0: https://creativecommons.org/licenses/by/4.0/
# Данные отобраны, категории переведены, домены приведены к единому формату.
SITE_CATALOG: dict[str, tuple[str, ...]] = {
    'Магазин электроники': (
        'amazon.com',
        'ebay.com',
        'aliexpress.com',
        'walmart.com',
        'bestbuy.com',
        'target.com',
        'newegg.com',
        'bhphotovideo.com',
        'adorama.com',
        'mediamarkt.de',
        'fnac.com',
        'jd.com',
        'pinduoduo.com',
        'flipkart.com',
        'ozon.ru',
        'dns-shop.ru',
    ),
    'Магазин одежды': (
        'asos.com',
        'zara.com',
        'hm.com',
        'uniqlo.com',
        'gap.com',
        'nordstrom.com',
        'macys.com',
        'shein.com',
        'temu.com',
        'farfetch.com',
        'ssense.com',
        'net-a-porter.com',
        'zalando.de',
        'wildberries.ru',
        'lamoda.ru',
        'myntra.com',
    ),
    'Магазин обуви': (
        'nike.com',
        'adidas.com',
        'footlocker.com',
        'dsw.com',
        'zappos.com',
        'clarks.com',
        'newbalance.com',
        'puma.com',
        'vans.com',
        'converse.com',
        'sketchers.com',
        'timberland.com',
        'ecco.com',
        'geox.com',
        'lamoda.ru',
        'wildberries.ru',
    ),
    'Магазин косметики': (
        'sephora.com',
        'ulta.com',
        'sephora.fr',
        'douglas.de',
        'boots.com',
        'cultbeauty.co.uk',
        'lookfantastic.com',
        'feelunique.com',
        'iherb.com',
        'nyxcosmetics.com',
        'macys.com',
        'nordstrom.com',
        'goldapple.ru',
        'letu.ru',
        'wildberries.ru',
        'ozon.ru',
    ),
    'Магазин продуктов': (
        'walmart.com',
        'kroger.com',
        'tesco.com',
        'carrefour.fr',
        'aholddelhaize.com',
        'instacart.com',
        'freshdirect.com',
        'peapod.com',
        'sainsburys.co.uk',
        'asda.com',
        'morrisons.com',
        'waitrose.com',
        'auchan.fr',
        'metro.de',
        'perekrestok.ru',
        'magnit.ru',
    ),
    'Магазин мебели': (
        'ikea.com',
        'wayfair.com',
        'homedepot.com',
        'lowes.com',
        'ashleyfurniture.com',
        'westelm.com',
        'cb2.com',
        'potterybarn.com',
        'restorationhardware.com',
        'article.com',
        'overstock.com',
        'walmart.com',
        'jysk.com',
        'made.com',
        'hoff.ru',
        'lazurit.com',
    ),
    'Магазин стройматериалов': (
        'homedepot.com',
        'lowes.com',
        'leroymerlin.fr',
        'bauhaus.info',
        'obi.de',
        'castorama.fr',
        'bricodepot.fr',
        'toolstation.com',
        'screwfix.com',
        'wickes.co.uk',
        'xn----dtbfcohnqfimkbod1mpa.xn--p1ai',
        'petrovich.ru',
        'leroymerlin.ru',
        'maxidom.ru',
        'castorama.ru',
        'obi.ru',
    ),
    'Магазин зоотоваров': (
        'chewy.com',
        'petco.com',
        'petsmart.com',
        'petflow.com',
        'zooplus.com',
        'zooplus.de',
        'bitiba.co.uk',
        'medpets.nl',
        'petcircle.com.au',
        'petbarn.com.au',
        'petsathome.com',
        'zoobusiness.ru',
        'petshop.ru',
        'fourpaws.ru',
        'lepetshop.ru',
        'zoomag.ru',
    ),
    'Магазин автозапчастей': (
        'autozone.com',
        'advanceautoparts.com',
        'oreillyauto.com',
        'napaonline.com',
        'rockauto.com',
        'partsgeek.com',
        'eurocarparts.com',
        'gsfcarparts.com',
        'oscaro.com',
        'mister-auto.com',
        'autodoc.co.uk',
        'autodoc.de',
        'exist.ru',
        'emex.ru',
        'autoparts.ru',
        'kolesa.ru',
    ),
    'Магазин спортивных товаров': (
        'decathlon.com',
        'dickssportinggoods.com',
        'rei.com',
        'academy.com',
        'sportsmans.com',
        'cabelas.com',
        'basspro.com',
        'backcountry.com',
        'moosejaw.com',
        'evo.com',
        'snowinn.com',
        'wiggle.com',
        'chainreactioncycles.com',
        'sportmaster.ru',
        'decathlon.ru',
        'kant.ru',
    ),
    'Социальная сеть общего профиля': (
        'facebook.com',
        'instagram.com',
        'twitter.com',
        'linkedin.com',
        'pinterest.com',
        'reddit.com',
        'tumblr.com',
        'snapchat.com',
        'vk.com',
        'ok.ru',
        'weibo.com',
        'wechat.com',
        'line.me',
        'kakaocorp.com',
        'douyin.com',
        'tiktok.com',
    ),
    'Социальная сеть для друзей': (
        'facebook.com',
        'instagram.com',
        'snapchat.com',
        'whatsapp.com',
        'telegram.org',
        'signal.org',
        'discord.com',
        'vk.com',
        'ok.ru',
        'line.me',
        'wechat.com',
        'kakaotalk.com',
        'imo.im',
        'viber.com',
        'hike.com',
        'zalo.me',
    ),
    'Социальная сеть для коллег': (
        'linkedin.com',
        'xing.com',
        'viadeo.com',
        'glassdoor.com',
        'indeed.com',
        'angel.co',
        'wellfound.com',
        'polywork.com',
        'lunchclub.com',
        'slack.com',
        'teams.microsoft.com',
        'workplace.com',
        'yammer.com',
        'chatter.com',
        'bebee.com',
        'joinhandshake.com',
    ),
    'Социальная сеть для путешественников': (
        'tripadvisor.com',
        'couchsurfing.com',
        'warmshowers.org',
        'bewelcome.org',
        'hospitalityclub.org',
        'servas.org',
        'workaway.info',
        'helpx.net',
        'wwoof.net',
        'worldpackers.com',
        'trustedhousesitters.com',
        'nomador.com',
        'housecarers.com',
        'mindmyhouse.com',
        'tripscout.com',
        'tourradar.com',
    ),
    'Социальная сеть для родителей': (
        'babycenter.com',
        'whattoexpect.com',
        'motherandbaby.co.uk',
        'netmums.com',
        'mumsnet.com',
        'parents.com',
        'familyeducation.com',
        'care.com',
        'sittercity.com',
        'urbansitter.com',
        'bambino.com',
        'kidspot.com.au',
        'raisingchildren.net.au',
        'parents.ru',
        '7ya.ru',
    ),
    'Социальная сеть для садоводов': (
        'gardenweb.com',
        'garden.org',
        'davesgarden.com',
        'houzz.com',
        'gardeningknowhow.com',
        'rhs.org.uk',
        'gardenersworld.com',
        'growveg.com',
        'rareseeds.com',
        'bountifulgardens.org',
        'seedsaversexchange.org',
        'gardenista.com',
        'gardeningchannel.com',
        'ogorod.ru',
        'sadovod.ru',
    ),
    'Социальная сеть для рыболовов': (
        'bassresource.com',
        'fishingnotes.com',
        'takemefishing.org',
        'fishingbooker.com',
        'anglersnet.co.uk',
        'totalfishing.com.au',
        'fishing.net.nz',
        'fishbrain.com',
        'fishidy.com',
        'in-fisherman.com',
        'fieldandstream.com',
        'outdoorlife.com',
        'rybalka.ru',
        'fishing.ru',
        'rybolov.org',
        'rybalka.com',
    ),
    'Социальная сеть для кулинаров': (
        'allrecipes.com',
        'food.com',
        'epicurious.com',
        'bonappetit.com',
        'tasty.co',
        'delish.com',
        'seriouseats.com',
        'food52.com',
        'yummly.com',
        'cookpad.com',
        'kitchenstories.com',
        'marthastewart.com',
        'eda.ru',
        'povarenok.ru',
        'say7.info',
        'kulinar.ru',
    ),
    'Социальная сеть для спортсменов': (
        'strava.com',
        'mapmyrun.com',
        'garmin.com',
        'runkeeper.com',
        'nike.com',
        'adidas.com',
        'underarmour.com',
        'myfitnesspal.com',
        'fitbit.com',
        'trainingpeaks.com',
        'trainerroad.com',
        'zwift.com',
        'peloton.com',
        'komoot.com',
        'ridewithgps.com',
        'plotaroute.com',
    ),
    'Социальная сеть для музыкантов': (
        'soundcloud.com',
        'bandcamp.com',
        'reverbnation.com',
        'myspace.com',
        'audiomack.com',
        'mixcloud.com',
        'last.fm',
        'discogs.com',
        'songkick.com',
        'bandsintown.com',
        'musescore.com',
        'ultimate-guitar.com',
        'chordify.net',
        'tabs.ultimate-guitar.com',
        'guitartabs.cc',
        'songsterr.com',
    ),
    'Новостной портал': (
        'rbc.ru',
        'lenta.ru',
        'ria.ru',
        'kommersant.ru',
        'vedomosti.ru',
        'iz.ru',
        'gazeta.ru',
        'tass.ru',
        'interfax.ru',
        'mk.ru',
        'rg.ru',
        'kp.ru',
        'aif.ru',
        'fontanka.ru',
        'life.ru',
        'news.ru',
        'm24.ru',
        '5-tv.ru',
        'tvzvezda.ru',
        'ngs.ru',
        'ura.news',
        'expert.ru',
        'rosbalt.ru',
        'bbc.com',
        'cnn.com',
        'nytimes.com',
        'theguardian.com',
        'reuters.com',
        'apnews.com',
        'aljazeera.com',
        'dw.com',
        'france24.com',
    ),
    'Газета онлайн': (
        'kommersant.ru',
        'rbc.ru',
        'tass.ru',
        'rg.ru',
        'mk.ru',
        'kp.ru',
        'aif.ru',
        'interfax.ru',
        'ng.ru',
        'rosbalt.ru',
        'nytimes.com',
        'washingtonpost.com',
        'thetimes.co.uk',
        'telegraph.co.uk',
        'independent.co.uk',
        'latimes.com',
        'usatoday.com',
        'nypost.com',
        'wsj.com',
        'ft.com',
        'lemonde.fr',
        'spiegel.de',
        'elpais.com',
        'corriere.it',
    ),
    'Журнал онлайн': (
        'time.com',
        'forbes.com',
        'fortune.com',
        'bloomberg.com',
        'economist.com',
        'businessinsider.com',
        'newyorker.com',
        'vanityfair.com',
        'vogue.com',
        'gq.com',
        'esquire.com',
        'cosmopolitan.com',
        'elle.com',
        'harpersbazaar.com',
        'vogue.ru',
        'tatler.ru',
    ),
    'Новости технологий': (
        'techcrunch.com',
        'theverge.com',
        'wired.com',
        'arstechnica.com',
        'engadget.com',
        'gizmodo.com',
        'cnet.com',
        'zdnet.com',
        'venturebeat.com',
        'recode.net',
        'protocol.com',
        'theinformation.com',
        'techradar.com',
        'tomshardware.com',
        'iguides.ru',
        'ferra.ru',
    ),
    'Новости спорта': (
        'espn.com',
        'si.com',
        'foxsports.com',
        'cbssports.com',
        'bleacherreport.com',
        'skysports.com',
        'bbc.com',
        'goal.com',
        'espnfc.com',
        'transfermarkt.com',
        'sport-express.ru',
        'championat.com',
        'sports.ru',
        'matchtv.ru',
        'soccerway.com',
    ),
    'Новости шоу-бизнеса': (
        'tmz.com',
        'people.com',
        'usmagazine.com',
        'eonline.com',
        'hollywoodreporter.com',
        'variety.com',
        'deadline.com',
        'billboard.com',
        'rollingstone.com',
        'spin.com',
        'pitchfork.com',
        'vulture.com',
        'justjared.com',
        'perezhilton.com',
        'starhit.ru',
        'hellomagrussia.ru',
    ),
    'Новости науки': (
        'sciencedaily.com',
        'nature.com',
        'sciencemag.org',
        'newscientist.com',
        'scientificamerican.com',
        'space.com',
        'livescience.com',
        'phys.org',
        'eurekalert.org',
        'sciencenews.org',
        'quantamagazine.org',
        'the-scientist.com',
        'nplus1.ru',
        'indicator.ru',
        'science.ru',
        'elementy.ru',
    ),
    'Новости медицины': (
        'medscape.com',
        'webmd.com',
        'mayoclinic.org',
        'nih.gov',
        'cdc.gov',
        'who.int',
        'medicalnewstoday.com',
        'healthline.com',
        'verywellhealth.com',
        'statnews.com',
        'medpagetoday.com',
        'medvestnik.ru',
        'remedium.ru',
        'pharmvestnik.ru',
        'medaboutme.ru',
        'zdorovieinfo.ru',
    ),
    'Агрегатор новостей': (
        'news.google.com',
        'apple.news',
        'flipboard.com',
        'smartnews.com',
        'newsbreak.com',
        'feedly.com',
        'techmeme.com',
        'allsides.com',
        'ground.news',
        'newstral.com',
        'rivva.de',
        'mixx.com',
        'newsnow.co.uk',
        '1news.ru',
        'smi2.ru',
        'news.rambler.ru',
    ),
    'Сайт погоды': (
        'weather.com',
        'accuweather.com',
        'wunderground.com',
        'weather.gov',
        'metoffice.gov.uk',
        'yr.no',
        'weatherbug.com',
        'intellicast.com',
        'forecast.io',
        'windy.com',
        'meteoblue.com',
        'weather.ru',
        'gismeteo.ru',
        'yandex.ru',
        'rp5.ru',
        'meteoinfo.ru',
    ),
    'Сайт университета': (
        'harvard.edu',
        'mit.edu',
        'stanford.edu',
        'ox.ac.uk',
        'cam.ac.uk',
        'berkeley.edu',
        'princeton.edu',
        'yale.edu',
        'columbia.edu',
        'uchicago.edu',
        'caltech.edu',
        'ethz.ch',
        'sorbonne-universite.fr',
        'msu.ru',
        'spbu.ru',
        'hse.ru',
    ),
    'Сайт школы': (
        'khanacademy.org',
        'school.edu',
        'greatschools.org',
        'niche.com',
        'usnews.com',
        'publicschooldata.org',
        'schooldigger.com',
        'education.com',
        'pbslearningmedia.org',
        'brainpop.com',
        'abcya.com',
        'starfall.com',
        'interneturok.ru',
        'foxford.ru',
        'schoolotvet.ru',
        'gdz.ru',
    ),
    'Сайт онлайн-курсов': (
        'coursera.org',
        'udemy.com',
        'edx.org',
        'udacity.com',
        'skillshare.com',
        'pluralsight.com',
        'linkedin.com',
        'khanacademy.org',
        'futurelearn.com',
        'alison.com',
        'openculture.com',
        'stepik.org',
        'openedu.ru',
        'netology.ru',
        'skillbox.ru',
        'geekbrains.ru',
    ),
    'Сайт видеоуроков': (
        'youtube.com',
        'vimeo.com',
        'dailymotion.com',
        'teachertube.com',
        'edpuzzle.com',
        'screencast-o-matic.com',
        'loom.com',
        'ted.com',
        'bigthink.com',
        'masterclass.com',
        'skillshare.com',
        'udemy.com',
        'coursera.org',
        'openedu.ru',
        'interneturok.ru',
        'foxford.ru',
    ),
    'Сайт тестов и экзаменов': (
        'quizlet.com',
        'kahoot.com',
        'quizizz.com',
        'socrative.com',
        'google.com',
        'surveymonkey.com',
        'typeform.com',
        'testportal.pl',
        'onlinetestpad.com',
        'classmarker.com',
        'proprofs.com',
        'examtime.com',
        'goformative.com',
        'edulastic.com',
        'ege.sdamgia.ru',
        'oge.sdamgia.ru',
    ),
    'Сайт научных статей': (
        'arxiv.org',
        'pubmed.ncbi.nlm.nih.gov',
        'jstor.org',
        'springer.com',
        'elsevier.com',
        'wiley.com',
        'nature.com',
        'sciencemag.org',
        'ieee.org',
        'acm.org',
        'researchgate.net',
        'academia.edu',
        'ssrn.com',
        'elibrary.ru',
        'cyberleninka.ru',
        'sci-hub.se',
    ),
    'Сайт электронных библиотек': (
        'gutenberg.org',
        'archive.org',
        'openlibrary.org',
        'hathitrust.org',
        'google.com',
        'books.google.com',
        'libgen.is',
        'z-lib.io',
        'flibusta.is',
        'royallib.com',
        'litmir.me',
        'litres.ru',
        'bookmate.com',
        'alpinabook.ru',
        'labirint.ru',
        'ozon.ru',
    ),
    'Сайт энциклопедий': (
        'wikipedia.org',
        'britannica.com',
        'encyclopedia.com',
        'howstuffworks.com',
        'infoplease.com',
        'worldbookonline.com',
        'scholastic.com',
        'factmonster.com',
        'bigenc.ru',
        'krugosvet.ru',
        'rubricon.com',
        'megabook.ru',
        'dic.academic.ru',
        'ru.wikipedia.org',
    ),
    'Сайт словарей': (
        'merriam-webster.com',
        'dictionary.com',
        'oxfordlearnersdictionaries.com',
        'cambridge.org',
        'collinsdictionary.com',
        'thesaurus.com',
        'vocabulary.com',
        'wordreference.com',
        'linguee.com',
        'multitran.ru',
        'translate.academic.ru',
        'gramota.ru',
        'ozhegov.org',
        'efremova.info',
        'dic.academic.ru',
        'slang.ru',
    ),
    'Сайт репетиторов': (
        'preply.com',
        'italki.com',
        'cambly.com',
        'vipkid.com',
        'tutor.com',
        'wyzant.com',
        'chegg.com',
        'varsitytutors.com',
        'superprof.com',
        'takelessons.com',
        'mytutor.co.uk',
        'tutorful.co.uk',
        'repetitors.info',
        'profi.ru',
        'youdo.com',
        'upstudy.ru',
    ),
    'Сайт онлайн-кинотеатр': (
        'netflix.com',
        'hulu.com',
        'disneyplus.com',
        'hbomax.com',
        'primevideo.com',
        'peacocktv.com',
        'paramountplus.com',
        'appletv.com',
        'mubi.com',
        'criterionchannel.com',
        'kanopy.com',
        'kinopoisk.ru',
        'ivi.ru',
        'okko.tv',
        'more.tv',
        'wink.ru',
    ),
    'Сайт видеохостинга': (
        'youtube.com',
        'vimeo.com',
        'dailymotion.com',
        'twitch.tv',
        'facebook.com',
        'tiktok.com',
        'snapchat.com',
        'rumble.com',
        'odysee.com',
        'bitchute.com',
        'rutube.ru',
        'vk.com',
        'ok.ru',
        'mail.ru',
        '1tv.ru',
        'smotrim.ru',
    ),
    'Сайт аудиостриминга': (
        'spotify.com',
        'music.apple.com',
        'music.youtube.com',
        'soundcloud.com',
        'deezer.com',
        'tidal.com',
        'amazon.com',
        'pandora.com',
        'iheart.com',
        'napster.com',
        'qobuz.com',
        'yandex.ru',
        'vk.com',
        'zvuk.com',
        'boom.ru',
        'music.mail.ru',
    ),
    'Сайт игровой портал': (
        'ign.com',
        'gamespot.com',
        'polygon.com',
        'kotaku.com',
        'eurogamer.net',
        'pcgamer.com',
        'gamesradar.com',
        'destructoid.com',
        'rockpapershotgun.com',
        'venturebeat.com',
        'gamesindustry.biz',
        'stopgame.ru',
        'dtf.ru',
        'kanobu.ru',
        'igromania.ru',
        'playground.ru',
    ),
    'Сайт онлайн-игр': (
        'poki.com',
        'crazygames.com',
        'miniclip.com',
        'kongregate.com',
        'armorgames.com',
        'newgrounds.com',
        'addictinggames.com',
        'y8.com',
        'friv.com',
        'coolmathgames.com',
        'agar.io',
        'slither.io',
        'diep.io',
        'krunker.io',
        'zombs.io',
        'surviv.io',
    ),
    'Сайт стриминга игр': (
        'twitch.tv',
        'youtube.com',
        'facebook.com',
        'mixer.com',
        'dlive.tv',
        'trovo.live',
        'caffeine.tv',
        'smashcast.tv',
        'goodgame.ru',
        'vkplay.live',
        'wasd.tv',
        'streamcraft.com',
        'nimo.tv',
        'douyu.com',
        'huya.com',
        'afreecatv.com',
    ),
    'Сайт киберспорта': (
        'hltv.org',
        'liquipedia.net',
        'esportsearnings.com',
        'escharts.com',
        'vlr.gg',
        'dotabuff.com',
        'op.gg',
        'u.gg',
        'leaguestats.com',
        'trackmania.io',
        'rocketleague.com',
        'fifa.gg',
        'cybersport.ru',
        'championat.com',
        'escorenews.com',
        'bo3.gg',
    ),
    'Сайт фан-сайт фильма': (
        'imdb.com',
        'rottentomatoes.com',
        'metacritic.com',
        'letterboxd.com',
        'themoviedb.org',
        'allmovie.com',
        'filmweb.pl',
        'kinopoisk.ru',
        'film.ru',
        'kino-teatr.ru',
        'afisha.ru',
        'movie.douban.com',
        'filmaffinity.com',
        'senscritique.com',
        'allcinema.net',
        'filmstarts.de',
    ),
    'Сайт комиксов': (
        'marvel.com',
        'dc.com',
        'comixology.com',
        'readcomiconline.to',
        'comicbook.com',
        'comicsalliance.com',
        'comicvine.gamespot.com',
        'comicbookresources.com',
        'newsarama.com',
        'bleedingcool.com',
        'mangaplus.shueisha.co.jp',
        'viz.com',
        'kodansha.us',
        'yenpress.com',
        'darkhorse.com',
        'imagecomics.com',
    ),
    'Сайт аниме': (
        'crunchyroll.com',
        'funimation.com',
        'hulu.com',
        'netflix.com',
        'amazon.com',
        'hidive.com',
        'vrv.co',
        'anime-planet.com',
        'myanimelist.net',
        'anilist.co',
        'kitsu.app',
        'ann.com',
        'animenewsnetwork.com',
        'anidb.net',
        'shikimori.one',
        'anime365.ru',
    ),
    'Сайт банка': (
        'chase.com',
        'bankofamerica.com',
        'wellsfargo.com',
        'citi.com',
        'capitalone.com',
        'usbank.com',
        'pnc.com',
        'td.com',
        'rbc.com',
        'hsbc.com',
        'barclays.co.uk',
        'lloydsbank.com',
        'sberbank.ru',
        'vtb.ru',
        'alfabank.ru',
        'tinkoff.ru',
    ),
    'Сайт онлайн-банка': (
        'paypal.com',
        'venmo.com',
        'cash.app',
        'zellepay.com',
        'revolut.com',
        'monzo.com',
        'starlingbank.com',
        'n26.com',
        'chime.com',
        'varo.com',
        'current.com',
        'aspen.com',
        'tinkoff.ru',
        'sberbank.ru',
        'vtb.ru',
        'alfabank.ru',
    ),
    'Сайт платежной системы': (
        'paypal.com',
        'stripe.com',
        'square.com',
        'adyen.com',
        'checkout.com',
        'braintree.com',
        'worldpay.com',
        'authorize.net',
        '2checkout.com',
        'sagepay.com',
        'klarna.com',
        'afterpay.com',
        'affirm.com',
        'sezzle.com',
        'yoomoney.ru',
        'qiwi.com',
    ),
    'Сайт криптобиржи': (
        'binance.com',
        'coinbase.com',
        'kraken.com',
        'kucoin.com',
        'okx.com',
        'bybit.com',
        'gate.io',
        'huobi.com',
        'crypto.com',
        'bitfinex.com',
        'bitstamp.net',
        'gemini.com',
        'bittrex.com',
        'poloniex.com',
        'upbit.com',
        'bithumb.com',
    ),
    'Сайт инвестиционной платформы': (
        'fidelity.com',
        'vanguard.com',
        'schwab.com',
        'etrade.com',
        'tdameritrade.com',
        'interactivebrokers.com',
        'robinhood.com',
        'webull.com',
        'm1finance.com',
        'betterment.com',
        'wealthfront.com',
        'acorns.com',
        'stash.com',
        'public.com',
        'tinkoff.ru',
        'sberbank.ru',
    ),
    'Сайт страховой компании': (
        'geico.com',
        'progressive.com',
        'statefarm.com',
        'allstate.com',
        'libertymutual.com',
        'farmers.com',
        'nationwide.com',
        'usaa.com',
        'aetna.com',
        'cigna.com',
        'unitedhealthcare.com',
        'anthem.com',
        'ingos.ru',
        'rosgosstrakh.ru',
        'sogaz.ru',
        'alfastrah.ru',
    ),
    'Сайт юридической компании': (
        'lawyers.com',
        'findlaw.com',
        'avvo.com',
        'martindale.com',
        'nolo.com',
        'justia.com',
        'legalzoom.com',
        'rocketlawyer.com',
        'lawdepot.com',
        'uslegalforms.com',
        'contractscounsel.com',
        'pravoved.ru',
        'zakon.ru',
        'garant.ru',
        'consultant.ru',
    ),
    'Сайт бухгалтерской компании': (
        'quickbooks.intuit.com',
        'xero.com',
        'freshbooks.com',
        'waveapps.com',
        'zoho.com',
        'sage.com',
        'netsuite.com',
        'myob.com',
        'kashflow.com',
        'clearbooks.co.uk',
        'freeagent.com',
        'kontur.ru',
        'moedelo.org',
        'buhonline.ru',
        'mybusiness.ru',
    ),
    'Сайт по поиску работы': (
        'indeed.com',
        'linkedin.com',
        'glassdoor.com',
        'ziprecruiter.com',
        'monster.com',
        'careerbuilder.com',
        'simplyhired.com',
        'dice.com',
        'upwork.com',
        'flexjobs.com',
        'angel.co',
        'wellfound.com',
        'hh.ru',
        'superjob.ru',
        'rabota.ru',
        'zarplata.ru',
    ),
    'Сайт фриланс-биржи': (
        'upwork.com',
        'fiverr.com',
        'freelancer.com',
        'toptal.com',
        'guru.com',
        'peopleperhour.com',
        '99designs.com',
        'contra.com',
        'weworkremotely.com',
        'remoteok.com',
        'flexjobs.com',
        'taskrabbit.com',
        'fl.ru',
        'kwork.ru',
        'freelance.ru',
        'workzilla.com',
    ),
    'Сайт больницы': (
        'mayoclinic.org',
        'clevelandclinic.org',
        'johnshopkins.org',
        'massgeneral.org',
        'mountsinai.org',
        'cedars-sinai.org',
        'ucsfhealth.org',
        'stanfordhealthcare.org',
        'nyp.org',
        'brighamandwomens.org',
        'botkinmoscow.ru',
        'oris.ru',
        'nn-botkina.ru',
        'ckb.ru',
        'gkb-15.ru',
        'gkb-1.ru',
    ),
    'Сайт аптеки': (
        'cvs.com',
        'walgreens.com',
        'riteaid.com',
        'walmart.com',
        'express-scripts.com',
        'goodrx.com',
        'blinkhealth.com',
        'capsule.com',
        'alto.com',
        'apteka.ru',
        'zdorov.ru',
        'gorzdrav.org',
        'asna.ru',
        'samson-pharma.ru',
        'rigla.ru',
    ),
    'Сайт врача': (
        'zocdoc.com',
        'healthgrades.com',
        'vitals.com',
        'webmd.com',
        'sharecare.com',
        'wellness.com',
        'docplanner.com',
        'znanylekarz.pl',
        'doctolib.fr',
        'jameda.de',
        'prodoctorov.ru',
        'docdoc.ru',
        'napopravku.ru',
        'sberhealth.ru',
    ),
    'Сайт психолога': (
        'psychologytoday.com',
        'goodtherapy.org',
        'betterhelp.com',
        'talkspace.com',
        'cerebral.com',
        '7cups.com',
        'regain.us',
        'onlinecounsellingcollege.com',
        'zigmund.online',
        'yasno.live',
        'alter.ru',
        'profi.ru',
        'b17.ru',
        'psy-chat.ru',
        'psyhelp.ru',
    ),
    'Сайт стоматологии': (
        'aspendental.com',
        'smilesdirectclub.com',
        'dentaldepot.com',
        '1800dentist.com',
        'dentalinsurance.com',
        'metlife.com',
        'cigna.com',
        'deltadental.com',
        'stomatolog.ru',
        'dentist.ru',
        'stoma.ru',
        'dental.ru',
        '32dent.ru',
        'smile-atelie.ru',
        'dentalcity.ru',
        'medportal.ru',
    ),
    'Сайт диетолога': (
        'eatthismuch.com',
        'myfitnesspal.com',
        'loseit.com',
        'cronometer.com',
        'noom.com',
        'weightwatchers.com',
        'slimfast.com',
        'atkins.com',
        'keto.com',
        'paleo.com',
        'whole30.com',
        'dietdoctor.com',
        'dieta.ru',
        'edimka.ru',
        'health-diet.ru',
        'dietaonline.ru',
    ),
    'Сайт фитнес-клуба': (
        'planetfitness.com',
        'anytimefitness.com',
        'lafitness.com',
        '24hourfitness.com',
        'goldsgym.com',
        'equinox.com',
        'crunch.com',
        'orangetheory.com',
        'puregym.com',
        'dwfitness.com',
        'sportmaster.ru',
        'worldclass.ru',
        'fitnessclub.ru',
        'x-fit.ru',
        'zebra-fitness.ru',
        'ddxtv.ru',
    ),
    'Сайт медитации': (
        'calm.com',
        'headspace.com',
        'insighttimer.com',
        'tenpercent.com',
        'wakingup.com',
        'buddhify.com',
        'smilingmind.com.au',
        'breathe.com',
        'oakmeditation.com',
        'meditopia.com',
        'zenify.me',
        'praca.ru',
        'meditaciya.ru',
        'vk.com',
        'audiodharma.org',
    ),
    'Сайт здорового питания': (
        'wholesomeyum.com',
        'eatingwell.com',
        'healthline.com',
        'nutritionfacts.org',
        'pcrm.org',
        'forksoverknives.com',
        'minimalistbaker.com',
        'loveandlemons.com',
        'cookieandkate.com',
        'ambitiouskitchen.com',
        'foodrevolution.org',
        'wellnessmama.com',
        'edimka.ru',
        'health-diet.ru',
        'takzdorovo.ru',
        'zdorovieinfo.ru',
    ),
    'Сайт медицинских справочников': (
        'msdmanuals.com',
        'mayoclinic.org',
        'webmd.com',
        'medlineplus.gov',
        'nih.gov',
        'cdc.gov',
        'who.int',
        'drugs.com',
        'rxlist.com',
        'pdr.net',
        'medscape.com',
        'uptodate.com',
        'medportal.ru',
        'eurolab.ua',
        'medicine.ru',
        'medvestnik.ru',
    ),
    'Сайт IT-компании': (
        'apple.com',
        'microsoft.com',
        'google.com',
        'amazon.com',
        'meta.com',
        'ibm.com',
        'oracle.com',
        'sap.com',
        'salesforce.com',
        'adobe.com',
        'intel.com',
        'nvidia.com',
        'cisco.com',
        'dell.com',
        'hp.com',
        'lenovo.com',
    ),
    'Сайт веб-студии': (
        'wix.com',
        'squarespace.com',
        'webflow.com',
        'godaddy.com',
        'wordpress.com',
        'shopify.com',
        'bigcommerce.com',
        'weebly.com',
        'jimdo.com',
        'strikingly.com',
        'tilda.cc',
        'readymag.com',
        'creatium.ru',
        'craftum.com',
        'ukit.com',
        'nethouse.ru',
    ),
    'Сайт мобильной разработки': (
        'apple.com',
        'play.google.com',
        'unity.com',
        'unrealengine.com',
        'flutter.dev',
        'reactnative.dev',
        'xamarin.com',
        'ionicframework.com',
        'nativescript.org',
        'cordova.apache.org',
        'phonegap.com',
        'appcelerator.com',
        'kivy.org',
        'qt.io',
        'buildfire.com',
        'appypie.com',
    ),
    'Сайт SaaS-сервиса': (
        'salesforce.com',
        'hubspot.com',
        'zoho.com',
        'slack.com',
        'zoom.us',
        'dropbox.com',
        'atlassian.com',
        'servicenow.com',
        'workday.com',
        'shopify.com',
        'canva.com',
        'figma.com',
        'notion.so',
        'airtable.com',
        'monday.com',
        'asana.com',
    ),
    'Сайт облачного хранилища': (
        'dropbox.com',
        'drive.google.com',
        'onedrive.live.com',
        'icloud.com',
        'box.com',
        'mega.nz',
        'pcloud.com',
        'sync.com',
        'nextcloud.com',
        'owncloud.com',
        'sugarsync.com',
        'idrive.com',
        'backblaze.com',
        'amazon.com',
        'wasabi.com',
        'koofr.net',
    ),
    'Сайт хостинга': (
        'godaddy.com',
        'hostinger.com',
        'bluehost.com',
        'siteground.com',
        'namecheap.com',
        'dreamhost.com',
        'hostgator.com',
        'a2hosting.com',
        'inmotionhosting.com',
        'liquidweb.com',
        'digitalocean.com',
        'linode.com',
        'vultr.com',
        'hetzner.com',
        'ovh.com',
        'aws.amazon.com',
    ),
    'Сайт доменов': (
        'godaddy.com',
        'namecheap.com',
        'squarespace.com',
        'dynadot.com',
        'hostinger.com',
        'cloudflare.com',
        'name.com',
        'tucows.com',
        'gandi.net',
        'hover.com',
        'porkbun.com',
        'google.com',
        'amazon.com',
        'register.com',
        'networksolutions.com',
        'enom.com',
    ),
    'Сайт конструктора сайтов': (
        'wix.com',
        'squarespace.com',
        'shopify.com',
        'weebly.com',
        'godaddy.com',
        'webflow.com',
        'wordpress.com',
        'jimdo.com',
        'strikingly.com',
        'tilda.cc',
        'webnode.com',
        'site123.com',
        'bookmark.com',
        'zyro.com',
        'ucraft.com',
        'motion.page',
    ),
    'Сайт CRM': (
        'salesforce.com',
        'hubspot.com',
        'zoho.com',
        'pipedrive.com',
        'freshworks.com',
        'insightly.com',
        'nimble.com',
        'capsulecrm.com',
        'agilecrm.com',
        'suitecrm.com',
        'vtin.com',
        'sugarcrm.com',
        'bitrix24.ru',
        'amocrm.com',
        'retailcrm.ru',
        'megaplan.ru',
    ),
    'Сайт VPN': (
        'nordvpn.com',
        'expressvpn.com',
        'surfshark.com',
        'cyberghostvpn.com',
        'privateinternetaccess.com',
        'protonvpn.com',
        'mullvad.net',
        'tunnelbear.com',
        'ipvanish.com',
        'purevpn.com',
        'hide.me',
        'windscribe.com',
        'vyprvpn.com',
        'strongvpn.com',
        'hotspotshield.com',
    ),
    'Сайт правительства': (
        'usa.gov',
        'gov.uk',
        'canada.ca',
        'australia.gov.au',
        'gouvernement.fr',
        'bund.de',
        'governo.it',
        'administracion.gob.es',
        'gov.br',
        'gov.in',
        'gov.ru',
        'gov.cn',
        'gov.jp',
        'gov.kr',
        'gov.sg',
        'gov.za',
    ),
    'Сайт государственных услуг': (
        'gosuslugi.ru',
        '511ny.org',
        'dmv.org',
        'irs.gov',
        'ssa.gov',
        'uscis.gov',
        'gov.uk',
        'service-public.fr',
        'buergerservice.de',
        'gov.gr',
        'servicos.gov.br',
        'my.gov.au',
        'singpass.gov.sg',
        'gov.il',
        'egov.kz',
        'my.gov.uz',
    ),
    'Сайт налоговой': (
        'irs.gov',
        'hmrc.gov.uk',
        'canada.ca',
        'ato.gov.au',
        'impots.gouv.fr',
        'bmf.de',
        'agenziaentrate.gov.it',
        'aeat.es',
        'receita.fazenda.gov.br',
        'incometaxindia.gov.in',
        'nalog.ru',
        'tax.gov.cn',
        'nta.go.jp',
        'nts.go.kr',
        'iras.gov.sg',
        'sars.gov.za',
    ),
    'Сайт суда': (
        'uscourts.gov',
        'supremecourt.gov',
        'judiciary.gov.uk',
        'supremecourt.uk',
        'courdecassation.fr',
        'bundesgerichtshof.de',
        'cortecostituzionale.it',
        'tribunalconstitucional.es',
        'stf.jus.br',
        'supremecourtofindia.nic.in',
        'vsrf.ru',
        'court.gov.cn',
        'courts.go.jp',
        'scourt.go.kr',
        'judiciary.gov.sg',
        'concourt.org.za',
    ),
    'Сайт полиции': (
        'police.uk',
        'fbi.gov',
        'interpol.int',
        'europol.europa.eu',
        'rcmp-grc.gc.ca',
        'afp.gov.au',
        'police-nationale.interieur.gouv.fr',
        'polizei.de',
        'poliziadistato.it',
        'policia.es',
        'pf.gov.br',
        'mha.gov.in',
        'mvd.ru',
        'police.gov.cn',
        'npa.go.jp',
        'police.go.kr',
    ),
    'Сайт МЧС': (
        'fema.gov',
        'ready.gov',
        'dhs.gov',
        'redcross.org',
        'unocha.org',
        'ifrc.org',
        'mchs.gov.ru',
        'civil-protection-humanitarian-aid.ec.europa.eu',
        'gov.uk',
        'ndma.gov.in',
        'emercom.gov.ru',
        'chinamca.gov.cn',
        'fdma.go.jp',
        'sos.go.kr',
        'scdf.gov.sg',
        'disasterassistance.gov',
    ),
    'Сайт соцзащиты': (
        'ssa.gov',
        'ssa.gov.uk',
        'canada.ca',
        'servicesaustralia.gov.au',
        'caf.fr',
        'bundesagentur.de',
        'inps.it',
        'seg-social.es',
        'inss.gov.br',
        'nsap.nic.in',
        'sfru.ru',
        'mohrss.gov.cn',
        'mhlw.go.jp',
        'bokjiro.go.kr',
        'msf.gov.sg',
        'sassa.gov.za',
    ),
    'Сайт пенсионного фонда': (
        'ssa.gov',
        'thepensionsregulator.gov.uk',
        'canada.ca',
        'servicesaustralia.gov.au',
        'agirc-arrco.fr',
        'deutsche-rentenversicherung.de',
        'inps.it',
        'seg-social.es',
        'inss.gov.br',
        'epfindia.gov.in',
        'pfr.gov.ru',
        'mohrss.gov.cn',
        'nenkin.go.jp',
        'nps.or.kr',
        'cpf.gov.sg',
        'geps.gov.za',
    ),
    'Сайт ЖКХ': (
        'nyc.gov',
        'gov.uk',
        'canada.ca',
        'housingaustralia.gov.au',
        'service-public.fr',
        'bmwsb.bund.de',
        'casa.it',
        'mitma.gob.es',
        'gov.br',
        'mhupa.gov.in',
        'gkh.ru',
        'mohurd.gov.cn',
        'mlit.go.jp',
        'molit.go.kr',
        'hdb.gov.sg',
        'dhs.gov.za',
    ),
    'Сайт выборов': (
        'usa.gov',
        'electoralcommission.org.uk',
        'elections.ca',
        'aec.gov.au',
        'conseil-constitutionnel.fr',
        'bundeswahlleiter.de',
        'interno.it',
        'juntaelectoralcentral.es',
        'tse.jus.br',
        'eci.gov.in',
        'cikrf.ru',
        'npc.gov.cn',
        'soumu.go.jp',
        'nec.go.kr',
        'eld.gov.sg',
        'elections.org.za',
    ),
    'Личный блог': (
        'wordpress.com',
        'blogger.com',
        'medium.com',
        'substack.com',
        'ghost.org',
        'tumblr.com',
        'wix.com',
        'squarespace.com',
        'hashnode.com',
        'dev.to',
        'livejournal.com',
        'tistory.com',
        'hatena.ne.jp',
        'note.com',
        'telegra.ph',
        'vc.ru',
    ),
    'Персональный сайт': (
        'about.me',
        'carrd.co',
        'linktr.ee',
        'bio.link',
        'wordpress.com',
        'squarespace.com',
        'wix.com',
        'webflow.com',
        'godaddy.com',
        'jimdo.com',
        'tilda.cc',
        'readymag.com',
        'ukit.com',
        'nethouse.ru',
        'fo.gg',
        'zzap.ru',
    ),
    'Портфолио': (
        'behance.net',
        'dribbble.com',
        'coroflot.com',
        'carbonmade.com',
        'adobe.com',
        'wix.com',
        'squarespace.com',
        'format.com',
        'krop.com',
        'cargo.site',
        'readymag.com',
        'tilda.cc',
        'creary.net',
        'artstation.com',
        'deviantart.com',
        'flickr.com',
    ),
    'Резюме онлайн': (
        'linkedin.com',
        'indeed.com',
        'glassdoor.com',
        'monster.com',
        'careerbuilder.com',
        'ziprecruiter.com',
        'resume.com',
        'zety.com',
        'novoresume.com',
        'canva.com',
        'resumegenius.com',
        'kickresume.com',
        'hh.ru',
        'superjob.ru',
        'rabota.ru',
        'resume.io',
    ),
    'Семейный сайт': (
        'ancestry.com',
        'myheritage.com',
        'familysearch.org',
        'findmypast.com',
        '23andme.com',
        'geni.com',
        'genealogy.com',
        'familytreemaker.com',
        'genesreunited.co.uk',
        'findagrave.com',
        'billiongraves.com',
        'myheritage.ru',
        'familyspace.ru',
        'ancestry.co.uk',
        'archives.com',
    ),
    'Свадебный сайт': (
        'theknot.com',
        'weddingwire.com',
        'zola.com',
        'minted.com',
        'shutterfly.com',
        'wedsite.com',
        'appycouple.com',
        'joy.com',
        'weddingwindow.com',
        'rileygrey.com',
        'caratsandcake.com',
        'junebugweddings.com',
        'svadba.ru',
        'wedding.net',
        'gorko.ru',
        'svadbagolik.ru',
    ),
    'Сайт для коллекционирования': (
        'ebay.com',
        'etsy.com',
        'discogs.com',
        'colnect.com',
        'worthpoint.com',
        'heritageauctions.com',
        'christies.com',
        'sothebys.com',
        'bonhams.com',
        'delcampe.net',
        'hipstamp.com',
        'ngccoin.com',
        'pcgs.com',
        'psacard.com',
        'beckett.com',
        'tcgplayer.com',
    ),
    'Сайт для нумизматики': (
        'ngccoin.com',
        'pcgs.com',
        'anacs.com',
        'icgcoin.com',
        'heritageauctions.com',
        'stacksbowers.com',
        'apmex.com',
        'jmbullion.com',
        'providentmetals.com',
        'sdbullion.com',
        'goldeneaglecoin.com',
        'money.org',
        'numismatics.org',
        'coinworld.com',
        'numismaticnews.net',
        'coins.ru',
    ),
    'Сайт для филателии': (
        'stampworld.com',
        'hipstamp.com',
        'delcampe.net',
        'ebay.com',
        'stanleygibbons.com',
        'mysticstamp.com',
        'apn07.com',
        'stampcollecting.com',
        'linns.com',
        'philatelicdatabase.com',
        'stampsmarter.com',
        'philamirror.com',
        'rusmarka.ru',
        'marki.ru',
        'stamps.ru',
        'filatelia.ru',
    ),
    'Сайт для фалеристики': (
        'medals.org.uk',
        'ordersandmedals.net',
        'medalbook.com',
        'medalsgb.co.uk',
        'medals.narod.ru',
        'awards.ru',
        'znaki.ru',
        'faleristika.ru',
        'ordena.ru',
        'medalirus.ru',
        'orders-medals.ru',
        'sammler.ru',
        'militaria.ru',
        'reibert.info',
        'ww2awards.com',
        'tracesofwar.com',
    ),
    'Искусственный интеллект нейросети': (
        'chatgpt.com',
        'claude.ai',
        'gemini.google.com',
        'copilot.microsoft.com',
        'perplexity.ai',
        'openai.com',
        'anthropic.com',
        'midjourney.com',
        'poe.com',
        'character.ai',
        'huggingface.co',
        'mistral.ai',
        'deepseek.com',
        'x.ai',
        'you.com',
        'runwayml.com',
        'elevenlabs.io',
        'suno.com',
        'udio.com',
        'replicate.com',
        'cohere.com',
        'stability.ai',
        'leonardo.ai',
        'ideogram.ai',
        'jasper.ai',
        'writesonic.com',
        'grammarly.com',
        'quillbot.com',
        'firefly.adobe.com',
        'notebooklm.google.com',
        'lmarena.ai',
        'groq.com',
        'together.ai',
        'anyscale.com',
        'replit.com',
        'cursor.com',
        'aider.chat',
        'codeium.com',
        'tabnine.com',
        'phind.com',
    ),
    'Программирование и разработка': (
        'github.com',
        'stackoverflow.com',
        'gitlab.com',
        'bitbucket.org',
        'codeberg.org',
        'npmjs.com',
        'pypi.org',
        'crates.io',
        'rubygems.org',
        'packagist.org',
        'codesandbox.io',
        'jsfiddle.net',
        'codepen.io',
        'sourceforge.net',
        'readthedocs.io',
        'stackblitz.com',
        'glitch.com',
    ),
    'Искусство культура и творчество': (
        'bbc.co.uk',
        'cnbc.com',
        'history.com',
        'eiga.com',
        'maine.gov',
        'canon.com',
        'bfi.org.uk',
        'tsn.ca',
        'oprah.com',
        'nbcwashington.com',
        'getjobber.com',
        'freemusicarchive.org',
        'movember.com',
        'nbcphiladelphia.com',
        'king5.com',
        'fox5atlanta.com',
        'khou.com',
        'trendencias.com',
        'ctv.ca',
        'grazia.it',
        'npg.org.uk',
        'rct.uk',
        'ebu.ch',
        'aia.org',
        'cox.com',
        'livelib.ru',
        'bloody-disgusting.com',
        'broadway.com',
        'wttw.com',
        'tianya.cn',
        'bostonreview.net',
        'themarysue.com',
        'fstoppers.com',
        'g-mark.org',
        'tiff.net',
        'wcax.com',
        'vibe.com',
        'fox35orlando.com',
        'foxbaltimore.com',
        'korg.com',
        'songfacts.com',
        'life.com',
        'zkm.de',
        'thehighline.org',
        'databazeknih.cz',
        'whatculture.com',
        'nndb.com',
        'katv.com',
        'londontheatre.co.uk',
        'wsls.com',
        'lucasfilm.com',
        'wowt.com',
        'abcnews4.com',
        'mgm.com',
        'amdm.ru',
        'newscentermaine.com',
        'kubg.edu.ua',
        'univ-tlse2.fr',
        'whas11.com',
        'brucespringsteen.net',
        'karafun.com',
        'universalpictures.com',
        'kinonews.ru',
        'salvador-dali.org',
        'wnep.com',
        'cadena100.es',
        'zongheng.com',
        'helios.pl',
        'animeclick.it',
        'majorcineplex.com',
        'fanfiktion.de',
        'angolotesti.it',
        'architecturalrecord.com',
        'hdg.de',
        'premierguitar.com',
        'wvxu.org',
        'technik-museum.de',
        'weartv.com',
        'air-nifty.com',
        'concertgebouw.nl',
        'indivisible.org',
        'americansforthearts.org',
        'linuxtv.org',
        'ledzeppelin.com',
        'triennale.org',
        'wcjb.com',
        'dga.org',
        'mozarteum.at',
        'ago.ca',
        'francemusique.fr',
        'webpin.com',
        'tvfanatic.com',
        'gunsnroses.com',
        'ktiv.com',
        'chambord.org',
        'villeurbanne.fr',
        'clarkesworldmagazine.com',
        'africamuseum.be',
        'stoa.org',
        'foundry.com',
        'visualthesaurus.com',
        'tonyawards.com',
        'iteslj.org',
        'caa.com',
        'tv2nord.dk',
        'howardstern.com',
        'barnesfoundation.org',
        'santana.com',
        'globaltv.com',
        'tv2000.it',
        'thewho.com',
        'winsornewton.com',
        'dexigner.com',
        'radio.gov.pk',
        'musikexpress.de',
        'nppa.org',
        'sunrise-inc.co.jp',
        'mirf.ru',
        'collegeart.org',
        'ahk.nl',
        'mtvjapan.com',
        'ktuu.com',
        'yurugp.jp',
        'sctv.com',
        'my-kagawa.jp',
        'radionomy.com',
        'cluetrain.com',
        'woodmagazine.com',
        'atomium.be',
        'archnet.org',
        'elyrics.net',
        'animecharactersdatabase.com',
        'billyjoel.com',
        'royalcourttheatre.com',
        'imagezoo.com',
        'aria.com.au',
        'classicalmusicnews.ru',
        'authorsden.com',
        'zeneszoveg.hu',
        'summersonic.com',
        'mkg-hamburg.de',
        'evangelion.co.jp',
        'boxofficepro.com',
        'punknews.org',
        'acls.org',
        'bundeskunsthalle.de',
        'japandesign.ne.jp',
    ),
    'Бизнес и компании': (
        'rakuten-sec.co.jp',
        'thesun.co.uk',
        'fedex.com',
        'hyatt.com',
        'tradingeconomics.com',
        'clinicaltrials.gov',
        'chanel.com',
        'paylocity.com',
        'myportfolio.com',
        'toyokeizai.net',
        'thestreet.com',
        'banki.ru',
        'aaa.com',
        'pearson.com',
        'joongang.co.kr',
        'smbc-card.com',
        'goo-net.com',
        'comdirect.de',
        'askul.co.jp',
        'computrabajo.com',
        'nissen.co.jp',
        'nap.edu',
        'pex.jp',
        'alamy.com',
        'centraalbeheer.nl',
        'plala.or.jp',
        'adb.org',
        'blurb.com',
        'onamae.com',
        '104.com.tw',
        'vodafone.de',
        'infineon.com',
        'mts.ru',
        'unilever.com',
        'healthaffairs.org',
        'active.com',
        '10jqka.com.cn',
        'tuv.com',
        'ziggo.nl',
        'jiji.com',
        'suzuki.co.jp',
        'hitachi.com',
        'belkin.com',
        'htc.com',
        'regions.com',
        'ricoh.com',
        'pirelli.com',
        'export.gov',
        'sse.com.cn',
        'mtb.com',
        'marketo.com',
        'chubb.com',
        'iab.com',
        'agrarheute.com',
        'score.org',
        'bafa.de',
        'cites.org',
        'credit-suisse.com',
        'thule.com',
        'tmn-anshin.co.jp',
        'heathrow.com',
        'castorama.pl',
        'matsui.co.jp',
        'tdk.com',
        'dinos.co.jp',
        'gehealthcare.com',
        'ccavenue.com',
        'caixin.com',
        'arabianbusiness.com',
        'smzdm.com',
        'marketindex.com.au',
        'nab.com.au',
        'eleman.net',
        'bulgari.com',
        'eni.com',
        'greatplacetowork.com',
        'sznews.com',
        'annualreports.com',
        'tt.com',
        'marketingprofs.com',
        'icaew.com',
        'citibank.com',
        'ahk.de',
        'key.com',
        'flightstats.com',
        'ppg.com',
        'cybersource.com',
        'themarker.com',
        'regus.com',
        'homegate.ch',
        'sequoiacap.com',
        'asahibeer.co.jp',
        'sgx.com',
        'carrefour.com',
        'diageo.com',
        'privatbank.ua',
        'ihsmarkit.com',
        'farrow-ball.com',
        'shochiku.co.jp',
        'prudential.com',
        'sigsauer.com',
        'oliverwyman.com',
        'idexx.com',
        'independer.nl',
        '7-eleven.com',
        'avature.net',
        'owenscorning.com',
        'toranoana.jp',
        'dormakaba.com',
        'pkobp.pl',
        'metatrader5.com',
        'moex.com',
        'taito.co.jp',
        'barbour.com',
        'bankinter.com',
        'fastweb.it',
        'dihk.de',
        'mbank.pl',
        'iodata.jp',
        'ati.su',
        'mueller.de',
        'pamperedchef.com',
        'hongkongairport.com',
        'essaypro.com',
        'airchina.com.cn',
        'frontier.com',
        'toto.co.jp',
        'vietcombank.com.vn',
        'empower.com',
        'loft.co.jp',
        'thegrocer.co.uk',
        't-mobile.pl',
        'ifm.com',
        'deraktionaer.de',
        'makeshop.jp',
        'abiresearch.com',
        'exportersindia.com',
        'iex.nl',
        'goodyear.eu',
        'spark.co.nz',
        '10times.com',
        'onemainfinancial.com',
        'nidec.com',
        'coop.se',
        'verint.com',
        'zilverenkruis.nl',
        'akbank.com',
    ),
    'Компьютеры и технологии': (
        'mediafire.com',
        'nginx.org',
        'f5.com',
        'opera.com',
        'jotform.com',
        'redhat.com',
        'statcounter.com',
        'heise.de',
        'parallels.com',
        'wireshark.org',
        'moz.com',
        'evernote.com',
        'prestashop.com',
        'gzip.org',
        'eset.com',
        'checkpoint.com',
        'modsecurity.org',
        'freshdesk.com',
        'imageshack.com',
        'ixbt.com',
        'chinaz.com',
        'tenor.com',
        'fsf.org',
        'webaim.org',
        'qodeinteractive.com',
        'linuxfoundation.org',
        'catchthemes.com',
        'usenix.org',
        'gree.jp',
        'notepad-plus-plus.org',
        'martinfowler.com',
        'real.com',
        'thunderbird.net',
        'netcraft.com',
        'loopia.se',
        'sans.org',
        'helpnetsecurity.com',
        'techdirt.com',
        'tldp.org',
        'openwrt.org',
        'fareharbor.com',
        'phoronix.com',
        'steemit.com',
        'websupport.sk',
        'startpage.com',
        'mydrivers.com',
        'sucuri.net',
        'mailenable.com',
        'runoob.com',
        'setmore.com',
        'linuxjournal.com',
        'nic.ru',
        'iconfinder.com',
        'apnic.net',
        'ubuntuforums.org',
        'ioncube.com',
        'redmine.org',
        'foxitsoftware.com',
        'confirmit.com',
        'e-planning.net',
        '3dnews.ru',
        'logmein.com',
        'matplotlib.org',
        'divx.com',
        'moj.gov.tw',
        'cihar.com',
        'allabout.co.jp',
        'kapwing.com',
        'voz.vn',
        'kaufda.de',
        'jqplot.com',
        'baesystems.com',
        'shapeways.com',
        'chocolatey.org',
        'guru3d.com',
        'nodak.edu',
        'joomshaper.com',
        '115.com',
        'macports.org',
        'gtk.org',
        'morguefile.com',
        'publicsuffix.org',
        'sans.edu',
        'trustwave.com',
        'viddler.com',
        'cgsecurity.org',
        'dir.bg',
        'macobserver.com',
        'overclockers.ru',
        'omgubuntu.co.uk',
        'donanimhaber.com',
        'pingidentity.com',
        'epam.com',
        'teamsnap.com',
        'bluebeam.com',
        'anobii.com',
        'mspoweruser.com',
        'stallman.org',
        'picnik.com',
        'privacybadger.org',
        'matrox.com',
        'transmissionbt.com',
        'codemirror.net',
        'zone.ee',
        'ithome.com.tw',
        'openlayers.org',
        'edgewall.org',
        'nch.com.au',
        'whc.ca',
        'tidbits.com',
        'gulpjs.com',
        'hwinfo.com',
        'whoer.net',
        'izotope.com',
        'thurrott.com',
        'pdfforge.org',
        'emsisoft.com',
        'getfedora.org',
        'mag2.com',
        'pdf2go.com',
        'phplist.com',
        'dvdvideosoft.com',
        'marketingsherpa.com',
        'dll-files.com',
        'kubuntu.org',
        'mobilesyrup.com',
        'getharvest.com',
        'yootheme.com',
        'technopat.net',
        'whatismybrowser.com',
        'brackets.io',
        'theaccessgroup.com',
        'newsweaver.com',
        'rocketsoftware.com',
        'afnic.fr',
        'joomlart.com',
        'stust.edu.tw',
        'foxmail.com',
        'xakep.ru',
        'oficinadanet.com.br',
        'whentowork.com',
        'codeblocks.org',
        'cnnic.net.cn',
        'softwareag.com',
        'pinetools.com',
        'edrawsoft.com',
        'kernelnewbies.org',
    ),
    'Игры и развлечения': (
        'nesine.com',
        'fdj.fr',
        'attheraces.com',
        'callofduty.com',
        'sportytrader.com',
        'gametwist.com',
        'resultadodelaloteria.com',
        'gamepro.de',
        'supercheats.com',
        'generation-nt.com',
        'lotto.de',
        'meccabingo.com',
        'bukkit.org',
        'worldofsolitaire.com',
        'gtaforums.com',
        'emu-land.net',
        'sahadan.com',
        'itsyourturn.com',
        'gameblog.fr',
        'combinacionganadora.com',
        'brettspielnetz.de',
        'equideow.com',
        'gladiators.ru',
        'laststicker.ru',
        'modsgaming.ru',
        'popmundo.com',
        'toto.bg',
        'gosugamers.net',
        'xd.com',
        'majornelson.com',
        'nintendo-europe.com',
        'renpy.org',
        'game-icons.net',
        'sigchi.org',
        'soft112.com',
        'batcave.net',
        'spaziogames.it',
        'chess24.com',
        'thegamecrafter.com',
        'suninternational.com',
        'gamania.com',
        '99.com',
        'gamesdonequick.com',
        'warthunder.ru',
        'elitedangerous.com',
        'ingame.de',
        'game-debate.com',
        'anagrammer.com',
        'sunbingo.co.uk',
        'warofdragons.com',
        'animal-crossing.com',
        'spiele-umsonst.de',
        'ludoteka.com',
        'gamescom.de',
        'gamebanshee.com',
        'aoezone.net',
        'nihonkiin.or.jp',
        '2ya.com',
        'turningstone.com',
        'nintendo.es',
        'allods.net',
        'fantaclub.it',
        'onlinesoccermanager.nl',
        'hoosierlottery.com',
        'ereality.ru',
        'alawar.com',
        'gamerescape.com',
        'starstable.com',
        'i3d.net',
        'flightsim.com',
        'dotlan.net',
        'wvlottery.com',
        'ageofconan.com',
        'bwin.fr',
        'twilightcreationsinc.com',
        'geocaching.su',
        'gamer.nl',
        'onrpg.com',
        'vex.net',
        'chinajoy.net',
        'tenhou.net',
        'gokgs.com',
        'subsim.com',
        'orionsarm.com',
        'mud.co.uk',
        'educationquizzes.com',
        'buffalogames.com',
        'wordfeud.com',
        'console-tribe.com',
        'maniac.de',
        'infobetting.com',
        'looneylabs.com',
        'silenthillmemories.net',
        'mypokecard.com',
        'haddan.ru',
        'flashflashrevolution.com',
        'blackjackinfo.com',
        'pelit.fi',
        'maru-jan.com',
        'realitymod.com',
        'battleship-game.org',
        'miastogier.pl',
        'wowcircle.com',
        'gtavicecity.ru',
        'freewar.de',
        'mameworld.info',
        'youxi.com',
        'abandonware-magazines.org',
        'americancasinoguide.com',
        'betclic.com',
        'ledergames.com',
        'nickyee.com',
        '123kortspill.no',
        'bankotahminler.com',
        'barafranca.com',
        'castle64.com',
        'competitorscompanion.com',
        'dekazeta.net',
        'fantacalcio-online.com',
        'foot-land.com',
        'informunity.de',
        'ladypopular.it',
        'loteriadebogota.com',
        'loteriadeltolima.com',
        'papajogos.com.br',
        'parano.be',
        'soldissimi.it',
        'stellwerksim.de',
        'the-west.ro',
        'vegzetur.hu',
        'xbox-now.com',
        'techland.pl',
        'momocon.com',
        'forumgaming.fr',
        'kultboy.com',
        'atlusnet.jp',
        'there.com',
        'pocketfives.com',
        'swtorstrategies.com',
        'kh-vids.net',
        'miccosukee.com',
        'spiritmountain.com',
        'testors.com',
        'chinagames.net',
        'hans-im-glueck.de',
        'flyingomelette.com',
        'poker-red.com',
    ),
    'Здоровье и медицина': (
        'hse.gov.uk',
        'kidshealth.org',
        'acog.org',
        'cancerresearchuk.org',
        'samaritans.org',
        'chop.edu',
        'endocrine.org',
        'aphapublications.org',
        'bcm.edu',
        'uhhospitals.org',
        'aacap.org',
        'orpha.net',
        'nasm.org',
        'vidal.fr',
        'foodallergy.org',
        'umin.ac.jp',
        'wellcome.ac.uk',
        'counseling.org',
        'allinahealth.org',
        'nationalbreastcancer.org',
        'stress.org',
        'ecommunity.com',
        'acsh.org',
        'baxter.com',
        'acibadem.com.tr',
        'jdrf.org',
        'ucsfmedicalcenter.org',
        'aacnnursing.org',
        'umcutrecht.nl',
        'cqu.edu.au',
        'sja.org.uk',
        'netdoctor.co.uk',
        'gintarine.lt',
        'nutrition.gov',
        'notdrink.ru',
        'ohsonline.com',
        'quackwatch.org',
        'cerner.com',
        'heartfoundation.org.au',
        'ehstoday.com',
        'amtamassage.org',
        'beateatingdisorders.org.uk',
        'herzstiftung.de',
        'umcg.nl',
        'acatoday.org',
        'sprc.org',
        'deutsche-depressionshilfe.de',
        'nof.org',
        'firerescue1.com',
        'sechenov.ru',
        'ncld.org',
        'christopherreeve.org',
        'corona.go.jp',
        'resus.org.uk',
        'endocrineweb.com',
        'nurse.com',
        'johnmuirhealth.com',
        'sante.gov.ma',
        'fireengineering.com',
        'gis.gov.pl',
        'medica.de',
        'tenethealth.com',
        'gov-murman.ru',
        'amsa.gov.au',
        'heartmath.com',
        'cda.org',
        'szu.cz',
        'astho.org',
        'dartmouth-hitchcock.org',
        'siumed.edu',
        'jamda.com',
        '3mhis.com',
        'radnet.com',
        'rightathome.net',
        'aorn.org',
        'icrp.org',
        'mercyone.org',
        'reiki.org',
        'smfm.org',
        'ilae.org',
        'crnusa.org',
        'iti.org',
        'jibika.or.jp',
        'oa.org',
        'worldallergy.org',
        'diversalertnetwork.org',
        'noorvision.com',
        'gankaikai.or.jp',
        'pulsmedycyny.pl',
        'cancersupportcommunity.org',
        'secardiologia.es',
        'lstmed.ac.uk',
        'dhmd.de',
        'grief.com',
        'abp.org',
        'naadac.org',
        'rega.ch',
        'fmmu.edu.cn',
        'campbellcollaboration.org',
        'caloriecontrol.org',
        'eadv.org',
        'medscimonit.com',
        'vitas.com',
        'nebosh.org.uk',
        'ocduk.org',
        'santelog.com',
        'leem.org',
        'hzscr.cz',
        'rcslt.org',
        'bireme.br',
        'ordremk.fr',
        'nichigan.or.jp',
        'bgs.org.uk',
        'tourette.org',
        'venvn.nl',
        'pacificcollege.edu',
        'mmc.nl',
        'uhms.org',
        'hopkinsarthritis.org',
        'klinikum-stuttgart.de',
        'nursingnetwork.com',
        'avis.it',
        'saintluc.be',
        'ottawaheart.ca',
        'anxietycentre.com',
        'hama-med.ac.jp',
        'actupny.org',
        'chainethermale.fr',
        'awhonn.org',
        'sens.org',
        'mlds.nl',
        'labmuffin.com',
        'rcophth.ac.uk',
        'teamhealth.com',
        'mediclinic.co.za',
        'gnicpm.ru',
        'blzk.de',
        'bronsonhealth.com',
        'sheppardpratt.org',
        'hazelden.org',
        'audiologyonline.com',
        'ibji.com',
        'itmonline.org',
        'obgyn.net',
        'phyathai.com',
        'franceparkinson.fr',
        'facingourrisk.org',
    ),
    'Дом и семья': (
        'southernliving.com',
        'ceneo.pl',
        'cimri.com',
        'motortrend.com',
        'guidestar.org',
        'gastronom.ru',
        'donotcall.gov',
        'migros.ch',
        'euroncap.com',
        'ncdhhs.gov',
        'opensignal.com',
        'geappliances.com',
        'myfico.com',
        'wg-gesucht.de',
        'imaging-resource.com',
        'comparis.ch',
        'billiger.de',
        'kieskeurig.nl',
        'swissmilk.ch',
        'vogue.co.kr',
        'housinganywhere.com',
        'byggahus.se',
        'povar.ru',
        'antifraudcentre-centreantifraude.ca',
        'zexy.net',
        'nigella.com',
        'nfcc.org',
        'iwillteachyoutoberich.com',
        'pcbaby.com.cn',
        '101cookbooks.com',
        'machinio.com',
        'babytree.com',
        'addall.com',
        'finecooking.com',
        'iszene.com',
        'splendidtable.org',
        'oudersvannu.nl',
        'doaks.org',
        'altonbrown.com',
        'armandhammer.com',
        'familiesusa.org',
        'almere.nl',
        'findfriends.jp',
        'vergelijk.nl',
        'plantlife.org.uk',
        'scubaboard.com',
        'adoption.com',
        'facilisimo.com',
        'hometheaterforum.com',
        'prad.de',
        'savingadvice.com',
        'hometips.com',
        'disastercenter.com',
        'serpadres.es',
        'gardenorganic.org.uk',
        'meishij.net',
        'kulinarika.net',
        'zwangerschapspagina.nl',
        'cnps.org',
        'militaryfamily.org',
        'gaslicht.com',
        'registrodelleopposizioni.it',
        'ouders.nl',
        'meijergardens.org',
        'thefirstyearblog.com',
        'mundraub.org',
        'gourmetsleuth.com',
        'ihre-vorsorge.de',
        'ilsalvagente.it',
        'bestrecipes.com.au',
        'erneuerbare-energien.de',
        'weddingpark.net',
        'fatherhood.org',
        'nieuwemobiel.nl',
        'srovname.cz',
        'oeffnungszeitenbuch.de',
        'communitygarden.org',
        'telefonino.net',
        'koolinar.ru',
        'kasteeltuinen.nl',
        'consumerfreedom.com',
        'phsonline.org',
        'hostingfacts.com',
        'veggiedesserts.com',
        'tecnoandroid.it',
        'landleven.nl',
        'libertysurf.fr',
        'holisticmoms.org',
        'henriettes-herb.com',
        'hausgarten.net',
        'aupairinamerica.com',
        'berekenen.nl',
        'cec-zev.eu',
        'consumeradvocates.org',
        'impermo.be',
        'adoptivefamiliescircle.com',
        'alltforforaldrar.se',
        'nymetroparents.com',
        'usynovite.ru',
        'tafelzeilonline.com',
        'roscontrol.com',
        'billiger-telefonieren.de',
        'diamant-zucker.de',
        'godfisk.no',
        'bundderversicherten.de',
        'heizspiegel.de',
        'richters.com',
        'parcsetjardins.fr',
        'babymilkaction.org',
        'autocontrol.es',
        'conar.org.br',
        'warmup.com',
        'demaeparamae.pt',
        'gardengatemagazine.com',
        'thefabricofourlives.com',
        'lalena.ro',
        'lionbeddenshop.nl',
        'nortun.am',
        'topnanny.es',
        'garten-pur.de',
        'flowersofindia.net',
        'masalaherb.com',
        'tuinland.nl',
        'macheesmo.com',
        'anticimex.se',
        'borstvoeding.com',
        'cheari.com',
        'spotta.nl',
        'agta.org',
        'morrisarboretum.org',
        'tatyanaseverydayfood.com',
        'cocoontech.com',
        'verbraucherzentrale.sh',
        'gedachten-gedichten.nl',
        'internetvergelijk.nl',
        'getoutofdebt.org',
        'bellevuebotanical.org',
        'moneydance.com',
        'growingagreenerworld.com',
        'boedelbak.nl',
        'weranda.pl',
        'detskiy-mir.net',
        'kitchenkonfidence.com',
        'mouseprint.org',
        'tahua.net',
        'paghat.com',
        'wnps.org',
    ),
    'Детям и подросткам': (
        'mathplayground.com',
        'allaboutbirds.org',
        'kmu.gov.ua',
        'ligamagic.com.br',
        'kompas.id',
        'afl.com.au',
        'udc.es',
        'bfn.de',
        'innerbody.com',
        'skuola.net',
        'webelements.com',
        'bildungsserver.de',
        'citypopulation.de',
        'stad.gent',
        'msichicago.org',
        'karusel-tv.ru',
        'baseball-almanac.com',
        'rekenen.nl',
        'batcon.org',
        'gorillaz.com',
        'jeugdjournaal.nl',
        'atlus.com',
        'easybib.com',
        'cm-lisboa.pt',
        'tourism.gov.my',
        'notablebiographies.com',
        'dominiopublico.gov.br',
        'mugglenet.com',
        'schooltv.nl',
        'fluter.de',
        'disneylatino.com',
        'websunday.net',
        'windpowermonthly.com',
        'wwf.nl',
        'zoobeauval.com',
        'bigcatrescue.org',
        'atlus.co.jp',
        'kidzworld.com',
        'cellsalive.com',
        'canonvannederland.nl',
        'filsantejeunes.com',
        'tnaqua.org',
        'seterra.com',
        'vhu.cz',
        'journeynorth.org',
        'sparky.org',
        'crazyhorsememorial.org',
        'digitalextremes.com',
        'ldraw.org',
        'weatherwizkids.com',
        'schwinnbikes.com',
        'girlsgogames.com',
        'discoverycube.org',
        'rhinos.org',
        'astropix.com',
        'alaskasealife.org',
        'ung.no',
        'we.org',
        'nativetech.org',
        'dnaftb.org',
        'elcastellano.org',
        'americaspromise.org',
        'becominghuman.org',
        'worldfolksong.com',
        'ortholud.com',
        'freetypinggame.net',
        'jesuismort.com',
        'tourism.gov.mv',
        'diccionarios.com',
        'comicsdb.cz',
        'peterrabbit.com',
        'sonicteam.com',
        'english-4u.de',
        'peeron.com',
        'mythweb.com',
        'mathplanet.com',
        'ymca.es',
        'teljeunes.com',
        'mainlesson.com',
        'osagenation-nsn.gov',
        'pantallasamigas.net',
        'earthrangers.com',
        '19online.net',
        'bradavice.eu',
        'buinzoo.cl',
        'cografyahocasi.com',
        'samyan-mitrtown.com',
        'skuolasprint.it',
        'etyyy.com',
        'math.hr',
        'pdictionary.com',
        'edu.sk',
        'coolidgefoundation.org',
        'ireland-information.com',
        'cruzrojamexicana.org.mx',
        'mim.cl',
        'fondationbrel.be',
        'jasonfoundation.com',
        'u18.org',
        'wijzeroverdebasisschool.nl',
        'geothermal-energy.org',
        'zlinfest.cz',
        'artdink.co.jp',
        'oiseauxdesjardins.fr',
        'collectionscanada.gc.ca',
        'spejbl-hurvinek.cz',
        'pestworldforkids.org',
        'explora.cl',
        'bayareadiscoverymuseum.org',
        'disfrutalasmatematicas.com',
        'fbla-pbl.org',
        'tsunami.org',
        'dailygrammar.com',
        'family.ca',
        'odensezoo.dk',
        'egyptembassy.net',
        'maedchen.de',
        'griffinmuseum.org',
        'homeworkspot.com',
        'climate-zone.com',
        'treehousetv.com',
        'achterderegenboog.nl',
        'vergemagazine.com',
        'abenteuer-regenwald.de',
        'zoodecin.cz',
        'cetel.org',
        'earthsendangered.com',
        'montanakids.com',
        'themoonlitroad.com',
        'insektenbox.de',
        'botswanaembassy.org',
        'svetenergie.cz',
        'haringkids.com',
        'saps.org.uk',
        'radiodisneyclub.fr',
        'crowcollection.org',
        'musicaenaccion.com',
    ),
    'Новости и СМИ': (
        'protothema.gr',
        'tenki.jp',
        'theglobeandmail.com',
        'ndr.de',
        'stern.de',
        'yna.co.kr',
        'thestar.com',
        'copyright.gov',
        'deccanherald.com',
        'csmonitor.com',
        'dn.se',
        'newrepublic.com',
        'sabah.com.tr',
        'sanspo.com',
        'naftemporiki.gr',
        'kanald.com.tr',
        'qvc.de',
        'cision.com',
        'aeon.co',
        'lrt.lt',
        'korrespondent.net',
        'drudgereport.com',
        'triblive.com',
        'rollcall.com',
        'se.pl',
        'lasvegassun.com',
        'e24.no',
        'radiofarda.com',
        'adressa.no',
        'ipsnews.net',
        'dnevnik.si',
        'sinarharian.com.my',
        'freepressjournal.in',
        'jugantor.com',
        'blitz.bg',
        'mbs.jp',
        'internazionale.it',
        'naslovi.net',
        'startv.com.tr',
        'richmond.com',
        'wired.it',
        'thestranger.com',
        'governing.com',
        'ytn.co.kr',
        'eurointegration.com.ua',
        'pb.pl',
        'jyb.cn',
        'tanea.gr',
        'rtvdrenthe.nl',
        'driveplaza.com',
        'borsen.dk',
        'hangzhou.com.cn',
        'star.com.tr',
        'astroawani.com',
        'stanforddaily.com',
        'posta.com.tr',
        'ifj.org',
        'rtv.rs',
        'cotidianul.ro',
        'mediapool.bg',
        'prisma.de',
        'apollo.lv',
        'filmtotaal.nl',
        'prohardver.hu',
        'artigercek.com',
        'wdr2.de',
        'phillyburbs.com',
        'deutsche-wirtschafts-nachrichten.de',
        'nd.nl',
        'kouvolansanomat.fi',
        'fremover.no',
        'columbiamissourian.com',
        'realitatea.net',
        'ibtimes.com.au',
        'e23.cn',
        'kukinews.com',
        'bright.nl',
        'gazzettadelsud.it',
        'peninsuladailynews.com',
        'petra.gov.jo',
        'beaumontenterprise.com',
        'zattoo.com',
        'browardpalmbeach.com',
        'windomnews.com',
        'weather-forecast.com',
        'gifu-np.co.jp',
        'gwinnettdailypost.com',
        'semissourian.com',
        'planet-schule.de',
        'sentinelassam.com',
        'thespectrum.com',
        'gothamgazette.com',
        'theunion.com',
        'aim.org',
        'nationen.no',
        'geelongadvertiser.com.au',
        'vicnews.com',
        'cumberlink.com',
        'elmon.cat',
        'ekuriren.se',
        'vegagerdin.is',
        'tuftsdaily.com',
        'citypaper.com',
        'mrc.org',
        'thehrdirector.com',
        'winchesterstar.com',
        'rep-am.com',
        'thephotographersgallery.org.uk',
        'mno.hu',
        'for-ua.com',
        'assamtribune.com',
        'cdispatch.com',
        'italpress.com',
        'universalhub.com',
        'tasr.sk',
        'fortwayne.com',
        'rtlz.nl',
        'epochtimes.ru',
        'pbn.com',
        'nhbr.com',
        'capecodonline.com',
        'dailyastorian.com',
        'hallingdolen.no',
        'newcity.com',
        'loudountimes.com',
        'newscaststudio.com',
        'dalane-tidende.no',
        'indre.no',
        'fnn-news.com',
        'revista-ferma.ro',
        'koillissanomat.fi',
        'rua.gr',
        'gillettenewsrecord.com',
        'newsmediaalliance.org',
        'registercitizen.com',
        'kingofsat.net',
        'rbr.com',
        'satv.co.jp',
        'arbetarbladet.se',
        'odnako.org',
        'yndaily.com',
        'publicagenda.org',
        'tbc-sendai.co.jp',
        'naszdziennik.pl',
        'itavisen.no',
        'pogodaiklimat.ru',
        'hetkontakt.nl',
    ),
    'Путешествия досуг и отдых': (
        'booking.com',
        'drom.ru',
        'vrbo.com',
        'ebird.org',
        'travelandleisure.com',
        'kayak.com',
        'tripadvisor.fr',
        'ctrip.com',
        'outsideonline.com',
        'wikiloc.com',
        'autohome.com.cn',
        'recreation.gov',
        'outdooractive.com',
        'correos.es',
        'disneylandparis.com',
        'lastminute.com',
        'wine-searcher.com',
        'civitatis.com',
        'aci.it',
        'koa.com',
        'china-airlines.com',
        'yamaha-motor.com',
        'tui.com',
        'rmv.de',
        'dfds.com',
        'his-j.com',
        'improbable.com',
        'mahindra.com',
        'ripleys.com',
        'summitpost.org',
        'draugiem.lv',
        'der-postillon.com',
        'sapporobeer.jp',
        'x-rates.com',
        'gnv.it',
        'silversea.com',
        'promovacances.com',
        'clublog.org',
        'centerparcs.de',
        'forbestravelguide.com',
        'montagna.tv',
        'diffordsguide.com',
        'paesionline.it',
        'boredbutton.com',
        'landal.de',
        'autorace.jp',
        'chance.com',
        'vicroads.vic.gov.au',
        'femina.mk',
        'absolut.com',
        'cheshi.com',
        'prontotour.com',
        'seamless.com',
        'comunitatvalenciana.com',
        'bjsrestaurants.com',
        '11freunde.de',
        'oag.com',
        'parks.it',
        'francevelotourisme.com',
        'appalachiantrail.org',
        'cycleworld.com',
        'butterfly-conservation.org',
        'outrigger.com',
        'worldtravelguide.net',
        'iaa.de',
        'airliners.de',
        'ch.com',
        'outdoors.org',
        'expeditions.com',
        'bahia-principe.com',
        'mercedes-benz.co.uk',
        'champagne.fr',
        'phantasialand.de',
        'renault.es',
        'awd.ru',
        'old-computers.com',
        'tuifly.com',
        'autoblog.it',
        'snowfes.com',
        'thebrokebackpacker.com',
        'konest.com',
        'smartwings.com',
        'campings.com',
        'jimbeam.com',
        'dacia.de',
        'outdoorindustry.org',
        'citycruises.com',
        'partyflock.nl',
        'trade-a-plane.com',
        'veuveclicquot.com',
        'cqham.ru',
        'yesterdaystractors.com',
        'onetwotrip.com',
        'yellohvillage.fr',
        'hitachikaihin.jp',
        'wvdnr.gov',
        'cmsnl.com',
        'mercedes-benz.be',
        'railf.jp',
        'lalique.com',
        'hostelz.com',
        'discoverycove.com',
        'landmarktrust.org.uk',
        'travelplanet.pl',
        'backroads.com',
        'spies.dk',
        'doesthedogdie.com',
        'scramble.nl',
        'tokyo-motorshow.com',
        'skilouise.com',
        'vrn.de',
        'gutekueche.de',
        'railpictures.net',
        'scca.com',
        'gatorland.com',
        'gutscheinbuch.de',
        'truma.com',
        'seagaia.co.jp',
        'jiehualv.com',
        'rcn.nl',
        'costacruises.com',
        'scoutwiki.org',
        'ramint.gov.au',
        'winenews.it',
        'blackpoolpleasurebeach.com',
        'libimseti.cz',
        'airsoft-verzeichnis.de',
        'monacoyachtshow.com',
        'roadfood.com',
        'perrier-jouet.com',
        'waterkeeper.org',
        'kiawahresort.com',
        'ddn.com',
        'sustainabletravel.org',
        'nmra.org',
        'thegunzone.com',
        'sassnet.com',
        'blablacar.co.uk',
        'deutscheweine.de',
        'lfv.se',
        'ion.org',
        'thebalvenie.com',
        'generalaviationnews.com',
        'jagdverband.de',
        'mypethome.com',
        'fxtop.com',
        'centerparcs.com',
    ),
    'Справочники и образование': (
        'timeshighereducation.com',
        'act.org',
        'ebscohost.com',
        'mijnwoordenboek.nl',
        'die.net',
        'texthelp.com',
        'buenosaires.gob.ar',
        'yourdictionary.com',
        'mappy.com',
        'odu.edu',
        'uow.edu.au',
        'dukeupress.edu',
        'psl.eu',
        'islamweb.net',
        'griffith.edu.au',
        'unifr.ch',
        'ohio.edu',
        'smb.museum',
        'fiocruz.br',
        'tigerdroppings.com',
        'middlebury.edu',
        'classcharts.com',
        'bipm.org',
        'hi.is',
        'harvardmagazine.com',
        'brooklynmuseum.org',
        'aston.ac.uk',
        'vnu.edu.vn',
        'ub.ac.id',
        'ascd.org',
        'coventry.ac.uk',
        'upm.edu.my',
        'fi.edu',
        'westpoint.edu',
        'australian.museum',
        'endnote.com',
        'uca.es',
        'upr.edu',
        'london.edu',
        'sophia.ac.jp',
        'napier.ac.uk',
        'fernuni-hagen.de',
        'ku.ac.th',
        'u-picardie.fr',
        'ccnu.edu.cn',
        'sabanciuniv.edu',
        'towson.edu',
        'reed.edu',
        'wlv.ac.uk',
        'acenet.edu',
        'kb.dk',
        'csusm.edu',
        'just.edu.jo',
        'ishikawa.lg.jp',
        'philharmoniedeparis.fr',
        'rus.ec',
        'ku.ac.ke',
        'macalester.edu',
        'uestc.edu.cn',
        'tureng.com',
        'mfah.org',
        'ptt.gov.tr',
        'emu.edu.tr',
        'bridgew.edu',
        'nait.ca',
        'leuphana.de',
        'polytechnique.edu',
        'cnc.fr',
        'blogspot.sg',
        'wheaton.edu',
        'mans.edu.eg',
        'wiu.edu',
        'tecnicadellascuola.it',
        'hslda.org',
        'donau-uni.ac.at',
        'mobymax.com',
        'aydin.edu.tr',
        'jac.go.jp',
        '1188.lv',
        'eduhk.hk',
        'gtu.ac.in',
        'kul.pl',
        'deutsche-biographie.de',
        'apu.edu',
        'gyakorikerdesek.hu',
        'hope.edu',
        'denverartmuseum.org',
        'usq.edu.au',
        'briefly.ru',
        'unibw.de',
        'ndnation.com',
        'uel.br',
        'rgu.ac.uk',
        'gmac.com',
        'kyutech.ac.jp',
        'mak.ac.ug',
        'belmont.edu',
        'eua.eu',
        'tlu.ee',
        'nti.se',
        'ewu.edu',
        'academicearth.org',
        'slj.com',
        'pcc.edu',
        'lrz.de',
        'uwstout.edu',
        'ecust.edu.cn',
        'parisdescartes.fr',
        'law-lib.com',
        'northampton.ac.uk',
        'troy.edu',
        'campustechnology.com',
        'ipb.pt',
        'stockton.edu',
        'ed2go.com',
        'twirpx.com',
        'plymouth.edu',
        'hdu.edu.cn',
        'luebeck.de',
        'champlain.edu',
        'unigo.com',
        'newberry.org',
        'nche.edu',
        'canterbury.ac.uk',
        'augsburg.edu',
        'iwu.edu',
        'ung.edu',
        'njust.edu.cn',
        'excelsior.edu',
        'fine-arts-museum.be',
        'southernct.edu',
        'nstu.ru',
        'longdo.com',
        'icr.ac.uk',
        'follettsoftware.com',
        'dominican.edu',
        'iuav.it',
        'centennialcollege.ca',
        'uepg.br',
        'departement06.fr',
        'fh-dortmund.de',
        'frankfurt-university.de',
        'ccsf.edu',
        'petersen.org',
        'agnesscott.edu',
        'museopicassomalaga.org',
        'isb.edu',
    ),
    'Наука': (
        'mdpi.com',
        'cnil.fr',
        'ipcc.ch',
        'cwi.nl',
        'unwomen.org',
        'mathworks.com',
        'aemet.es',
        'iaea.org',
        'annualreviews.org',
        'iucn.org',
        'cbd.int',
        'sae.org',
        'geonames.org',
        'theiet.org',
        'libretexts.org',
        'epi.org',
        'ametsoc.org',
        'imd.gov.in',
        'saitama.lg.jp',
        'api.org',
        'stat.gov.pl',
        'bmel.de',
        'polymtl.ca',
        'arborday.org',
        'blueorigin.com',
        'univ-lyon2.fr',
        'iupac.org',
        'futurity.org',
        'xprize.org',
        'sintef.no',
        'uca.fr',
        'statistik.at',
        'odi.org',
        'u-psud.fr',
        'georisques.gouv.fr',
        'resilience.org',
        'kosgeb.gov.tr',
        'ifw-kiel.de',
        'iucr.org',
        'fpri.org',
        'asanet.org',
        'aceee.org',
        'idae.es',
        'aiche.org',
        'foodstandards.gov.au',
        'ufz.de',
        'wikizilla.org',
        'dsireusa.org',
        'sei.org',
        'sagemath.org',
        'univ-paris-diderot.fr',
        'opengeospatial.org',
        'ecologyandsociety.org',
        'v-kosmose.com',
        'genealodzy.pl',
        'sartorius.com',
        'geomar.de',
        'lagazettedescommunes.com',
        'univ-paris3.fr',
        'isa-arbor.com',
        'localbitcoins.com',
        'cwb.gov.tw',
        'tsu.ge',
        'socalgas.com',
        'irsn.fr',
        'climatepartner.com',
        'univ-lyon3.fr',
        'history.org',
        'oma.be',
        'celestron.com',
        'sme.org',
        'dri.edu',
        'biontech.com',
        'hashcat.net',
        'naval-technology.com',
        'addgene.org',
        'abcam.com',
        'edmundoptics.com',
        'nims.go.jp',
        'cifor.org',
        'astronautix.com',
        'aavso.org',
        'icimod.org',
        'internationaloliveoil.org',
        'traffic.org',
        'lrqa.com',
        'earthquaketrack.com',
        'thorlabs.com',
        'transitionnetwork.org',
        'esa.org',
        'mikroe.com',
        'ecomondo.com',
        'bgci.org',
        'bioon.com',
        'envirolink.org',
        'fom.de',
        'vims.edu',
        'cdfifund.gov',
        'iwc.int',
        'swarovskioptik.com',
        'totaldict.ru',
        'thedialogue.org',
        'psyjournals.ru',
        'genscript.com',
        'efeverde.com',
        'okcoin.com',
        'ota.com',
        'teriin.org',
        'stat.ee',
        'co188.com',
        'physoc.org',
        'lifeprint.com',
        'australiazoo.com.au',
        'vernier.com',
        'greenreport.it',
        'shodor.org',
        'dieese.org.br',
        'bvdw.org',
        'intersolar.de',
        'kunstkamera.ru',
        'ninjal.ac.jp',
        'sdzsafaripark.org',
        'kistler.com',
        'istructe.org',
        'alliedacademies.org',
        'fiz-karlsruhe.de',
        'iranchamber.com',
        'wodc.nl',
        'dzs.hr',
        'kicad-pcb.org',
        'isprs.org',
        'rothamsted.ac.uk',
        'vitisphere.com',
        'korean.go.kr',
        'enosui.com',
        'biomart.cn',
        'artscape.jp',
        'ku.lt',
        'umweltinstitut.org',
        'fig.net',
        'hswt.de',
        'aka.fi',
        'sigmaxi.org',
        'miltenyibiotec.com',
        'smenet.org',
        'cincymuseum.org',
        'hfsp.org',
    ),
    'Покупки и магазины': (
        'rakuten.com',
        'finn.no',
        'suruga-ya.jp',
        'sweetwater.com',
        'tchibo.de',
        'shop-apotheke.com',
        'ciceksepeti.com',
        'meshok.net',
        'bazos.sk',
        'ss.lv',
        'naturabuy.fr',
        'anker.com',
        'micromania.fr',
        'g-trouve.com',
        'polar.com',
        'ticketmaster.de',
        'brooksbrothers.com',
        'stevemadden.com',
        'buildabear.com',
        'zzounds.com',
        'auctionzip.com',
        'tacklewarehouse.com',
        'fragonard.com',
        'martinus.sk',
        'schuh.co.uk',
        'hotline.ua',
        'cyclegear.com',
        'son-video.com',
        'lenox.com',
        'habitaclia.com',
        'knifecenter.com',
        'monoprice.com',
        'modanisa.com',
        'mavi.com',
        'buttinette.com',
        'avizo.cz',
        'cigarsinternational.com',
        'propertyroom.com',
        'uniformadvantage.com',
        'misterspex.de',
        'oneills.com',
        'zoll-auktion.de',
        'hobbygames.ru',
        'pazaruvaj.com',
        'wine.com',
        'llbean.co.jp',
        'sskamo.co.jp',
        'maxisport.com',
        'emblibrary.com',
        'loesdau.de',
        'universal.at',
        'regiojatek.hu',
        'kingarthurflour.com',
        'cnplayguide.com',
        'bilweb.se',
        'pothys.com',
        'lambiek.net',
        'taladrod.com',
        'filati.cc',
        'digitick.com',
        'swansonvitamins.com',
        'burlington.com',
        'libris.nl',
        'boats.com',
        'lehmanns.de',
        'claires.com',
        'filson.com',
        'thompson-morgan.com',
        'stewmac.com',
        'nelly.com',
        'bookshare.org',
        'quadratec.com',
        'nobleknight.com',
        'donnakaran.com',
        'polkaudio.com',
        'priceminister.com',
        'die-bibel.de',
        'gazelle.com',
        'controller.com',
        'boekwinkeltjes.nl',
        'kosmas.cz',
        'daiei.co.jp',
        'soundstrue.com',
        'johnstonmurphy.com',
        'connox.de',
        'globalhealingcenter.com',
        'firmoo.com',
        'numilog.com',
        'mophie.com',
        'dacardworld.com',
        'bevmo.com',
        'hobbystock.jp',
        'solostove.com',
        'midsouthshooterssupply.com',
        'mycare.de',
        'beachbody.com',
        'exoticindiaart.com',
        'streetsideclassics.com',
        'photosi.com',
        'rifftrax.com',
        'samash.com',
        'woodbrass.com',
        'tenthousandvillages.com',
        'virtualsheetmusic.com',
        'archonia.com',
        'ticketac.com',
        'lacompagniedesanimaux.com',
        'builddirect.com',
        'bagarenochkocken.se',
        'litera.ro',
        'castro.com',
        'eil.com',
        'baggu.com',
        'cobi.pl',
        'gorgany.com',
        'ubcpress.ca',
        'federalpremium.com',
        'planfor.fr',
        'mytoys.de',
        'oglasnik.hr',
        'kirstein.de',
        'nettoshop.ch',
        'tipmoto.com',
        'the-british-shop.de',
        'madcatz.com',
        'seattlecoffeegear.com',
        'cvlinens.com',
        'westcoastseeds.com',
        'esprit.com',
        'butsklep.pl',
        'bydziubeka.pl',
        'chanti.dk',
        'erzgebirge-palast.de',
        'notebook.hu',
        'spx.com.tr',
        'pearlizumi.com',
        'fleurop.de',
        'irisplaza.co.jp',
        'embroiderydesigns.com',
        'waschbaer.de',
        'hunkemoller.nl',
        'automotivetouchup.com',
        'whisky.fr',
        'fishusa.com',
        'st-dupont.com',
        'keds.com',
        'cultpens.com',
    ),
    'Общество и организации': (
        'smithsonianmag.com',
        'helloasso.com',
        'astro.com',
        'cbr.ru',
        'gegen-hartz.de',
        'eeoc.gov',
        'umweltbundesamt.de',
        'buzzarab.com',
        'eib.org',
        'hellomagazine.com',
        'earthday.org',
        'govtech.com',
        'christianpost.com',
        'nwf.org',
        'privacymark.jp',
        'okcupid.com',
        'glaad.org',
        'essence.com',
        'expatriates.com',
        'shamela.ws',
        'xmission.com',
        'parl.ca',
        'tcmb.gov.tr',
        'journaldugeek.com',
        'fco.gov.uk',
        'justice.fr',
        'armscontrol.org',
        'unicefusa.org',
        'finlex.fi',
        'digitale-sammlungen.de',
        'bnm.gov.my',
        'astrology.com',
        'hymnary.org',
        'spidersweb.pl',
        'mfa.gr',
        'intracen.org',
        'lionsclubs.org',
        'treasury.gov.au',
        'truth-out.org',
        'hudson.org',
        'findmypast.co.uk',
        'oikoumene.org',
        'nzpost.co.nz',
        'hkma.gov.hk',
        'maximonline.ru',
        'lawphil.net',
        'crowdrise.com',
        'cnmv.es',
        'niedziela.pl',
        'christiantoday.com',
        'eesi.org',
        'matrimonio.com',
        'be.ch',
        'ebony.com',
        'alukah.net',
        'lowtechmagazine.com',
        'catholicculture.org',
        'nlihc.org',
        'gcn.com',
        'unicef.es',
        'parlament.gov.rs',
        'ituc-csi.org',
        'sharpschool.com',
        'maps.org',
        'deseretbook.com',
        '211.org',
        'fondationdefrance.org',
        'directrelief.org',
        'igmetall.de',
        'crossway.org',
        'porezna-uprava.hr',
        'humanevents.com',
        'mfa.gov.sg',
        'dawateislami.net',
        'foley.com',
        'nippon-foundation.or.jp',
        'viva.nl',
        'dsausa.org',
        'palestinechronicle.com',
        'zena-in.cz',
        'verkami.com',
        'state.va.us',
        'internal-displacement.org',
        'sorularlaislamiyet.com',
        'primecrime.ru',
        'cei.org',
        'lambdalegal.org',
        'kprf.ru',
        'bappenas.go.id',
        'openrightsgroup.org',
        'mfa.bg',
        'carta-natal.es',
        'celibataire.ch',
        'fischkopf.de',
        'pembepanjur.com',
        'cstb.fr',
        'nodo50.org',
        'cidob.org',
        'secourspopulaire.fr',
        'abmc.gov',
        'creation.com',
        'jiayuan.com',
        'publicknowledge.org',
        'teamster.org',
        'indexoncensorship.org',
        'fi.se',
        'paragraf.rs',
        'scc-csc.ca',
        'acton.org',
        'bundespolizei.de',
        'lionsroar.com',
        'crimethinc.com',
        'emilypost.com',
        'un.int',
        'officeholidays.com',
        'oic-oci.org',
        'victimsupport.org.uk',
        'militaryfactory.com',
        'marxist.com',
        'cov.com',
        'wpath.org',
        'cnbb.org.br',
        'frb.org',
        'movieguide.org',
        'catholiceducation.org',
        'thehungersite.com',
        'encyclopedia-titanica.org',
        'csu.de',
        'fluoridealert.org',
        'oabsp.org.br',
        'nizkor.org',
        'hillsong.com',
        'logotv.com',
        'familylife.com',
        'compromat.ru',
        'bfi.org',
        'juridischloket.nl',
        'thw.de',
        'brandweer.nl',
        'aldf.org',
        'astrologyzone.com',
        'leiden.edu',
        'valasztas.hu',
        'sacre-coeur-montmartre.com',
        'mpips.gov.pl',
        'gehalt.de',
        'posta.sk',
    ),
    'Спорт': (
        'nfl.com',
        'sportbox.ru',
        'bergfex.at',
        'yallakora.com',
        'football.com',
        'turfomania.fr',
        'pgatour.com',
        'mancity.com',
        'mlssoccer.com',
        'xscores.com',
        'golfdigest.com',
        'fff.fr',
        'news.am',
        'dallascowboys.com',
        'eliteprospects.com',
        'mhi.com',
        'jfa.jp',
        'planetf1.com',
        'npb.jp',
        'motorsport-total.com',
        '49ers.com',
        'triathlon.org',
        'dailyfaceoff.com',
        'bigfooty.com',
        'vikings.com',
        'soccerstats.com',
        'f1news.ru',
        'whufc.com',
        'soccernews.nl',
        'champion.com.ua',
        'fichajes.com',
        'puckpedia.com',
        'barrabes.com',
        'volley.ru',
        'bongda.com.vn',
        'flashscore.nl',
        'whatifsports.com',
        'cougarboard.com',
        'turfoo.fr',
        'werder.de',
        'darts1.de',
        'milesplit.com',
        'fivb.com',
        'basketballmonster.com',
        'thehockeynews.com',
        'atlantafalcons.com',
        'psv.nl',
        'usada.org',
        'grandprix247.com',
        'ischgl.com',
        'brightonandhovealbion.com',
        'harlemglobetrotters.com',
        'bigsoccer.com',
        'atalanta.it',
        'vendeeglobe.org',
        'stadefrance.com',
        'usacycling.org',
        'fcbarcelona.cat',
        'fisu.net',
        '8a.nu',
        'thrashermagazine.com',
        'rydercup.com',
        'soundersfc.com',
        'transworld.net',
        'drifted.com',
        'pfc-cska.com',
        'acm.mc',
        'pttk.pl',
        'slowtwitch.com',
        'mpora.com',
        'nflpa.com',
        'fctokyo.co.jp',
        'onsoranje.nl',
        'racingnsw.com.au',
        'legavolleyfemminile.it',
        'soccernet.ee',
        'mmajunkie.com',
        'imba.com',
        'goldenstateofmind.com',
        'soccerbase.com',
        'f95.de',
        'hns-cff.hr',
        'vfl-bochum.de',
        'f1technical.net',
        'retrosheet.org',
        'sanfrecce.co.jp',
        'rusbiathlon.ru',
        'nhl.cz',
        'moonsault.de',
        'bike-forum.cz',
        'empireofthekop.com',
        'iturf.fr',
        'sports.ws',
        'weltfussball.de',
        'fckrasnodar.ru',
        'wrexhamafc.co.uk',
        'lutontown.co.uk',
        'shekicks.net',
        'f1i.com',
        'sanga-fc.jp',
        'schneiderelectricparismarathon.com',
        'gnp1.de',
        'sparta-rotterdam.nl',
        'redbullsalzburg.at',
        'kyoceradome-osaka.jp',
        'berlinerbaeder.de',
        'bmxmuseum.com',
        'anchoragepress.com',
        'pakpassion.net',
        'cyclingweekly.co.uk',
        'tbf.org.tr',
        'dgi.dk',
        'essendonfc.com.au',
        'edu54.ru',
        'wintersport.nl',
        'englandnetball.co.uk',
        'fcsg.ch',
        'albaberlin.de',
        'judo.or.jp',
        'admsurgut.ru',
        'pzm.pl',
        'russiabasket.ru',
        'wiganathletic.com',
        'renaultsport.com',
        'royalchallengers.com',
        'fshf.org',
        'football.co.uk',
        'usbasket.com',
        'cascade.org',
        'schoenen-dunk.de',
        'innebandy.se',
        'renofa.com',
        'marathon06.com',
        'federscherma.it',
        'barcawelt.de',
        'd2football.com',
        'knzb.nl',
        'botentekoop.nl',
        'sportal.de',
        'lkl.lt',
        'fcrapid.ro',
        'worldgolf.com',
        'lsb.nrw',
        'danscomp.com',
        'hcdinamo.by',
        'thearma.org',
        'sportsspectrum.com',
    ),
    'Российские сайты Магазины и покупки': (
        'avito.ru',
        'mann-ivanov-ferber.ru',
        'monetnik.ru',
        'book24.ru',
        'akusherstvo.ru',
        'artnow.ru',
        'holodilnik.ru',
        'quto.ru',
        'muztorg.ru',
        'japancar.ru',
        'avtomarket.ru',
        'alpindustria.ru',
        'cardarmy.ru',
        'iledebeaute.ru',
        'bestwatch.ru',
        'yves-rocher.ru',
        'libex.ru',
        'adidas.ru',
        'delivery-club.ru',
        'technoplus.ru',
        'florist.ru',
        'anumis.ru',
        'maytoni.ru',
        'golddisk.ru',
        'rukodelie.ru',
        'magazintrav.ru',
        'jpsnasti.ru',
        'autodata.ru',
        'russian-watch.ru',
        'car.ru',
        'bask.ru',
        'foroffice.ru',
        'cigarpro.ru',
        'consul.ru',
        'esh-derevenskoe.ru',
        'exomenu.ru',
        'greenbird.ru',
        'igromagaz.ru',
    ),
    'Российские сайты Компьютеры и технологии': (
        'liveinternet.ru',
        'reg.ru',
        'habrahabr.ru',
        '1c-bitrix.ru',
        '1c.ru',
        'subscribe.ru',
        'php-myadmin.ru',
        'computerra.ru',
        'qip.ru',
        'pravo.ru',
        'fastpic.ru',
        'adriver.ru',
        'hotlog.ru',
        'ifmo.ru',
        '4pda.ru',
        'pr-cy.ru',
        '3ddd.ru',
        'comss.ru',
        'winline.ru',
        'opennet.ru',
        'sape.ru',
        '2ip.ru',
        'translate.ru',
        'nikasoft.ru',
        'vfl.ru',
        'drweb.ru',
        'susu.ru',
        'whois7.ru',
        'aimp.ru',
        'history.ru',
        'sbis.ru',
        'imageban.ru',
        'render.ru',
        'anti-malware.ru',
        'esetnod32.ru',
        'softline.ru',
        'goodfon.ru',
        'compulenta.ru',
        'news2.ru',
        'insales.ru',
        'seonews.ru',
        'thg.ru',
        'pinouts.ru',
        'infostart.ru',
        'buh.ru',
        'linkorcms.ru',
        'imageup.ru',
        'php.ru',
        'cctld.ru',
        'picshare.ru',
        'nag.ru',
        'appleinsider.ru',
        'searchengines.ru',
        'etxt.ru',
        'webasyst.ru',
        'mista.ru',
        'freesoft.ru',
        'computer-museum.ru',
        'storeland.ru',
        'citforum.ru',
        'ascon.ru',
        'javascript.ru',
        'photoshare.ru',
        'sprinthost.ru',
        'securelist.ru',
        'kodeks.ru',
        'gamedev.ru',
        'fcenter.ru',
        'orphus.ru',
        'dwg.ru',
        'cmsmagazine.ru',
        'allsoft.ru',
        'specialist.ru',
        'flashboot.ru',
        'interface.ru',
        'dimonvideo.ru',
        'pcweek.ru',
        'nubex.ru',
        '4put.ru',
        'lanit.ru',
        'dle-news.ru',
        'drawmaster.ru',
        'demiart.ru',
        'nanocad.ru',
        'positivecontent.ru',
        'lingvo.ru',
        'flex.ru',
        'myarena.ru',
        'logobaker.ru',
        'gigabyte.ru',
        'ligainternet.ru',
        'hostobzor.ru',
        'joomlatune.ru',
        'wikiznanie.ru',
        'usbdev.ru',
        'flexbe.ru',
        'advego.ru',
        'compression.ru',
        'timus.ru',
        'davno.ru',
        'mobiset.ru',
        '5bb.ru',
        'moemesto.ru',
        'premiaruneta.ru',
        'blogun.ru',
        'informatics.ru',
        'rpod.ru',
        'driver.ru',
        'denwer.ru',
        '1ps.ru',
        'antichat.ru',
        'mobiltelefon.ru',
        'acmp.ru',
        'hostcms.ru',
        'jabber.ru',
        'spinform.ru',
        'sotovik.ru',
        'macdigger.ru',
        'lissi.ru',
        'clientbase.ru',
        'sysoev.ru',
        'bobrdobr.ru',
        'infowatch.ru',
        'hpc.ru',
        'motofan.ru',
        'zyxel.ru',
        'winitpro.ru',
        'graphing.ru',
        'bazissoft.ru',
        'club443.ru',
    ),
    'Российские сайты Путешествия и досуг': (
        'drive2.ru',
        'aviasales.ru',
        'tripadvisor.ru',
        'getbb.ru',
        'rusfishing.ru',
        'tourvisor.ru',
        'tourister.ru',
        'autoreview.ru',
        'mosmetro.ru',
        'tourprom.ru',
        'tonkosti.ru',
        'varlamov.ru',
        'airbnb.ru',
        'myqip.ru',
        '5koleso.ru',
        'sletat.ru',
        'airwar.ru',
        'avtovzglyad.ru',
        'travelata.ru',
        'votpusk.ru',
        'sipadanscuba.ru',
        'd3.ru',
        'radiokot.ru',
        'mountain.ru',
        'turizm.ru',
        'zooclub.ru',
        'bmwclub.ru',
        'kabb.ru',
        'risk.ru',
        'audi-club.ru',
        'skyscanner.ru',
        'baltika.ru',
        'ffclub.ru',
        'onlinetours.ru',
        'scalemodels.ru',
        'webtalk.ru',
        'krasplace.ru',
        'only-paper.ru',
        'nashtransport.ru',
        'tury.ru',
        'cat-world.ru',
        'chinamobil.ru',
        'vwts.ru',
        'libo.ru',
        'autolada.ru',
        'avto-russia.ru',
        'hyundai.ru',
        'aviaforum.ru',
        '24subaru.ru',
        'karopka.ru',
        'skitalets.ru',
        'radio.ru',
        'numizmatik.ru',
        'kohuku.ru',
        'raritetus.ru',
        'dax.ru',
        'ratanews.ru',
        'testpilot.ru',
        'mikrob.ru',
        'vhfdx.ru',
        'rcforum.ru',
        'vegalab.ru',
        'airforce.ru',
        'homedistiller.ru',
        'm-dv.ru',
        'aqa.ru',
        'club-lexus.ru',
        'avtosreda.ru',
        'gazelleclub.ru',
        'abc64.ru',
        'uazbuka.ru',
        'mazda-demio.ru',
        'rcdesign.ru',
        'club4x4.ru',
        'chery.ru',
        'parrots.ru',
        'burgman-club.ru',
        'out-club.ru',
        'express-prigorod.ru',
        'fanfishka.ru',
    ),
    'Российские сайты Искусство и культура': (
        'stihi.ru',
        'popcornnews.ru',
        'ontvtime.ru',
        'fantlab.ru',
        'bigpicture.ru',
        'govoritmoskva.ru',
        'inmyroom.ru',
        'russ.ru',
        'gallery.ru',
        'kulturologia.ru',
        'mariinsky.ru',
        'bolshoi.ru',
        'yuz.ru',
        'lgz.ru',
        '101.ru',
        'feb-web.ru',
        'rinet.ru',
        'secondstreet.ru',
        'gallerix.ru',
        'foto.ru',
        'archi.ru',
        'illustrators.ru',
        'nat-geo.ru',
        'mosfilm.ru',
        'aldebaran.ru',
        'lookatme.ru',
        'friday.ru',
        'ntvplus.ru',
        'rusf.ru',
        'golos-ameriki.ru',
        'silver.ru',
        'udm.ru',
        'filmz.ru',
        'sobory.ru',
        '7kingdoms.ru',
        'stranamasterov.ru',
        'rusradio.ru',
        'telesputnik.ru',
        'tvigle.ru',
        'sovmusic.ru',
        '35photo.ru',
        'amvnews.ru',
        'meloman.ru',
        'darkside.ru',
        'amediateka.ru',
        'kinotavr.ru',
        'pushkinskijdom.ru',
        'o-keramike.ru',
        'zvuki.ru',
        'tamica.ru',
        'fashiontime.ru',
        'interior.ru',
        'pereplet.ru',
        'vakhtangov.ru',
        'mamm-mdf.ru',
        'kinoart.ru',
        'seance.ru',
        'maly.ru',
        'mikhailovsky.ru',
        'forum-tvs.ru',
        'beatles.ru',
        'theatre.ru',
        'dfm.ru',
        'bards.ru',
        'staroeradio.ru',
        'epson.ru',
        'rah.ru',
        'bookmix.ru',
        'iremember.ru',
        'litprichal.ru',
        'theatreofnations.ru',
        'vavilon.ru',
        'mayakovsky.ru',
        'hkcinema.ru',
        'orel.ru',
        'classic-online.ru',
        'stanmus.ru',
        'circusnikulin.ru',
        'mossoveta.ru',
        'guitarplayer.ru',
        'be-in.ru',
        'guelman.ru',
        'ruskino.ru',
        'satirikon.ru',
        'flyboard.ru',
        'forumklassika.ru',
        'artlib.ru',
        'krasfil.ru',
        'gitaristam.ru',
        'litcult.ru',
        'cinematheque.ru',
        'cyberpunk.ru',
        'bashopera.ru',
        'dramteatr.ru',
        'gameshows.ru',
        'gitaraclub.ru',
        'griffiny.ru',
    ),
    'Российские сайты Общество и организации': (
        'azbyka.ru',
        'odnoklassniki.ru',
        'bget.ru',
        'inosmi.ru',
        'lifehacker.ru',
        'pravoslavie.ru',
        'calend.ru',
        'pravmir.ru',
        'ridus.ru',
        'polit.ru',
        'sudact.ru',
        'pfrf.ru',
        'slon.ru',
        '1001goroskop.ru',
        'arhangel.ru',
        'predskazanie.ru',
        'colta.ru',
        'vrn.ru',
        'globalaffairs.ru',
        'esquire.ru',
        'oper.ru',
        'hrono.ru',
        'miloserdie.ru',
        'ruskline.ru',
        'wwf.ru',
        'novate.ru',
        'cerkov.ru',
        'cosmo.ru',
        '9111.ru',
        'notariat.ru',
        'sunhome.ru',
        'baby.ru',
        'wday.ru',
        'vpk-news.ru',
        'myjane.ru',
        'rusk.ru',
        'fparf.ru',
        'podvignaroda.ru',
        'gq.ru',
        'elle.ru',
        'worldcrisis.ru',
        'earth-chronicles.ru',
        'cofe.ru',
        'kakprosto.ru',
        'pravenc.ru',
        'zetfail.ru',
        'h1n.ru',
        'jewish.ru',
        'sedmitza.ru',
        'russiaun.ru',
        'astrocentr.ru',
        'damataro.ru',
        'islam.ru',
        'kleo.ru',
        'prihod.ru',
        'fond-detyam.ru',
        'podari-zhizn.ru',
        'islamnews.ru',
        'otrok-ua.ru',
        'internet-law.ru',
        'pstgu.ru',
        'elitsy.ru',
        'primorye.ru',
        'philosophy.ru',
        'pandoraopen.ru',
        'ortox.ru',
        'optina.ru',
        'arms-expo.ru',
        'radonezh.ru',
        'soldat.ru',
        'universalinternetlibrary.ru',
        'artofwar.ru',
        'yurclub.ru',
        'oum.ru',
        'webservis.ru',
        'portal-slovo.ru',
        '4stor.ru',
        'eparhia-saratov.ru',
        'voenhronika.ru',
        'pobediteli.ru',
        'paranormal-news.ru',
        'trendymen.ru',
        'bibleonline.ru',
        'taday.ru',
        'aleshafond.ru',
        'eparhia.ru',
        'democrator.ru',
        'ariom.ru',
        'intelros.ru',
        'msdm.ru',
        'valaam.ru',
        'gay.ru',
        'islamrf.ru',
        'gostinfo.ru',
        'dumrt.ru',
        'alrf.ru',
        'astrostar.ru',
        'doorinworld.ru',
        'geraldika.ru',
        'vniinmash.ru',
        'anastasia.ru',
        'fap.ru',
        'toldot.ru',
        'detikakdeti.ru',
        'ecmo.ru',
        'kulichki.ru',
        'ekaterinburg-eparhia.ru',
        'akafistnik.ru',
        'antiwomen.ru',
        'astroscope.ru',
        'in-contri.ru',
        'kak-spasti-mir.ru',
        'vk.com',
    ),
    'Российские сайты Справочники и образование': (
        '2gis.ru',
        'yaklass.ru',
        'academic.ru',
        'mgimo.ru',
        'nsportal.ru',
        'nlr.ru',
        'mephi.ru',
        'fa.ru',
        'tretyakovgallery.ru',
        'wooordhunt.ru',
        'vsu.ru',
        'bibliotekar.ru',
        'yell.ru',
        'koob.ru',
        'bolshoyvopros.ru',
        'ufanet.ru',
        'mai.ru',
        'shpl.ru',
        'shm.ru',
        'biblioclub.ru',
        'artillery-museum.ru',
        'fictionbook.ru',
        'moi-detsad.ru',
        'csu.ru',
        'ucheba.ru',
        'nspu.ru',
        '4ege.ru',
        'rgdb.ru',
        '4geo.ru',
        'kemsu.ru',
        'gpntb.ru',
        'spr.ru',
        'osu.ru',
        'vvsu.ru',
        'omskportal.ru',
        'libfl.ru',
        'darwinmuseum.ru',
        'tzar.ru',
        'polymus.ru',
        'thelib.ru',
        'mmoma.ru',
        'iprbookshop.ru',
        'tltsu.ru',
        'spbmuseum.ru',
        'somb.ru',
        'muctr.ru',
        'tsaritsyno-museum.ru',
        'rgub.ru',
        'inion.ru',
        'kuzstu.ru',
        'tutoronline.ru',
        'muar.ru',
        'litportal.ru',
        'mvpvo.ru',
        'smapse.ru',
        'ethnomuseum.ru',
        'kubannet.ru',
        'cathedral.ru',
        'tsuab.ru',
        'kokm.ru',
        'thequestion.ru',
        'esstu.ru',
        'tu-bryansk.ru',
        'xn--90ax2c.xn--p1ai',
        'webzone.ru',
        'mgomz.ru',
        'encspb.ru',
        'omgups.ru',
        'rba.ru',
        'ecosystema.ru',
        'englishteachers.ru',
        'madi.ru',
        'vsekonkursy.ru',
        'bstu.ru',
        'tverlib.ru',
        'symbolarium.ru',
        'tuva.ru',
        'exir.ru',
        'jardic.ru',
    ),
    'Российские сайты Спорт': (
        'soccer365.ru',
        'euro-football.ru',
        'mirtesen.ru',
        'sovsport.ru',
        'soccer.ru',
        'sport.ru',
        'skisport.ru',
        'bombardir.ru',
        'rusbandy.ru',
        'rttf.ru',
        'virtualsoccer.ru',
        'rustt.ru',
        'rfs.ru',
        'rsport.ru',
        'fhr.ru',
        '68edu.ru',
        'fclm.ru',
        'udsu.ru',
        'minobr63.ru',
        'nhl.ru',
        'fapl.ru',
        'fcdynamo.ru',
        'f1-world.ru',
        'butsa.ru',
        'uralhockey.ru',
        'livesport.ru',
        'valetudo.ru',
        'chelseablues.ru',
        'sdushor81.ru',
        'ski.ru',
        'orgeo.ru',
        'olympic.ru',
        'mossport.ru',
        'edumsko.ru',
        'gotennis.ru',
        'ska.ru',
        'fc-rostov.ru',
        'fc-ural.ru',
        'fsrussia.ru',
        'hawk.ru',
        'spartak.ru',
        'snowmobile.ru',
        'rushandball.ru',
        'ak-bars.ru',
        'cska-hockey.ru',
        'r52.ru',
        'judo.ru',
        'hcsalavat.ru',
        'nios.ru',
        'russwimming.ru',
        'inc.ru',
        'hcsibir.ru',
        'motogonki.ru',
        'swimym.ru',
        'hc-avto.ru',
        'kidshockey.ru',
        'chelseanews.ru',
        'h16.ru',
        'allfight.ru',
        'infosport.ru',
        'altaifootball.ru',
        'ambal.ru',
        'fbp.ru',
        'ffmo.ru',
        'fmfkemerovo.ru',
        'forzajuve.ru',
        'hcnh.ru',
    ),
    'Российские сайты Дом и семья': (
        'iamcook.ru',
        'babyblog.ru',
        'forumhouse.ru',
        'edimdoma.ru',
        'u-mama.ru',
        '100sp.ru',
        'botanichka.ru',
        'rutxt.ru',
        'kulina.ru',
        'price.ru',
        'ivd.ru',
        'hi-fi.ru',
        'sibmama.ru',
        'gotovim-doma.ru',
        'aport.ru',
        'littleone.ru',
        'moya-semya.ru',
        'khv.ru',
        'ozpp.ru',
        'biglion.ru',
        'drive.ru',
        'materinstvo.ru',
        'gotovim.ru',
        'chipmaker.ru',
        'helpix.ru',
        'shophelp.ru',
        'stereo.ru',
        'houzz.ru',
        'greeninfo.ru',
        'pressa.ru',
        'changeonelife.ru',
        'photorecept.ru',
        'detiseti.ru',
        'prihoz.ru',
        'irk-florist.ru',
        'mama.ru',
        'deti74.ru',
    ),
    'Российские сайты Игры и развлечения': (
        'heroeswm.ru',
        'minecraft-inside.ru',
        'bookmaker-ratings.ru',
        'goha.ru',
        'dota2.ru',
        'noob-club.ru',
        'chess-samara.ru',
        'gamemag.ru',
        'ruchess.ru',
        'casino.ru',
        'vgtimes.ru',
        'gipsyteam.ru',
        'ut2.ru',
        'libertycity.ru',
        'worldoftanks.ru',
        'gamebomb.ru',
        'pefl.ru',
        'dwar.ru',
        'zoneofgames.ru',
        'imaginaria.ru',
        'ap-pro.ru',
        'morrowind.ru',
        'klavogonki.ru',
        'imtw.ru',
        'chesspro.ru',
        'proplay.ru',
        'prodota.ru',
        'bioware.ru',
        'heroesworld.ru',
        'forum-gta.ru',
        'worldofwarships.ru',
        'fantasyland.ru',
        'hs-manacost.ru',
        'inetball.ru',
        'kirilloid.ru',
    ),
    'Российские сайты Бизнес и компании': (
        'vluki.ru',
        'forbes.ru',
        'sostav.ru',
        'beeline.ru',
        'megafon.ru',
        'klerk.ru',
        'wciom.ru',
        'finam.ru',
        'sk.ru',
        'adme.ru',
        'smart-lab.ru',
        'levada.ru',
        'autonews.ru',
        'comnews.ru',
        'tatneft.ru',
        'isse-russia.ru',
        'lada.ru',
        'bestchange.ru',
        'reso.ru',
        'tiu.ru',
        'mosautoshina.ru',
        'avtonovostidnya.ru',
        'finmarket.ru',
        'rostec.ru',
        'joblab.ru',
        'abnews.ru',
        'adindex.ru',
        'minfin.ru',
        'lukoil.ru',
        'eldorado.ru',
        'fom.ru',
        'alta.ru',
        'tks.ru',
        'jde.ru',
        'e-disclosure.ru',
        'raexpert.ru',
        'rgs.ru',
        'gazprom-neft.ru',
        'ast.ru',
        'e-xecutive.ru',
        'uralairlines.ru',
        'akm.ru',
        'dlink.ru',
        'travelline.ru',
        'philips.ru',
        'kamaz.ru',
        'agroinvestor.ru',
        'gtmarket.ru',
        'dixy.ru',
        'tn.ru',
        'alrosa.ru',
        'elec.ru',
        'rzd-partner.ru',
        'spark-interfax.ru',
        'dostavista.ru',
        'dpd.ru',
        'mediasphera.ru',
        'korabel.ru',
        'bankinform.ru',
        'evalar.ru',
        'expocentr.ru',
        'gifts.ru',
        'intermedia.ru',
        'orteka.ru',
        'boxberry.ru',
        'av.ru',
        'bankir.ru',
        'transneft.ru',
        'mmk.ru',
        'uaz.ru',
        'herbalife.ru',
        'oborot.ru',
        'globus.ru',
        'ruscable.ru',
        'rospromtest.ru',
        'romir.ru',
        'nornickel.ru',
        'expomap.ru',
        'advertology.ru',
        'kia.ru',
        'bomba-piter.ru',
        'skvngss.ru',
        'favt.ru',
        'bcs.ru',
        'trial-sport.ru',
        'unitalm.ru',
        'splav.ru',
        'rmnt.ru',
        'gloria-jeans.ru',
        'buhgalteria.ru',
        'liquimoly.ru',
        'c-o-k.ru',
        'omk.ru',
        'investfuture.ru',
        'lori.ru',
        'investfunds.ru',
        'eg-online.ru',
        'rlocman.ru',
        'techart.ru',
        'stroyorbita.ru',
        'chiptuner.ru',
        'aaanet.ru',
        'vostok.ru',
        'ponyexpress.ru',
        'pwc.ru',
        'businessmens.ru',
        'baza-artistov.ru',
        'bmw.ru',
        'cfin.ru',
        'garagebiz.ru',
        'vashdom.ru',
        'medtronik.ru',
        'mtt.ru',
        'fishnews.ru',
        'roads.ru',
        'zol.ru',
        'careerist.ru',
        'flyaurora.ru',
        'telphin.ru',
        'europlan.ru',
        'cse.ru',
        'admagazine.ru',
        'uzvo.ru',
        'tinko.ru',
        'tario.ru',
        'bolid.ru',
        'toyota.ru',
        'luding.ru',
        'alpari.ru',
        'ryazan.ru',
        'alfaleasing.ru',
        'ssa.ru',
        'dssl.ru',
        'makc.ru',
        'rmt.ru',
        'arb.ru',
        'unipack.ru',
        'irkutskenergo.ru',
        'klenmarket.ru',
        'regtorg.ru',
        'marykay.ru',
        'yamaguchi.ru',
        'zenden.ru',
        'ralf.ru',
        'ballu.ru',
        'thermex.ru',
        'forward-sport.ru',
        'elis.ru',
        'zenit-npk.ru',
        'co.ru',
        'ruplans.ru',
        'welltex.ru',
        'luzar.ru',
        'goznak.ru',
        'tion.ru',
        'cable.ru',
        'medes.ru',
        'freelancejob.ru',
        'naks.ru',
        'omnimed.ru',
        'kotofey.ru',
        'ngbs.ru',
        'softlab.ru',
        'chimmed.ru',
        'tranio.ru',
        'elektro.ru',
        'firma-gamma.ru',
        'russam.ru',
        'okonti.ru',
        'specodegda.ru',
        'aladdin-rd.ru',
        'forexpf.ru',
        'prod-expo.ru',
        'exkavator.ru',
        'centrinvest.ru',
        'shtrih-m.ru',
        'eicom.ru',
        'meatinfo.ru',
        'aviafond.ru',
        'purelogic.ru',
        'rucabel.ru',
        'aup.ru',
        '3dplitka.ru',
        'awm-trade.ru',
        'batel.ru',
        'belwest.ru',
        'center-pss.ru',
        'f-ariel.ru',
        'fortwine.ru',
    ),
    'Российские сайты Новости и СМИ': (
        'rian.ru',
        'novayagazeta.ru',
        'dp.ru',
        'newizv.ru',
        'ruvr.ru',
        'vokrugsveta.ru',
        'fedpress.ru',
        'argumenti.ru',
        'the-village.ru',
        'tatar-inform.ru',
        'dni.ru',
        'infox.ru',
        'topnews.ru',
        '7days.ru',
        'bloknot.ru',
        'newdaynews.ru',
        'sdelanounas.ru',
        'hmn.ru',
        'mlg.ru',
        'stoletie.ru',
        'wek.ru',
        'meteonova.ru',
        'chaskor.ru',
        'actualcomment.ru',
        'mirnov.ru',
        'rus-obr.ru',
        'mixednews.ru',
        'og.ru',
        'ttolk.ru',
        'gazeta-pravda.ru',
        'foreca.ru',
        'rabkor.ru',
        'jpgazeta.ru',
    ),
    'Российские сайты Наука': (
        'gks.ru',
        'naked-science.ru',
        'spbstu.ru',
        'rosatom.ru',
        'mirea.ru',
        'nkj.ru',
        'poisknews.ru',
        'popmech.ru',
        'mathnet.ru',
        'mirkosmosa.ru',
        'molbiol.ru',
        'ssau.ru',
        'psu.ru',
        'atomic-energy.ru',
        'nw.ru',
        'membrana.ru',
        'zin.ru',
        'www-formula.ru',
        'timacad.ru',
        'postnauka.ru',
        'constitution.ru',
        'rfbr.ru',
        'trv-science.ru',
        'web.ru',
        'factroom.ru',
        'airbase.ru',
        'ioffe.ru',
        'snauka.ru',
        'mcx.ru',
        'lebedev.ru',
        'ruslang.ru',
        'mgppu.ru',
        'electronix.ru',
        'iao.ru',
        'aari.ru',
        'archaeolog.ru',
        'isras.ru',
        'rosenergoatom.ru',
        'ufn.ru',
        'xumuk.ru',
        'astronomy.ru',
        'moscowzoo.ru',
        'rshu.ru',
        'ipmnet.ru',
        'kubsau.ru',
        'gctc.ru',
        'learnathome.ru',
        'philology.ru',
        'nes.ru',
        'findpatent.ru',
        'rusnanonet.ru',
        'linguanet.ru',
        'nanonewsnet.ru',
        'itep.ru',
        'paleo.ru',
        'kazus.ru',
        'buran.ru',
        'forestforum.ru',
        'vniro.ru',
        'voshod-solnca.ru',
        'lingust.ru',
        'chemport.ru',
        'samopoznanie.ru',
        'grfc.ru',
        'sao.ru',
        'insai.ru',
        'stathelp.ru',
        'gpi.ru',
        'iep.ru',
        'vniiftri.ru',
        'ocean.ru',
        'rbcu.ru',
        'host.ru',
        'glonass-iac.ru',
        'gaw.ru',
        'dxdy.ru',
        'psychiatry.ru',
        'hij.ru',
        'gestalt.ru',
    ),
    'Российские сайты Здоровье и медицина': (
        'vidal.ru',
        'rlsnet.ru',
        'med2.ru',
        'volgmed.ru',
        'rsmu.ru',
        'rmj.ru',
        'astrobl.ru',
        'science-education.ru',
        'lvrach.ru',
        'almazovcentre.ru',
        'medi.ru',
        'calorizator.ru',
        'opudele.ru',
        'narcom.ru',
        'nmicr.ru',
        'qigong.ru',
        'babyplan.ru',
        'mgzt.ru',
        'diets.ru',
        'euroonco.ru',
    ),
    'Российские сайты Детям и подросткам': (
        'naukatv.ru',
        'igraemsa.ru',
        'litra.ru',
        'klepa.ru',
    ),
    'Разные сайты': (
        'herzenlib.ru',
        'souzsadovodov.ru',
        'neumivakin.ru',
        'forum.newsler.ru',
        'dengi43.ru',
        'stroy-remo.ru',
        'artalis-group.ru',
        'avtoglushitel.ru',
        'safari-group.ru',
        'master-pluc.com',
        'shura-karetny.ru',
        'aledus.ru',
        'brevenburg.ru',
        'foto-land.ru',
        'meha-palmira.ru',
        'master-pluc.ru',
        'concrete.dev.itgalaxy.company',
        'upakovka.2-a.ru',
        'vikron.ru',
        'realty.newsler.ru',
        'itees.ru',
        'xn--e1aabjhgqbd2au7ivb.xn--p1ai',
        'itr59.ru',
        'privorot-vsem.ru',
        'yaransk-biblioteka.ru',
        'dok43.ru',
        'gaz43.ru',
        'istocki.ru',
        '8086.ru',
        'xn---43-5cdkauz5cvjeg.xn--p1ai',
        'logotip.2-a.ru',
        'qpcars.ru',
        'job.avtoglushitel.ru',
        'severny-veter.ru',
        'sv43.ru',
        '100stars.ru',
        '2a-upakovka.ru',
        '43web.ru',
        '44klada.ru',
        '5178.ru',
        'absolutechampion-b2b.ru',
        'agrosemtoms.ru',
        'akfixrus.ru',
        'alexsms.ru',
        'alrf43.ru',
        'altaiklad.ru',
        'aova.ru',
        'artmaterials.ru',
        'astrakhanklad.ru',
        'avtomobilist2.ru',
        'b2cgroup.ru',
        'babyswimmer.ru',
        'barova.ru',
        'besedki-kacheli.ru',
        'bestarm.ru',
        'bib-alabin.ru',
        'bibliotekagrina.ru',
        'carway43.ru',
        'childrenssongsfest.ru',
        'cmvt.ru',
        'colorblocks.ru',
        'credit43.ru',
        'csc-sun.ru',
        'diabet-nn.ru',
        'dizas.ru',
        'dkarkas.ru',
        'dkc43.ru',
        'eainsight.ru',
        'ekomod.ru',
        'entin.ru',
        'espressohome.ru',
        'ex-con.ru',
        'felix-tc.ru',
        'foutek.ru',
        'gazmaster43.ru',
        'gazomania43.ru',
        'gdms43.ru',
        'gkvt.ru',
        'gmvc.ru',
        'granat23.ru',
        'greenty.ru',
        'grinlandia.ru',
        'gruzoplaneta.ru',
        'gudwin-wood.ru',
        'pack24.ru',
        'forum.activauto.ru',
    ),
}


if __name__ == "__main__":
    uvicorn.run(app, host=settings.host, port=settings.port)
