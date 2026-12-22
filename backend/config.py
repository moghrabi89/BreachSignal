"""
BreachSignal configuration.

All operational parameters are read from environment variables (optionally
from a local ``.env`` file). No secret is ever hard-coded in source code.
"""

from __future__ import annotations

import os
import secrets
import tempfile
import tomllib
from collections.abc import Iterable
from dataclasses import dataclass, field
from importlib import metadata
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_FRONTEND_DIR = PROJECT_ROOT / "frontend"
DEFAULT_IMMUDB_ROOTS_PATH = str(
    Path(tempfile.gettempdir()) / "breachsignal-immuclient"
)


def _default_app_version() -> str:
    """Resolve the runtime default from canonical project/package metadata."""
    pyproject_path = PROJECT_ROOT / "pyproject.toml"
    try:
        with pyproject_path.open("rb") as handle:
            project_version = tomllib.load(handle).get("project", {}).get("version")
        if isinstance(project_version, str) and project_version.strip():
            return project_version.strip()
    except (OSError, tomllib.TOMLDecodeError):
        pass

    try:
        return metadata.version("breachsignal-cti")
    except metadata.PackageNotFoundError:
        return "0+unknown"


DEFAULT_APP_VERSION = _default_app_version()


# Values that appear in this repository and therefore can never be secrets.
PUBLIC_PLACEHOLDER_KEYS = frozenset({"replace-with-a-random-32-byte-key"})


class ConfigError(RuntimeError):
    """Raised when the deployment configuration is unsafe or invalid."""


def _load_dotenv(path: Path) -> None:
    """Minimal .env loader. Existing process environment always wins."""
    if not path.exists():
        return
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


def _env(name: str, default: str | None = None) -> str | None:
    value = os.environ.get(name)
    if value is None or value == "":
        return default
    return value


def _as_bool(name: str, default: bool) -> bool:
    raw = _env(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _as_int(name: str, default: int, minimum: int = 0) -> int:
    raw = _env(name)
    if raw is None:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} must be an integer") from exc
    if value < minimum:
        raise ConfigError(f"{name} must be >= {minimum}")
    return value


def _as_float(name: str, default: float, minimum: float = 0.0) -> float:
    raw = _env(name)
    if raw is None:
        return default
    try:
        value = float(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} must be a number") from exc
    if value < minimum:
        raise ConfigError(f"{name} must be >= {minimum}")
    return value


def _as_list(name: str, default: Iterable[str] = ()) -> tuple[str, ...]:
    raw = _env(name)
    if raw is None:
        return tuple(default)
    return tuple(part.strip() for part in raw.split(",") if part.strip())


@dataclass(frozen=True)
class Settings:
    app_name: str = "BreachSignal CTI Platform"
    version: str = DEFAULT_APP_VERSION
    environment: str = "development"
    host: str = "127.0.0.1"
    port: int = 8000
    log_level: str = "INFO"

    # Data & demo behaviour. Demo collectors are opt-in only; a normal
    # deployment runs real collectors and never fabricates evidence.
    demo_mode: bool = False
    seed_demo_data: bool = False
    allow_real_targets_in_demo: bool = False
    demo_target_allowlist: tuple[str, ...] = (
        "example.com",
        "example.net",
        "example.org",
        ".example",
        ".test",
        ".invalid",
    )

    # Target authorisation. Real targets must publish a TXT record unless the
    # operator explicitly accepts responsibility for unverified scanning.
    require_target_verification: bool = True
    allow_unverified_targets: bool = False
    verification_txt_prefix: str = "_breachsignal"

    # Scan concurrency / queueing
    max_concurrent_scans: int = 2
    scan_queue_size: int = 50

    # Adaptive Intelligence Phase 5 safety bounds.
    adaptive_execution_enabled: bool = True
    adaptive_max_planner_iterations: int = 3
    adaptive_max_collector_executions: int = 4
    adaptive_max_retries_per_collector: int = 1
    adaptive_run_timeout_seconds: float = 45.0
    adaptive_action_timeout_seconds: float = 10.0

    # Authentication
    require_api_key: bool = True
    api_key: str | None = None
    generated_api_key: bool = False
    api_key_default_ttl_days: int = 0

    # HTTP security
    allowed_origins: tuple[str, ...] = (
        "http://127.0.0.1:8000",
        "http://localhost:8000",
    )
    allowed_hosts: tuple[str, ...] = ("*",)
    rate_limit_per_minute: int = 120
    rate_limit_backend: str = "memory"
    trust_proxy_headers: bool = False
    metrics_public: bool = False
    max_body_bytes: int = 1_048_576

    # Storage
    db_path: Path = PROJECT_ROOT / "breachsignal.db"
    audit_log_path: Path = PROJECT_ROOT / "audit.jsonl"

    # Outbound network controls
    scan_timeout_seconds: float = 20.0
    outbound_timeout_seconds: float = 6.0
    webhook_allowed_hosts: tuple[str, ...] = ()
    allow_unlisted_webhooks: bool = False
    allow_insecure_webhooks: bool = False
    webhook_signing_secret: str | None = None
    webhook_replay_window_seconds: int = 300

    # Optional external audit anchoring (not a WORM store by itself)
    audit_anchor_url: str | None = None
    audit_anchor_secret: str | None = None
    audit_anchor_timeout_seconds: float = 10.0
    audit_retention_days: int = 0

    # Provider architecture (v1.10): local/OSS-first with optional enrichers.
    provider_timeout_seconds: float = 8.0
    provider_command_timeout_seconds: float = 90.0
    provider_allowed_hosts: tuple[str, ...] = ()
    provider_allow_insecure_http: bool = False

    breach_provider: str = "auto"
    web_intel_provider: str = "auto"
    repository_provider: str = "auto"
    audit_anchor_provider: str = "local_hashchain"
    notification_provider: str = "none"

    pwned_passwords_enabled: bool = True
    pwned_passwords_url: str = "https://api.pwnedpasswords.com/range"
    misp_url: str | None = None
    misp_api_key: str | None = None
    opencti_url: str | None = None
    opencti_token: str | None = None

    repository_paths: tuple[str, ...] = ()
    gitleaks_enabled: bool = True
    trufflehog_enabled: bool = False
    semgrep_enabled: bool = False
    semgrep_config: str | None = None

    httpx_enabled: bool = True
    nuclei_enabled: bool = False
    zap_enabled: bool = False
    gowitness_enabled: bool = False
    playwright_enabled: bool = True

    immuclient_bin: str = "immuclient"
    immudb_address: str = "127.0.0.1"
    immudb_port: int = 3322
    immudb_username: str = "immudb"
    immudb_password: str | None = None
    immudb_database: str = "defaultdb"
    immudb_roots_path: str = DEFAULT_IMMUDB_ROOTS_PATH
    rekor_cli_bin: str = "rekor-cli"
    rekor_url: str = "https://rekor.sigstore.dev"
    rekor_signature_path: str | None = None
    rekor_public_key_path: str | None = None
    rekor_pki_format: str | None = None

    notification_on_scan: bool = False
    notification_retry_attempts: int = 3
    notification_timeout_seconds: float = 8.0
    ntfy_url: str | None = None
    ntfy_topic: str | None = None
    ntfy_token: str | None = None
    gotify_url: str | None = None
    gotify_token: str | None = None
    apprise_config_path: str | None = None
    notification_webhook_url: str | None = None

    # Optional legacy/global enrichers. They remain optional and never define
    # local coverage by themselves.
    github_token: str | None = None
    hibp_api_key: str | None = None
    urlscan_api_key: str | None = None

    frontend_dir: Path = field(default=DEFAULT_FRONTEND_DIR)

    @property
    def auth_enabled(self) -> bool:
        return bool(self.require_api_key)

    @property
    def cors_allow_credentials(self) -> bool:
        return "*" not in self.allowed_origins

    @property
    def is_production(self) -> bool:
        return self.environment.lower() == "production"

    def public_dict(self) -> dict[str, object]:
        """Non-sensitive configuration that is safe for the browser."""
        return {
            "app_name": self.app_name,
            "version": self.version,
            "environment": self.environment,
            "demo_mode": self.demo_mode,
            "auth_required": self.auth_enabled,
            "max_body_bytes": self.max_body_bytes,
            "target_verification_required": self.require_target_verification,
            "allow_unverified_targets": self.allow_unverified_targets,
            "provider_architecture": "provider-v1",
            "provider_defaults": {
                "breach": self.breach_provider,
                "web_intelligence": self.web_intel_provider,
                "repository": self.repository_provider,
                "audit_anchor": self.audit_anchor_provider,
                "notification": self.notification_provider,
            },
            "live_sources": [
                "Surface DNS/TLS/HTTP",
                "Certificate Transparency",
                "DNS email/CAA hygiene",
                "Local/OSS provider layer",
                *(["GitHub Code Search"] if self.github_token else []),
                *(["Have I Been Pwned"] if self.hibp_api_key else []),
                *(["urlscan.io"] if self.urlscan_api_key else []),
            ],
        }


def load_settings(overrides: dict[str, object] | None = None) -> Settings:
    """
    Build a validated Settings object.

    ``overrides`` is used by the test-suite to point at temporary databases
    without mutating the process environment.
    """
    _load_dotenv(PROJECT_ROOT / ".env")

    environment = (_env("ENVIRONMENT", "development") or "development").lower()
    if environment not in {"development", "staging", "production"}:
        raise ConfigError("ENVIRONMENT must be development, staging or production")

    demo_default = False
    demo_mode = _as_bool("DEMO_MODE", demo_default)
    if environment == "production" and demo_mode:
        raise ConfigError("DEMO_MODE must be false when ENVIRONMENT=production")

    require_api_key = _as_bool("REQUIRE_API_KEY", True)
    api_key = _env("BREACHSIGNAL_API_KEY")
    if api_key in PUBLIC_PLACEHOLDER_KEYS:
        if environment == "production":
            raise ConfigError(
                "BREACHSIGNAL_API_KEY is a published placeholder; generate a random key"
            )
        api_key = None
    generated = False
    if require_api_key and not api_key:
        if environment == "production":
            raise ConfigError("BREACHSIGNAL_API_KEY is required when ENVIRONMENT=production")
        api_key = "bs-dev-" + secrets.token_urlsafe(24)
        generated = True
    if environment == "production" and api_key and len(api_key) < 24:
        raise ConfigError("BREACHSIGNAL_API_KEY must be at least 24 characters in production")

    allowed_origins = _as_list(
        "ALLOWED_ORIGINS",
        ("http://127.0.0.1:8000", "http://localhost:8000"),
    )
    if "*" in allowed_origins and require_api_key:
        raise ConfigError(
            "ALLOWED_ORIGINS cannot contain '*' while API-key authentication is enabled"
        )
    allowed_hosts = _as_list("ALLOWED_HOSTS", ("*",))
    if environment == "production" and "*" in allowed_hosts:
        raise ConfigError("ALLOWED_HOSTS must be explicit when ENVIRONMENT=production")

    db_path = Path(_env("BREACHSIGNAL_DB_PATH", str(PROJECT_ROOT / "breachsignal.db")) or "")
    audit_path = Path(_env("AUDIT_LOG_PATH", str(PROJECT_ROOT / "audit.jsonl")) or "")
    rate_limit_backend = (_env("RATE_LIMIT_BACKEND", "memory") or "memory").lower()
    if rate_limit_backend not in {"memory", "sqlite"}:
        raise ConfigError("RATE_LIMIT_BACKEND must be 'memory' or 'sqlite'")

    settings = Settings(
        app_name=_env("APP_NAME", "BreachSignal CTI Platform") or "BreachSignal CTI Platform",
        version=_env("APP_VERSION", DEFAULT_APP_VERSION) or DEFAULT_APP_VERSION,
        environment=environment,
        host=_env("HOST", "127.0.0.1") or "127.0.0.1",
        port=_as_int("PORT", 8000, 1),
        log_level=(_env("LOG_LEVEL", "INFO") or "INFO").upper(),
        demo_mode=demo_mode,
        seed_demo_data=_as_bool("SEED_DEMO_DATA", False),
        allow_real_targets_in_demo=_as_bool("ALLOW_REAL_TARGETS_IN_DEMO", False),
        demo_target_allowlist=tuple(
            item.lower()
            for item in _as_list(
                "DEMO_TARGET_ALLOWLIST",
                ("example.com", "example.net", "example.org", ".example", ".test", ".invalid"),
            )
        ),
        require_target_verification=_as_bool("REQUIRE_TARGET_VERIFICATION", True),
        allow_unverified_targets=_as_bool("ALLOW_UNVERIFIED_TARGETS", False),
        verification_txt_prefix=_env("VERIFICATION_TXT_PREFIX", "_breachsignal") or "_breachsignal",
        max_concurrent_scans=_as_int("MAX_CONCURRENT_SCANS", 2, 1),
        scan_queue_size=_as_int("SCAN_QUEUE_SIZE", 50, 1),
        adaptive_execution_enabled=_as_bool("ADAPTIVE_EXECUTION_ENABLED", True),
        adaptive_max_planner_iterations=_as_int("ADAPTIVE_MAX_PLANNER_ITERATIONS", 3, 1),
        adaptive_max_collector_executions=_as_int(
            "ADAPTIVE_MAX_COLLECTOR_EXECUTIONS", 4, 1
        ),
        adaptive_max_retries_per_collector=_as_int(
            "ADAPTIVE_MAX_RETRIES_PER_COLLECTOR", 1, 0
        ),
        adaptive_run_timeout_seconds=_as_float(
            "ADAPTIVE_RUN_TIMEOUT_SECONDS", 45.0, 1.0
        ),
        adaptive_action_timeout_seconds=_as_float(
            "ADAPTIVE_ACTION_TIMEOUT_SECONDS", 10.0, 1.0
        ),
        require_api_key=require_api_key,
        api_key=api_key,
        generated_api_key=generated,
        api_key_default_ttl_days=_as_int("API_KEY_DEFAULT_TTL_DAYS", 0, 0),
        allowed_origins=allowed_origins,
        allowed_hosts=allowed_hosts,
        rate_limit_per_minute=_as_int("RATE_LIMIT_PER_MINUTE", 120, 1),
        rate_limit_backend=rate_limit_backend,
        trust_proxy_headers=_as_bool("TRUST_PROXY_HEADERS", False),
        metrics_public=_as_bool("METRICS_PUBLIC", False),
        max_body_bytes=_as_int("MAX_BODY_BYTES", 1_048_576, 1024),
        db_path=db_path,
        audit_log_path=audit_path,
        scan_timeout_seconds=_as_float("SCAN_TIMEOUT_SECONDS", 20.0, 1.0),
        outbound_timeout_seconds=_as_float("OUTBOUND_TIMEOUT_SECONDS", 6.0, 1.0),
        webhook_allowed_hosts=tuple(host.lower() for host in _as_list("WEBHOOK_ALLOWED_HOSTS")),
        allow_unlisted_webhooks=_as_bool("ALLOW_UNLISTED_WEBHOOKS", False),
        allow_insecure_webhooks=_as_bool("ALLOW_INSECURE_WEBHOOKS", False),
        webhook_signing_secret=_env("WEBHOOK_SIGNING_SECRET"),
        webhook_replay_window_seconds=_as_int("WEBHOOK_REPLAY_WINDOW_SECONDS", 300, 30),
        audit_anchor_url=_env("AUDIT_ANCHOR_URL"),
        audit_anchor_secret=_env("AUDIT_ANCHOR_SECRET"),
        audit_anchor_timeout_seconds=_as_float("AUDIT_ANCHOR_TIMEOUT_SECONDS", 10.0, 1.0),
        audit_retention_days=_as_int("AUDIT_RETENTION_DAYS", 0, 0),
        provider_timeout_seconds=_as_float("PROVIDER_TIMEOUT_SECONDS", 8.0, 1.0),
        provider_command_timeout_seconds=_as_float(
            "PROVIDER_COMMAND_TIMEOUT_SECONDS", 90.0, 1.0
        ),
        provider_allowed_hosts=tuple(
            host.lower() for host in _as_list("PROVIDER_ALLOWED_HOSTS")
        ),
        provider_allow_insecure_http=_as_bool(
            "PROVIDER_ALLOW_INSECURE_HTTP", False
        ),
        breach_provider=(_env("BREACH_PROVIDER", "auto") or "auto").lower(),
        web_intel_provider=(_env("WEB_INTEL_PROVIDER", "auto") or "auto").lower(),
        repository_provider=(
            _env("REPOSITORY_PROVIDER", "auto") or "auto"
        ).lower(),
        audit_anchor_provider=(
            _env("AUDIT_ANCHOR_PROVIDER", "local_hashchain")
            or "local_hashchain"
        ).lower(),
        notification_provider=(
            _env("NOTIFICATION_PROVIDER", "none") or "none"
        ).lower(),
        pwned_passwords_enabled=_as_bool("PWNED_PASSWORDS_ENABLED", True),
        pwned_passwords_url=(
            _env(
                "PWNED_PASSWORDS_URL",
                "https://api.pwnedpasswords.com/range",
            )
            or "https://api.pwnedpasswords.com/range"
        ),
        misp_url=_env("MISP_URL"),
        misp_api_key=_env("MISP_API_KEY"),
        opencti_url=_env("OPENCTI_URL"),
        opencti_token=_env("OPENCTI_TOKEN"),
        repository_paths=_as_list("REPOSITORY_PATHS"),
        gitleaks_enabled=_as_bool("GITLEAKS_ENABLED", True),
        trufflehog_enabled=_as_bool("TRUFFLEHOG_ENABLED", False),
        semgrep_enabled=_as_bool("SEMGREP_ENABLED", False),
        semgrep_config=_env("SEMGREP_CONFIG"),
        httpx_enabled=_as_bool("HTTPX_ENABLED", True),
        nuclei_enabled=_as_bool("NUCLEI_ENABLED", False),
        zap_enabled=_as_bool("ZAP_ENABLED", False),
        gowitness_enabled=_as_bool("GOWITNESS_ENABLED", False),
        playwright_enabled=_as_bool("PLAYWRIGHT_ENABLED", True),
        immuclient_bin=_env("IMMUCLIENT_BIN", "immuclient") or "immuclient",
        immudb_address=(
            _env("IMMUCLIENT_IMMUDB_ADDRESS", "127.0.0.1") or "127.0.0.1"
        ),
        immudb_port=_as_int("IMMUCLIENT_IMMUDB_PORT", 3322, 1),
        immudb_username=_env("IMMUCLIENT_USERNAME", "immudb") or "immudb",
        immudb_password=_env("IMMUCLIENT_PASSWORD"),
        immudb_database=_env("IMMUCLIENT_DATABASE", "defaultdb") or "defaultdb",
        immudb_roots_path=(
            _env("IMMUCLIENT_ROOTS_FILEPATH", DEFAULT_IMMUDB_ROOTS_PATH)
            or DEFAULT_IMMUDB_ROOTS_PATH
        ),
        rekor_cli_bin=_env("REKOR_CLI_BIN", "rekor-cli") or "rekor-cli",
        rekor_url=(
            _env("REKOR_URL", "https://rekor.sigstore.dev")
            or "https://rekor.sigstore.dev"
        ),
        rekor_signature_path=_env("REKOR_SIGNATURE_PATH"),
        rekor_public_key_path=_env("REKOR_PUBLIC_KEY_PATH"),
        rekor_pki_format=_env("REKOR_PKI_FORMAT"),
        notification_on_scan=_as_bool("NOTIFICATION_ON_SCAN", False),
        notification_retry_attempts=_as_int(
            "NOTIFICATION_RETRY_ATTEMPTS", 3, 1
        ),
        notification_timeout_seconds=_as_float(
            "NOTIFICATION_TIMEOUT_SECONDS", 8.0, 1.0
        ),
        ntfy_url=_env("NTFY_URL"),
        ntfy_topic=_env("NTFY_TOPIC"),
        ntfy_token=_env("NTFY_TOKEN"),
        gotify_url=_env("GOTIFY_URL"),
        gotify_token=_env("GOTIFY_TOKEN"),
        apprise_config_path=_env("APPRISE_CONFIG_PATH"),
        notification_webhook_url=_env("NOTIFICATION_WEBHOOK_URL"),
        github_token=_env("GITHUB_TOKEN"),
        hibp_api_key=_env("HIBP_API_KEY"),
        urlscan_api_key=_env("URLSCAN_API_KEY"),
        frontend_dir=Path(_env("FRONTEND_DIR", str(DEFAULT_FRONTEND_DIR)) or ""),
    )

    if overrides:
        settings = Settings(**{**settings.__dict__, **overrides})

    if settings.audit_anchor_url and not settings.audit_anchor_secret:
        raise ConfigError("AUDIT_ANCHOR_SECRET is required when AUDIT_ANCHOR_URL is configured")

    provider_choices = {
        "BREACH_PROVIDER": (
            settings.breach_provider,
            {"auto", "local", "hibp", "hybrid"},
        ),
        "WEB_INTEL_PROVIDER": (
            settings.web_intel_provider,
            {"auto", "local", "urlscan", "hybrid"},
        ),
        "REPOSITORY_PROVIDER": (
            settings.repository_provider,
            {"auto", "local", "github", "hybrid"},
        ),
        "AUDIT_ANCHOR_PROVIDER": (
            settings.audit_anchor_provider,
            {"local_hashchain", "webhook", "immudb", "rekor"},
        ),
        "NOTIFICATION_PROVIDER": (
            settings.notification_provider,
            {"none", "ntfy", "gotify", "apprise", "webhook"},
        ),
    }
    for name, (value, allowed) in provider_choices.items():
        if value not in allowed:
            raise ConfigError(
                f"{name} must be one of: {', '.join(sorted(allowed))}"
            )
    if settings.audit_anchor_provider == "webhook" and (
        not settings.audit_anchor_url or not settings.audit_anchor_secret
    ):
        raise ConfigError(
            "AUDIT_ANCHOR_URL and AUDIT_ANCHOR_SECRET are required "
            "when AUDIT_ANCHOR_PROVIDER=webhook"
        )
    if settings.notification_provider == "ntfy" and (
        not settings.ntfy_url or not settings.ntfy_topic
    ):
        raise ConfigError(
            "NTFY_URL and NTFY_TOPIC are required when NOTIFICATION_PROVIDER=ntfy"
        )
    if settings.notification_provider == "gotify" and (
        not settings.gotify_url or not settings.gotify_token
    ):
        raise ConfigError(
            "GOTIFY_URL and GOTIFY_TOKEN are required when NOTIFICATION_PROVIDER=gotify"
        )
    if settings.notification_provider == "apprise" and not settings.apprise_config_path:
        raise ConfigError(
            "APPRISE_CONFIG_PATH is required when NOTIFICATION_PROVIDER=apprise"
        )
    if (
        settings.notification_provider == "webhook"
        and not settings.notification_webhook_url
    ):
        raise ConfigError(
            "NOTIFICATION_WEBHOOK_URL is required when NOTIFICATION_PROVIDER=webhook"
        )

    settings.db_path.parent.mkdir(parents=True, exist_ok=True)
    settings.audit_log_path.parent.mkdir(parents=True, exist_ok=True)
    return settings

