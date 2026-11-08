"""Audit anchoring providers: local hashchain, webhook, immudb and Rekor."""

from __future__ import annotations

import base64
import json
import secrets
import tempfile
import time
from pathlib import Path
from typing import Any

from backend.config import Settings
from backend.providers.command import binary_available, run_command
from backend.providers.contracts import (
    CoverageState,
    EvidenceOrigin,
    ProviderHealth,
    ProviderKind,
    ProviderStatus,
)
from backend.security import safe_webhook_post, sign_payload


def health(settings: Settings) -> list[ProviderHealth]:
    selected = settings.audit_anchor_provider
    return [
        ProviderHealth(
            "local_hashchain",
            ProviderKind.AUDIT,
            ProviderStatus.READY,
            EvidenceOrigin.LOCAL,
            ("audit-chain-snapshot", "tamper-detection"),
            "Local tamper-evident snapshot; not an independent WORM/timestamp service.",
            selected == "local_hashchain",
        ),
        ProviderHealth(
            "webhook",
            ProviderKind.AUDIT,
            (
                ProviderStatus.CONFIGURED
                if settings.audit_anchor_url and settings.audit_anchor_secret
                else ProviderStatus.DISABLED
            ),
            EvidenceOrigin.EXTERNAL_OPTIONAL,
            ("external-notarisation",),
            "Generic signed external anchor.",
            selected == "webhook",
        ),
        ProviderHealth(
            "immudb",
            ProviderKind.AUDIT,
            (
                ProviderStatus.CONFIGURED
                if binary_available(settings.immuclient_bin)
                and settings.immudb_address
                and settings.immudb_username
                and settings.immudb_password
                else ProviderStatus.UNAVAILABLE
            ),
            EvidenceOrigin.LOCAL,
            ("verified-kv-anchor",),
            "CONFIGURED means the CLI and connection inputs exist; anchor write/readback proves READY execution.",
            selected == "immudb",
        ),
        ProviderHealth(
            "rekor",
            ProviderKind.AUDIT,
            (
                ProviderStatus.CONFIGURED
                if binary_available(settings.rekor_cli_bin)
                and settings.rekor_signature_path
                and settings.rekor_public_key_path
                else ProviderStatus.UNAVAILABLE
            ),
            EvidenceOrigin.EXTERNAL_FREE,
            ("transparency-log", "signed-inclusion"),
            "Requires rekor-cli plus signature/public-key material.",
            selected == "rekor",
        ),
    ]


def _record(db: Any, head: dict[str, Any], *, provider: str, receipt: dict[str, Any], status: int | None = 200, remote_ip: str = "") -> dict[str, Any]:
    return db.record_audit_anchor(
        audit_head=head["head"],
        entry_count=head["entry_count"],
        remote_status=status,
        remote_ip=remote_ip,
        receipt={"provider": provider, **receipt},
    )


def anchor(db: Any, settings: Settings, actor: str) -> dict[str, Any]:
    provider = settings.audit_anchor_provider
    head = db.audit_chain_head()

    if provider == "local_hashchain":
        anchor_row = _record(
            db,
            head,
            provider=provider,
            receipt={
                "coverage": CoverageState.PARTIAL_COVERAGE.value,
                "assurance": "local-tamper-evident-snapshot",
                "independent_notary": False,
            },
        )
        db.add_audit_log(
            event_type="AUDIT_ANCHOR_CREATED",
            target_id=anchor_row["id"],
            action_details="Local audit-chain snapshot recorded; no independent notary was used.",
            analyst_id=actor,
        )
        return {"status": "ANCHORED_LOCAL", "provider": provider, "anchor": anchor_row}

    if provider == "webhook":
        if not settings.audit_anchor_url or not settings.audit_anchor_secret:
            raise ValueError("Webhook audit provider requires AUDIT_ANCHOR_URL and AUDIT_ANCHOR_SECRET")
        payload = {
            "event": "breachsignal.audit.anchor",
            "tenant_id": "default",
            "audit_head": head["head"],
            "entry_count": head["entry_count"],
            "last_entry_id": head["last_entry_id"],
        }
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        timestamp = str(int(time.time()))
        nonce = secrets.token_hex(16)
        headers = {
            "X-BreachSignal-Timestamp": timestamp,
            "X-BreachSignal-Nonce": nonce,
            "X-BreachSignal-Signature": sign_payload(
                settings.audit_anchor_secret,
                body,
                timestamp=timestamp,
                nonce=nonce,
            ),
        }
        result = safe_webhook_post(
            settings.audit_anchor_url,
            payload,
            settings,
            headers,
            settings.audit_anchor_timeout_seconds,
        )
        if not result.get("delivered"):
            raise RuntimeError(f"Audit webhook returned HTTP {result.get('status_code')}")
        anchor_row = _record(
            db,
            head,
            provider=provider,
            receipt={"response_preview": result.get("response_preview", "")},
            status=int(result.get("status_code") or 0),
            remote_ip=str(result.get("ip") or ""),
        )
        return {"status": "ANCHORED", "provider": provider, "anchor": anchor_row, "remote": result}

    if provider == "immudb":
        if not binary_available(settings.immuclient_bin):
            raise ValueError("immuclient is not installed")
        key = f"breachsignal:audit:{head['head'][:24]}"
        value = json.dumps(
            {
                "audit_head": head["head"],
                "entry_count": head["entry_count"],
                "last_entry_id": head["last_entry_id"],
            },
            separators=(",", ":"),
        )
        if not settings.immudb_password:
            raise ValueError("immudb provider requires IMMUCLIENT_PASSWORD")
        encoded_key = base64.b64encode(key.encode("utf-8")).decode("ascii")
        encoded_value = base64.b64encode(value.encode("utf-8")).decode("ascii")
        client_env = {
            "IMMUCLIENT_IMMUDB_ADDRESS": settings.immudb_address,
            "IMMUCLIENT_IMMUDB_PORT": str(settings.immudb_port),
            "IMMUCLIENT_USERNAME": settings.immudb_username,
            "IMMUCLIENT_PASSWORD": settings.immudb_password,
            "IMMUCLIENT_DATABASE": settings.immudb_database,
        }
        state_dir = Path(settings.immudb_roots_path).expanduser().resolve()
        state_dir.mkdir(parents=True, exist_ok=True)
        client_env["HOME"] = str(state_dir)
        common_args = [
            settings.immuclient_bin,
            "--dir",
            str(state_dir),
            "--tokenfile",
            str(state_dir / "token"),
            "--roots-filepath",
            str(state_dir),
        ]
        result = run_command(
            [*common_args, "safeset", encoded_key, encoded_value],
            timeout=settings.provider_command_timeout_seconds,
            cwd=state_dir,
            env=client_env,
        )
        if result["status"] != "OK":
            raise RuntimeError(f"immuclient safeset failed: {result['stderr'][:300]}")
        readback = run_command(
            [*common_args, "safeget", encoded_key],
            timeout=settings.provider_command_timeout_seconds,
            cwd=state_dir,
            env=client_env,
        )
        if readback["status"] != "OK" or encoded_value not in readback["stdout"]:
            raise RuntimeError(
                "immuclient safeget readback failed: "
                f"{readback['stderr'][:300] or 'written value was not returned'}"
            )
        anchor_row = _record(
            db,
            head,
            provider=provider,
            receipt={
                "verified_command": "safeset+safeget",
                "readback_verified": True,
                "output": result["stdout"][:1000],
            },
        )
        return {"status": "ANCHORED", "provider": provider, "anchor": anchor_row}

    if provider == "rekor":
        if not (
            binary_available(settings.rekor_cli_bin)
            and settings.rekor_signature_path
            and settings.rekor_public_key_path
        ):
            raise ValueError("Rekor provider requires rekor-cli, signature and public-key paths")
        signature = Path(settings.rekor_signature_path).expanduser().resolve()
        public_key = Path(settings.rekor_public_key_path).expanduser().resolve()
        if not signature.is_file() or not public_key.is_file():
            raise ValueError("Rekor signature/public-key files are not readable")
        with tempfile.TemporaryDirectory(prefix="breachsignal-rekor-") as tmp:
            artifact = Path(tmp) / "audit-head.json"
            artifact.write_text(
                json.dumps(
                    {
                        "audit_head": head["head"],
                        "entry_count": head["entry_count"],
                        "last_entry_id": head["last_entry_id"],
                    },
                    sort_keys=True,
                ),
                encoding="utf-8",
            )
            args = [
                settings.rekor_cli_bin,
                "upload",
                "--rekor_server",
                settings.rekor_url,
                "--artifact",
                str(artifact),
                "--signature",
                str(signature),
                "--public-key",
                str(public_key),
            ]
            if settings.rekor_pki_format:
                args.extend(["--pki-format", settings.rekor_pki_format])
            result = run_command(args, timeout=settings.provider_command_timeout_seconds)
        if result["status"] != "OK":
            raise RuntimeError(f"rekor-cli upload failed: {result['stderr'][:300]}")
        anchor_row = _record(
            db,
            head,
            provider=provider,
            receipt={"rekor_output": result["stdout"][:1500], "rekor_url": settings.rekor_url},
        )
        return {"status": "ANCHORED", "provider": provider, "anchor": anchor_row}

    raise ValueError(f"Unsupported AUDIT_ANCHOR_PROVIDER: {provider}")

