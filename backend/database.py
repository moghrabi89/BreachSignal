"""
SQLite persistence layer with WAL, migrations, retries and a tamper-evident
audit hash chain.

The previous implementation opened a fresh connection for every call without
WAL or busy handling, which produced ``database is locked`` errors under
concurrent scans. This module centralises transactions, enables WAL and
retries transient lock contention.
"""

from __future__ import annotations

import hashlib
import json
import logging
import sqlite3
import threading
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

logger = logging.getLogger("BreachSignal.Database")

# Sessions unused for this long are rejected.
SESSION_IDLE_SECONDS = 8 * 3600

SCHEMA_VERSION = 18

_DDL = """
CREATE TABLE IF NOT EXISTS assets (
    id TEXT PRIMARY KEY,
    domain TEXT UNIQUE NOT NULL,
    organization_name TEXT NOT NULL,
    industry TEXT NOT NULL,
    criticality TEXT DEFAULT 'HIGH',
    created_at TEXT NOT NULL,
    monitored_keywords TEXT NOT NULL DEFAULT '[]',
    total_threats_detected INTEGER DEFAULT 0,
    average_risk_score REAL DEFAULT 0.0,
    data_origin TEXT DEFAULT 'LIVE',
    verification_token TEXT,
    verification_status TEXT NOT NULL DEFAULT 'UNVERIFIED',
    verification_method TEXT NOT NULL DEFAULT '',
    verified_at TEXT
);

CREATE TABLE IF NOT EXISTS threats (
    id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    target_domain TEXT NOT NULL,
    target_entity TEXT NOT NULL,
    source TEXT NOT NULL,
    source_channel TEXT NOT NULL,
    severity TEXT NOT NULL,
    risk_score REAL NOT NULL,
    original_risk_score REAL NOT NULL DEFAULT 0.0,
    analyst_override REAL,
    analyst_override_reason TEXT,
    analyst_id TEXT,
    title TEXT NOT NULL,
    summary TEXT NOT NULL,
    raw_payload_snippet TEXT NOT NULL DEFAULT '',
    mitre_attack_technique TEXT NOT NULL DEFAULT '',
    confidence REAL NOT NULL DEFAULT 0.5,
    remediation_action TEXT NOT NULL DEFAULT '',
    status TEXT DEFAULT 'ACTIVE',
    metadata_json TEXT DEFAULT '{}',
    data_origin TEXT DEFAULT 'LIVE'
);

CREATE TABLE IF NOT EXISTS stealers (
    id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    target_domain TEXT NOT NULL,
    username TEXT NOT NULL,
    password_masked TEXT NOT NULL DEFAULT '********',
    compromised_service_url TEXT NOT NULL DEFAULT '',
    stealer_malware_family TEXT NOT NULL DEFAULT 'Unknown',
    infected_machine_os TEXT NOT NULL DEFAULT 'Unknown',
    infected_machine_ip TEXT NOT NULL DEFAULT '',
    infected_machine_country TEXT NOT NULL DEFAULT 'Unknown',
    antivirus_installed TEXT NOT NULL DEFAULT 'Unknown',
    cookies_count INTEGER DEFAULT 0,
    autofill_count INTEGER DEFAULT 0,
    has_active_session INTEGER DEFAULT 0,
    remediation_status TEXT DEFAULT 'PENDING',
    data_origin TEXT DEFAULT 'LIVE'
);

CREATE TABLE IF NOT EXISTS iab_listings (
    id TEXT PRIMARY KEY,
    discovered_at TEXT NOT NULL,
    broker_handle TEXT NOT NULL,
    target_industry TEXT NOT NULL,
    target_country TEXT NOT NULL,
    target_domain_hint TEXT NOT NULL,
    revenue_range TEXT NOT NULL DEFAULT '',
    access_type TEXT NOT NULL,
    privilege_level TEXT NOT NULL,
    asking_price_usd INTEGER NOT NULL DEFAULT 0,
    asking_price_crypto TEXT NOT NULL DEFAULT '',
    forum_origin TEXT NOT NULL,
    escrow_verified INTEGER DEFAULT 0,
    mitre_kill_chain_stage TEXT NOT NULL DEFAULT 'Initial Access (TA0001)',
    recommended_mitigation TEXT NOT NULL DEFAULT '',
    data_origin TEXT DEFAULT 'LIVE'
);

CREATE TABLE IF NOT EXISTS dlq_tasks (
    id TEXT PRIMARY KEY,
    task_name TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    failure_reason TEXT NOT NULL,
    retry_count INTEGER DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT,
    status TEXT DEFAULT 'DEAD_LETTER',
    last_status_code INTEGER,
    next_retry_at TEXT
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    event_type TEXT NOT NULL,
    target_id TEXT NOT NULL,
    action_details TEXT NOT NULL,
    analyst_id TEXT DEFAULT 'SOC_AUTOMATION',
    prev_hash TEXT,
    entry_hash TEXT
);

CREATE TABLE IF NOT EXISTS audit_anchors (
    id TEXT PRIMARY KEY,
    anchored_at TEXT NOT NULL,
    audit_head TEXT NOT NULL,
    entry_count INTEGER NOT NULL,
    remote_status INTEGER,
    remote_ip TEXT NOT NULL DEFAULT '',
    receipt_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS provider_deliveries (
    id TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    kind TEXT NOT NULL,
    idempotency_key TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL,
    details_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    completed_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_provider_deliveries_provider_status
    ON provider_deliveries(provider, status, created_at);


CREATE TABLE IF NOT EXISTS api_keys (
    id TEXT PRIMARY KEY,
    key_hash TEXT UNIQUE NOT NULL,
    label TEXT NOT NULL,
    role TEXT NOT NULL,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    active INTEGER NOT NULL DEFAULT 1,
    source TEXT NOT NULL DEFAULT 'api',
    created_at TEXT NOT NULL,
    last_used_at TEXT,
    expires_at TEXT,
    rotated_from TEXT
);

CREATE TABLE IF NOT EXISTS webhook_replay (
    nonce TEXT PRIMARY KEY,
    seen_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS rate_limit_hits (
    key TEXT NOT NULL,
    ts REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    created_at TEXT NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scan_jobs (
    id TEXT PRIMARY KEY,
    target TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'QUEUED',
    created_at TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT,
    result_id TEXT,
    error TEXT,
    request_id TEXT,
    data_origin TEXT NOT NULL DEFAULT 'LIVE'
);

CREATE TABLE IF NOT EXISTS admin_users (
    id TEXT PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    token_hash TEXT UNIQUE NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    last_seen_at TEXT,
    active INTEGER NOT NULL DEFAULT 1,
    FOREIGN KEY (user_id) REFERENCES admin_users(id)
);

CREATE TABLE IF NOT EXISTS login_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    ip TEXT NOT NULL,
    success INTEGER NOT NULL DEFAULT 0,
    attempted_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_threats_domain ON threats(target_domain);
CREATE INDEX IF NOT EXISTS idx_threats_severity ON threats(severity);
CREATE INDEX IF NOT EXISTS idx_threats_timestamp ON threats(timestamp);
CREATE INDEX IF NOT EXISTS idx_threats_origin ON threats(data_origin);
CREATE INDEX IF NOT EXISTS idx_stealers_domain ON stealers(target_domain);
CREATE INDEX IF NOT EXISTS idx_stealers_session ON stealers(has_active_session);
CREATE INDEX IF NOT EXISTS idx_iab_domain ON iab_listings(target_domain_hint);
CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_logs(timestamp);
CREATE INDEX IF NOT EXISTS idx_audit_anchors_time ON audit_anchors(anchored_at);
CREATE INDEX IF NOT EXISTS idx_dlq_status ON dlq_tasks(status);
CREATE INDEX IF NOT EXISTS idx_api_keys_hash ON api_keys(key_hash);
CREATE INDEX IF NOT EXISTS idx_api_keys_tenant ON api_keys(tenant_id);
CREATE INDEX IF NOT EXISTS idx_rate_limit_key_ts ON rate_limit_hits(key, ts);
CREATE INDEX IF NOT EXISTS idx_rate_limit_ts ON rate_limit_hits(ts);
CREATE INDEX IF NOT EXISTS idx_events_tenant_id ON events(tenant_id, id);
CREATE INDEX IF NOT EXISTS idx_scan_jobs_status ON scan_jobs(status);
CREATE INDEX IF NOT EXISTS idx_scan_jobs_target ON scan_jobs(target);
CREATE INDEX IF NOT EXISTS idx_sessions_token ON sessions(token_hash);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_login_attempts_ip ON login_attempts(ip, attempted_at);
CREATE INDEX IF NOT EXISTS idx_webhook_replay_seen ON webhook_replay(seen_at);
"""

_ADAPTIVE_DDL = """
CREATE TABLE IF NOT EXISTS adaptive_runs (
    id TEXT PRIMARY KEY,
    target TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'CREATED',
    trigger TEXT NOT NULL DEFAULT 'MANUAL',
    previous_run_id TEXT,
    started_at TEXT,
    completed_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    provenance_json TEXT NOT NULL DEFAULT '{}',
    FOREIGN KEY (previous_run_id) REFERENCES adaptive_runs(id)
);

CREATE TABLE IF NOT EXISTS entities (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    target TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    natural_key TEXT NOT NULL,
    label TEXT NOT NULL DEFAULT '',
    attributes_json TEXT NOT NULL DEFAULT '{}',
    provenance_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (run_id) REFERENCES adaptive_runs(id) ON DELETE CASCADE,
    UNIQUE (run_id, entity_type, natural_key)
);

CREATE TABLE IF NOT EXISTS relationships (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    source_entity_id TEXT NOT NULL,
    target_entity_id TEXT NOT NULL,
    relationship_type TEXT NOT NULL,
    attributes_json TEXT NOT NULL DEFAULT '{}',
    provenance_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (run_id) REFERENCES adaptive_runs(id) ON DELETE CASCADE,
    FOREIGN KEY (source_entity_id) REFERENCES entities(id) ON DELETE CASCADE,
    FOREIGN KEY (target_entity_id) REFERENCES entities(id) ON DELETE CASCADE,
    UNIQUE (run_id, source_entity_id, relationship_type, target_entity_id)
);

CREATE TABLE IF NOT EXISTS observations (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    entity_id TEXT,
    collector TEXT NOT NULL,
    observation_type TEXT NOT NULL,
    natural_key TEXT NOT NULL,
    value_json TEXT NOT NULL DEFAULT '{}',
    confidence REAL NOT NULL DEFAULT 0.5 CHECK (confidence >= 0.0 AND confidence <= 1.0),
    provenance_json TEXT NOT NULL DEFAULT '{}',
    observed_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (run_id) REFERENCES adaptive_runs(id) ON DELETE CASCADE,
    FOREIGN KEY (entity_id) REFERENCES entities(id) ON DELETE SET NULL,
    UNIQUE (run_id, collector, observation_type, natural_key)
);

CREATE TABLE IF NOT EXISTS evidence_links (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    observation_id TEXT NOT NULL,
    entity_id TEXT,
    evidence_type TEXT NOT NULL,
    artifact_ref TEXT NOT NULL DEFAULT '',
    provenance_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    FOREIGN KEY (run_id) REFERENCES adaptive_runs(id) ON DELETE CASCADE,
    FOREIGN KEY (observation_id) REFERENCES observations(id) ON DELETE CASCADE,
    FOREIGN KEY (entity_id) REFERENCES entities(id) ON DELETE SET NULL,
    UNIQUE (run_id, observation_id, evidence_type, artifact_ref)
);

CREATE TABLE IF NOT EXISTS hypotheses (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    target TEXT NOT NULL,
    hypothesis_type TEXT NOT NULL,
    natural_key TEXT NOT NULL,
    statement TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'OPEN',
    confidence REAL NOT NULL DEFAULT 0.5 CHECK (confidence >= 0.0 AND confidence <= 1.0),
    rationale TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (run_id) REFERENCES adaptive_runs(id) ON DELETE CASCADE,
    UNIQUE (run_id, hypothesis_type, natural_key)
);

CREATE TABLE IF NOT EXISTS hypothesis_evidence (
    hypothesis_id TEXT NOT NULL,
    evidence_link_id TEXT NOT NULL,
    relationship_type TEXT NOT NULL,
    weight REAL NOT NULL DEFAULT 1.0,
    created_at TEXT NOT NULL,
    PRIMARY KEY (hypothesis_id, evidence_link_id, relationship_type),
    FOREIGN KEY (hypothesis_id) REFERENCES hypotheses(id) ON DELETE CASCADE,
    FOREIGN KEY (evidence_link_id) REFERENCES evidence_links(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS execution_policies (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    name TEXT NOT NULL,
    profile TEXT NOT NULL DEFAULT 'LOCAL_SAFE',
    allowed_collectors_json TEXT NOT NULL DEFAULT '[]',
    max_concurrency INTEGER NOT NULL DEFAULT 1 CHECK (max_concurrency >= 1),
    external_submission_allowed INTEGER NOT NULL DEFAULT 0,
    authorized_validation_allowed INTEGER NOT NULL DEFAULT 0,
    mutation_allowed INTEGER NOT NULL DEFAULT 0,
    execution_grant_id TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (run_id) REFERENCES adaptive_runs(id) ON DELETE CASCADE,
    UNIQUE (run_id, name)
);

CREATE TABLE IF NOT EXISTS planner_candidates (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    hypothesis_id TEXT,
    target_entity_id TEXT,
    candidate_key TEXT NOT NULL,
    action_type TEXT NOT NULL,
    collector_name TEXT NOT NULL,
    priority REAL NOT NULL DEFAULT 0.0,
    rationale TEXT NOT NULL DEFAULT '',
    policy_class TEXT NOT NULL DEFAULT 'LOCAL_SAFE',
    status TEXT NOT NULL DEFAULT 'CANDIDATE',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (run_id) REFERENCES adaptive_runs(id) ON DELETE CASCADE,
    FOREIGN KEY (hypothesis_id) REFERENCES hypotheses(id) ON DELETE SET NULL,
    FOREIGN KEY (target_entity_id) REFERENCES entities(id) ON DELETE SET NULL,
    UNIQUE (run_id, candidate_key)
);

CREATE TABLE IF NOT EXISTS planner_decisions (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    candidate_id TEXT NOT NULL,
    policy_id TEXT,
    decision TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    score REAL NOT NULL DEFAULT 0.0,
    decided_at TEXT NOT NULL,
    FOREIGN KEY (run_id) REFERENCES adaptive_runs(id) ON DELETE CASCADE,
    FOREIGN KEY (candidate_id) REFERENCES planner_candidates(id) ON DELETE CASCADE,
    FOREIGN KEY (policy_id) REFERENCES execution_policies(id) ON DELETE SET NULL,
    UNIQUE (run_id, candidate_id)
);

CREATE TABLE IF NOT EXISTS planner_traces (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    decision_id TEXT,
    event_type TEXT NOT NULL,
    sequence_no INTEGER NOT NULL,
    input_state_json TEXT NOT NULL DEFAULT '{}',
    output_state_json TEXT NOT NULL DEFAULT '{}',
    rationale TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    FOREIGN KEY (run_id) REFERENCES adaptive_runs(id) ON DELETE CASCADE,
    FOREIGN KEY (decision_id) REFERENCES planner_decisions(id) ON DELETE SET NULL,
    UNIQUE (run_id, sequence_no)
);

CREATE INDEX IF NOT EXISTS idx_adaptive_runs_target ON adaptive_runs(target, created_at);
CREATE INDEX IF NOT EXISTS idx_entities_run_type ON entities(run_id, entity_type);
CREATE INDEX IF NOT EXISTS idx_entities_target ON entities(target);
CREATE INDEX IF NOT EXISTS idx_relationships_run_source ON relationships(run_id, source_entity_id);
CREATE INDEX IF NOT EXISTS idx_relationships_run_target ON relationships(run_id, target_entity_id);
CREATE INDEX IF NOT EXISTS idx_observations_run_type ON observations(run_id, observation_type);
CREATE INDEX IF NOT EXISTS idx_observations_entity ON observations(entity_id);
CREATE INDEX IF NOT EXISTS idx_evidence_links_run ON evidence_links(run_id);
CREATE INDEX IF NOT EXISTS idx_evidence_links_observation ON evidence_links(observation_id);
CREATE INDEX IF NOT EXISTS idx_hypotheses_run_status ON hypotheses(run_id, status);
CREATE INDEX IF NOT EXISTS idx_hypotheses_target ON hypotheses(target);
CREATE INDEX IF NOT EXISTS idx_planner_candidates_run_status ON planner_candidates(run_id, status);
CREATE INDEX IF NOT EXISTS idx_planner_decisions_run ON planner_decisions(run_id);
CREATE TABLE IF NOT EXISTS adaptive_execution_grants (
    id TEXT PRIMARY KEY,
    target TEXT NOT NULL,
    policy_profile TEXT NOT NULL,
    mutation_allowed INTEGER NOT NULL DEFAULT 0,
    created_by TEXT NOT NULL,
    reason TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'ACTIVE',
    consumed_at TEXT,
    consumed_by TEXT,
    revoked_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_planner_traces_run_sequence ON planner_traces(run_id, sequence_no);
CREATE INDEX IF NOT EXISTS idx_adaptive_grants_target_status
    ON adaptive_execution_grants(target, status, expires_at);
"""


_CCI_V11_STATEMENTS = (
    """
    CREATE TABLE IF NOT EXISTS cci_sources (
        id TEXT PRIMARY KEY,
        natural_key TEXT NOT NULL UNIQUE,
        name TEXT NOT NULL,
        source_type TEXT NOT NULL CHECK (
            source_type IN (
                'DOCUMENTATION', 'REPOSITORY', 'STANDARD', 'RESEARCH',
                'USER_SUPPLIED', 'AUTHORIZED_ENVIRONMENT', 'OTHER'
            )
        ),
        access_class TEXT NOT NULL CHECK (
            access_class IN (
                'PUBLIC_PRIMARY', 'OPEN_SOURCE_LICENSED', 'PUBLIC_STANDARD_RESEARCH',
                'PUBLIC_SECONDARY', 'USER_SUPPLIED_LICENSED',
                'AUTHORIZED_OBSERVED_ENV', 'RESTRICTED_PROHIBITED'
            )
        ),
        canonical_reference TEXT NOT NULL UNIQUE,
        license_identifier TEXT NOT NULL DEFAULT '',
        provenance TEXT NOT NULL,
        health_state TEXT NOT NULL DEFAULT 'UNKNOWN' CHECK (
            health_state IN ('UNKNOWN', 'HEALTHY', 'DEGRADED', 'UNAVAILABLE', 'BLOCKED')
        ),
        freshness_state TEXT NOT NULL DEFAULT 'UNKNOWN' CHECK (
            freshness_state IN ('UNKNOWN', 'CURRENT', 'STALE', 'EXPIRED')
        ),
        policy_decision TEXT NOT NULL CHECK (
            policy_decision IN ('ALLOW', 'ALLOW_WITH_RESTRICTIONS', 'BLOCK')
        ),
        policy_reason TEXT NOT NULL DEFAULT '',
        last_successful_read_at TEXT,
        last_checked_at TEXT,
        fresh_until TEXT,
        notes TEXT NOT NULL DEFAULT '',
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS cci_source_revisions (
        id TEXT PRIMARY KEY,
        source_id TEXT NOT NULL,
        revision_no INTEGER NOT NULL CHECK (revision_no >= 1),
        snapshot_sha256 TEXT NOT NULL,
        snapshot_json TEXT NOT NULL,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (source_id) REFERENCES cci_sources(id) ON DELETE RESTRICT,
        UNIQUE (source_id, revision_no)
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_cci_sources_access
        ON cci_sources(access_class, created_at)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_cci_sources_health_freshness
        ON cci_sources(health_state, freshness_state, updated_at)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_cci_source_revisions_source
        ON cci_source_revisions(source_id, revision_no)
    """,
)


_CCI_V12_OVP_ROOTS = (
    ("OVP-01", "Surface OSINT & Discovery", "surface osint and discovery"),
    ("OVP-02", "DNS Hygiene & Defenses", "dns hygiene and defenses"),
    ("OVP-03", "Certificate Transparency", "certificate transparency"),
    (
        "OVP-04",
        "Credential Exposure & Stealer Ingestion",
        "credential exposure and stealer ingestion",
    ),
    ("OVP-05", "Application Surface Mapping", "application surface mapping"),
    ("OVP-06", "Authenticated App Mapping", "authenticated app mapping"),
    ("OVP-07", "Authorization Matrix Analysis", "authorization matrix analysis"),
    ("OVP-08", "BOLA / IDOR Detection", "bola idor detection"),
    ("OVP-09", "BFLA Detection", "bfla detection"),
    ("OVP-10", "Token & Session Telemetry", "token and session telemetry"),
    ("OVP-11", "Targeted DAST Validation", "targeted dast validation"),
    ("OVP-12", "Business Logic Sequencing", "business logic sequencing"),
    ("OVP-13", "Replay & Idempotency", "replay and idempotency"),
    ("OVP-14", "Limit & Boundary Enforcement", "limit and boundary enforcement"),
    (
        "OVP-15",
        "Approval & Separation of Duties",
        "approval and separation of duties",
    ),
    (
        "OVP-16",
        "Controlled Exploitability Proof",
        "controlled exploitability proof",
    ),
    ("OVP-17", "Continuous Retest & Closure", "continuous retest and closure"),
)

_CCI_V12_STATEMENTS = (
    """
    CREATE TABLE IF NOT EXISTS cci_capabilities (
        id TEXT PRIMARY KEY,
        natural_key TEXT NOT NULL UNIQUE,
        canonical_name TEXT NOT NULL,
        normalized_name TEXT NOT NULL,
        version TEXT NOT NULL,
        behavior_scope TEXT NOT NULL,
        parent_id TEXT,
        ovp_class_id TEXT NOT NULL,
        immutable_ovp_root INTEGER NOT NULL DEFAULT 0 CHECK (
            immutable_ovp_root IN (0, 1)
        ),
        description TEXT NOT NULL DEFAULT '',
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        FOREIGN KEY (parent_id) REFERENCES cci_capabilities(id) ON DELETE RESTRICT,
        UNIQUE (normalized_name)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS cci_capability_aliases (
        id TEXT PRIMARY KEY,
        capability_id TEXT NOT NULL,
        alias TEXT NOT NULL,
        normalized_alias TEXT NOT NULL UNIQUE,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (capability_id) REFERENCES cci_capabilities(id) ON DELETE RESTRICT
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_cci_capabilities_ovp_parent
        ON cci_capabilities(ovp_class_id, parent_id, canonical_name)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_cci_capabilities_root
        ON cci_capabilities(immutable_ovp_root, ovp_class_id)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_cci_capability_aliases_capability
        ON cci_capability_aliases(capability_id, normalized_alias)
    """,
)


_CCI_V13_STATEMENTS = (
    """
    CREATE TABLE IF NOT EXISTS cci_claims (
        id TEXT PRIMARY KEY,
        natural_key TEXT NOT NULL UNIQUE,
        capability_id TEXT NOT NULL,
        statement TEXT NOT NULL,
        normalized_statement TEXT NOT NULL,
        classification TEXT NOT NULL CHECK (
            classification IN (
                'OBSERVED_FACT', 'DOCUMENTATION_CLAIM', 'MARKETING_CLAIM',
                'INFERRED_BEHAVIOR', 'REPRODUCED_BEHAVIOR', 'CONTRADICTED',
                'UNKNOWN_UNVERIFIED'
            )
        ),
        confidence REAL NOT NULL CHECK (confidence >= 0.0 AND confidence <= 1.0),
        confidence_band TEXT NOT NULL CHECK (
            confidence_band IN ('LOW', 'MODERATE', 'HIGH', 'VERY_HIGH')
        ),
        freshness_state TEXT NOT NULL CHECK (
            freshness_state IN ('UNKNOWN', 'CURRENT', 'STALE', 'EXPIRED')
        ),
        contradiction_state TEXT NOT NULL DEFAULT 'NONE' CHECK (
            contradiction_state IN ('NONE', 'OPEN', 'RESOLVED')
        ),
        supersedes_claim_id TEXT,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        FOREIGN KEY (capability_id) REFERENCES cci_capabilities(id) ON DELETE RESTRICT,
        FOREIGN KEY (supersedes_claim_id) REFERENCES cci_claims(id) ON DELETE RESTRICT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS cci_evidence (
        id TEXT PRIMARY KEY,
        natural_key TEXT NOT NULL UNIQUE,
        claim_id TEXT NOT NULL,
        source_id TEXT NOT NULL,
        capability_id TEXT NOT NULL,
        relationship_type TEXT NOT NULL DEFAULT 'SUPPORTS' CHECK (
            relationship_type = 'SUPPORTS'
        ),
        content_sha256 TEXT NOT NULL,
        provenance_sha256 TEXT NOT NULL,
        source_reference TEXT NOT NULL,
        source_access_class TEXT NOT NULL,
        source_type TEXT NOT NULL,
        license_identifier TEXT NOT NULL DEFAULT '',
        source_provenance TEXT NOT NULL,
        extraction_method TEXT NOT NULL CHECK (
            extraction_method IN (
                'MANUAL_IMPORT', 'STRUCTURED_IMPORT',
                'AUTHORIZED_OBSERVATION', 'REPRODUCED_FIXTURE'
            )
        ),
        content_format TEXT NOT NULL CHECK (
            content_format IN ('TEXT', 'JSON')
        ),
        safe_excerpt TEXT NOT NULL,
        redaction_count INTEGER NOT NULL DEFAULT 0 CHECK (redaction_count >= 0),
        sensitivity TEXT NOT NULL CHECK (
            sensitivity IN ('PUBLIC', 'REDACTED')
        ),
        confidence REAL NOT NULL CHECK (confidence >= 0.0 AND confidence <= 1.0),
        confidence_band TEXT NOT NULL CHECK (
            confidence_band IN ('LOW', 'MODERATE', 'HIGH', 'VERY_HIGH')
        ),
        freshness_state TEXT NOT NULL CHECK (
            freshness_state IN ('UNKNOWN', 'CURRENT', 'STALE', 'EXPIRED')
        ),
        effective_at TEXT,
        captured_at TEXT NOT NULL,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (claim_id) REFERENCES cci_claims(id) ON DELETE RESTRICT,
        FOREIGN KEY (source_id) REFERENCES cci_sources(id) ON DELETE RESTRICT,
        FOREIGN KEY (capability_id) REFERENCES cci_capabilities(id) ON DELETE RESTRICT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS cci_contradictions (
        id TEXT PRIMARY KEY,
        claim_id TEXT NOT NULL,
        contradicting_claim_id TEXT NOT NULL,
        evidence_id TEXT NOT NULL,
        state TEXT NOT NULL DEFAULT 'OPEN' CHECK (
            state IN ('OPEN', 'RESOLVED')
        ),
        rationale TEXT NOT NULL,
        resolution_rationale TEXT NOT NULL DEFAULT '',
        resolved_by_evidence_id TEXT,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        resolved_by TEXT,
        resolved_at TEXT,
        FOREIGN KEY (claim_id) REFERENCES cci_claims(id) ON DELETE RESTRICT,
        FOREIGN KEY (contradicting_claim_id) REFERENCES cci_claims(id) ON DELETE RESTRICT,
        FOREIGN KEY (evidence_id) REFERENCES cci_evidence(id) ON DELETE RESTRICT,
        FOREIGN KEY (resolved_by_evidence_id) REFERENCES cci_evidence(id) ON DELETE RESTRICT,
        UNIQUE (claim_id, contradicting_claim_id)
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_cci_claims_capability
        ON cci_claims(capability_id, classification, freshness_state)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_cci_evidence_claim
        ON cci_evidence(claim_id, captured_at)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_cci_evidence_source_capability
        ON cci_evidence(source_id, capability_id, captured_at)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_cci_contradictions_claim_state
        ON cci_contradictions(claim_id, state, created_at)
    """,
)


_CCI_V14_STATEMENTS = (
    """
    CREATE TABLE IF NOT EXISTS cci_mappings (
        id TEXT PRIMARY KEY,
        natural_key TEXT NOT NULL UNIQUE,
        reference_capability_id TEXT NOT NULL,
        reference_ovp_class_id TEXT NOT NULL,
        breachsignal_capability_ids_json TEXT NOT NULL,
        breachsignal_ovp_class_ids_json TEXT NOT NULL,
        verdict TEXT NOT NULL CHECK (
            verdict IN (
                'PARITY', 'PARTIAL', 'GAP', 'SUPERIOR',
                'NOT_APPLICABLE', 'UNVERIFIED'
            )
        ),
        confidence REAL NOT NULL CHECK (confidence >= 0.0 AND confidence <= 1.0),
        confidence_band TEXT NOT NULL CHECK (
            confidence_band IN ('LOW', 'MODERATE', 'HIGH', 'VERY_HIGH')
        ),
        freshness_state TEXT NOT NULL CHECK (
            freshness_state IN ('UNKNOWN', 'CURRENT', 'STALE', 'EXPIRED')
        ),
        material_contradiction_open INTEGER NOT NULL DEFAULT 0 CHECK (
            material_contradiction_open IN (0, 1)
        ),
        supporting_evidence_ids_json TEXT NOT NULL DEFAULT '[]',
        contradicting_evidence_ids_json TEXT NOT NULL DEFAULT '[]',
        benchmark_ids_json TEXT NOT NULL DEFAULT '[]',
        dimensions_json TEXT NOT NULL,
        dimension_explanation TEXT NOT NULL,
        enrichment_plan_json TEXT NOT NULL DEFAULT '[]',
        supersedes_mapping_id TEXT,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (reference_capability_id)
            REFERENCES cci_capabilities(id) ON DELETE RESTRICT,
        FOREIGN KEY (supersedes_mapping_id)
            REFERENCES cci_mappings(id) ON DELETE RESTRICT
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_cci_mappings_reference_verdict
        ON cci_mappings(reference_capability_id, verdict, created_at)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_cci_mappings_verdict_freshness
        ON cci_mappings(verdict, freshness_state, created_at)
    """,
    """
    CREATE UNIQUE INDEX IF NOT EXISTS idx_cci_mappings_supersedes_unique
        ON cci_mappings(supersedes_mapping_id)
        WHERE supersedes_mapping_id IS NOT NULL
    """,
)


_CCI_V15_STATEMENTS = (
    """
    CREATE TABLE IF NOT EXISTS cci_benchmark_definitions (
        id TEXT PRIMARY KEY,
        natural_key TEXT NOT NULL UNIQUE,
        name TEXT NOT NULL,
        reference_capability_id TEXT NOT NULL,
        breachsignal_capability_id TEXT NOT NULL,
        dimension TEXT NOT NULL CHECK (
            dimension IN (
                'TRIGGER','INPUTS','STATE_MEMORY','DECISION_LOGIC',
                'EXECUTION_MECHANISM','EVIDENCE_OUTPUT','SAFETY_GOVERNANCE',
                'STOP_CONDITION','RETEST_BEHAVIOR','OPERATOR_VISIBILITY',
                'PERFORMANCE_RESOURCES'
            )
        ),
        direction TEXT NOT NULL CHECK (
            direction IN ('HIGHER_IS_BETTER','LOWER_IS_BETTER')
        ),
        tolerance REAL NOT NULL CHECK (tolerance >= 0.0),
        expected_outcome TEXT NOT NULL CHECK (
            expected_outcome IN (
                'REFERENCE_SUPERIOR','EQUIVALENT','BREACHSIGNAL_SUPERIOR'
            )
        ),
        fixture_id TEXT NOT NULL,
        fixture_version INTEGER NOT NULL CHECK (fixture_version >= 1),
        fixture_sha256 TEXT NOT NULL,
        fixture_json TEXT NOT NULL,
        sample_count INTEGER NOT NULL CHECK (sample_count >= 1),
        unit TEXT NOT NULL DEFAULT '',
        config_sha256 TEXT NOT NULL,
        scope_note TEXT NOT NULL,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (reference_capability_id)
            REFERENCES cci_capabilities(id) ON DELETE RESTRICT,
        FOREIGN KEY (breachsignal_capability_id)
            REFERENCES cci_capabilities(id) ON DELETE RESTRICT,
        UNIQUE (
            fixture_id, fixture_version, reference_capability_id,
            breachsignal_capability_id, dimension
        )
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS cci_benchmark_runs (
        id TEXT PRIMARY KEY,
        benchmark_id TEXT NOT NULL,
        idempotency_key TEXT NOT NULL,
        status TEXT NOT NULL CHECK (
            status IN ('COMPLETED','EXPECTATION_MISMATCH')
        ),
        config_sha256 TEXT NOT NULL,
        result_sha256 TEXT NOT NULL,
        reproduced_against_run_id TEXT,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        completed_at TEXT NOT NULL,
        FOREIGN KEY (benchmark_id)
            REFERENCES cci_benchmark_definitions(id) ON DELETE RESTRICT,
        FOREIGN KEY (reproduced_against_run_id)
            REFERENCES cci_benchmark_runs(id) ON DELETE RESTRICT,
        UNIQUE (benchmark_id, idempotency_key)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS cci_benchmark_results (
        run_id TEXT PRIMARY KEY,
        benchmark_id TEXT NOT NULL,
        outcome TEXT NOT NULL CHECK (
            outcome IN (
                'REFERENCE_SUPERIOR','EQUIVALENT','BREACHSIGNAL_SUPERIOR'
            )
        ),
        reference_value REAL NOT NULL,
        breachsignal_value REAL NOT NULL,
        delta REAL NOT NULL,
        tolerance REAL NOT NULL CHECK (tolerance >= 0.0),
        expected_outcome TEXT NOT NULL,
        expected_outcome_match INTEGER NOT NULL CHECK (
            expected_outcome_match IN (0,1)
        ),
        result_json TEXT NOT NULL,
        result_sha256 TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (run_id)
            REFERENCES cci_benchmark_runs(id) ON DELETE RESTRICT,
        FOREIGN KEY (benchmark_id)
            REFERENCES cci_benchmark_definitions(id) ON DELETE RESTRICT
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_cci_bench_def_capability
        ON cci_benchmark_definitions(
            reference_capability_id, breachsignal_capability_id, dimension
        )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_cci_bench_runs_definition
        ON cci_benchmark_runs(benchmark_id, created_at)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_cci_bench_results_outcome
        ON cci_benchmark_results(outcome, expected_outcome_match, created_at)
    """,
)


_CCI_V16_STATEMENTS = (
    """
    CREATE TABLE IF NOT EXISTS cci_scores (
        id TEXT PRIMARY KEY,
        natural_key TEXT NOT NULL UNIQUE,
        mapping_id TEXT NOT NULL,
        subject_key TEXT NOT NULL,
        profile_version TEXT NOT NULL,
        score_state TEXT NOT NULL CHECK (
            score_state IN (
                'COMPLETE','PARTIAL','BLOCKED_UNVERIFIED','NOT_APPLICABLE'
            )
        ),
        aggregate_score REAL CHECK (
            aggregate_score IS NULL
            OR (aggregate_score >= 0.0 AND aggregate_score <= 100.0)
        ),
        coverage_ratio REAL NOT NULL CHECK (
            coverage_ratio >= 0.0 AND coverage_ratio <= 1.0
        ),
        critical_blockers_json TEXT NOT NULL DEFAULT '[]',
        dimensions_json TEXT NOT NULL,
        score_explanation TEXT NOT NULL,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (mapping_id)
            REFERENCES cci_mappings(id) ON DELETE RESTRICT,
        UNIQUE (mapping_id, profile_version)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS cci_snapshots (
        id TEXT PRIMARY KEY,
        score_id TEXT NOT NULL UNIQUE,
        subject_key TEXT NOT NULL,
        sequence_no INTEGER NOT NULL CHECK (sequence_no >= 1),
        previous_snapshot_id TEXT,
        regression_state TEXT NOT NULL CHECK (
            regression_state IN (
                'BASELINE','UNCHANGED','IMPROVED','REGRESSED',
                'MIXED','INCOMPARABLE'
            )
        ),
        changed_dimensions_json TEXT NOT NULL DEFAULT '[]',
        aggregate_score REAL CHECK (
            aggregate_score IS NULL
            OR (aggregate_score >= 0.0 AND aggregate_score <= 100.0)
        ),
        coverage_ratio REAL NOT NULL CHECK (
            coverage_ratio >= 0.0 AND coverage_ratio <= 1.0
        ),
        score_state TEXT NOT NULL CHECK (
            score_state IN (
                'COMPLETE','PARTIAL','BLOCKED_UNVERIFIED','NOT_APPLICABLE'
            )
        ),
        created_at TEXT NOT NULL,
        FOREIGN KEY (score_id)
            REFERENCES cci_scores(id) ON DELETE RESTRICT,
        FOREIGN KEY (previous_snapshot_id)
            REFERENCES cci_snapshots(id) ON DELETE RESTRICT,
        UNIQUE (subject_key, sequence_no)
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_cci_scores_subject
        ON cci_scores(subject_key, created_at)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_cci_scores_state
        ON cci_scores(score_state, created_at)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_cci_snapshots_subject_sequence
        ON cci_snapshots(subject_key, sequence_no)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_cci_snapshots_regression
        ON cci_snapshots(regression_state, created_at)
    """,
)


_CCI_V17_STATEMENTS = (
    """
    CREATE TABLE IF NOT EXISTS cci_material_deltas (
        id TEXT PRIMARY KEY,
        natural_key TEXT NOT NULL UNIQUE,
        delta_type TEXT NOT NULL CHECK (
            delta_type IN (
                'SOURCE_HEALTH','SOURCE_FRESHNESS','EVIDENCE_FRESHNESS',
                'MAPPING_CHANGE','SCORE_CHANGE','SATURATION'
            )
        ),
        material INTEGER NOT NULL CHECK (material IN (0,1)),
        source_id TEXT,
        evidence_id TEXT,
        mapping_id TEXT,
        score_id TEXT,
        snapshot_id TEXT,
        before_state_json TEXT NOT NULL DEFAULT '{}',
        after_state_json TEXT NOT NULL DEFAULT '{}',
        reason TEXT NOT NULL,
        revalidation_rule_id TEXT,
        revalidation_due_at TEXT,
        saturation_state TEXT NOT NULL CHECK (
            saturation_state IN ('ACTIVE','SATURATED')
        ),
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (source_id)
            REFERENCES cci_sources(id) ON DELETE RESTRICT,
        FOREIGN KEY (evidence_id)
            REFERENCES cci_evidence(id) ON DELETE RESTRICT,
        FOREIGN KEY (mapping_id)
            REFERENCES cci_mappings(id) ON DELETE RESTRICT,
        FOREIGN KEY (score_id)
            REFERENCES cci_scores(id) ON DELETE RESTRICT,
        FOREIGN KEY (snapshot_id)
            REFERENCES cci_snapshots(id) ON DELETE RESTRICT
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_cci_delta_material_created
        ON cci_material_deltas(material, created_at)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_cci_delta_type_created
        ON cci_material_deltas(delta_type, created_at)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_cci_delta_revalidation
        ON cci_material_deltas(revalidation_due_at, delta_type)
    """,
)


_CCI_V18_STATEMENTS = (
    """
    CREATE TABLE IF NOT EXISTS cci_roadmap_candidates (
        id TEXT PRIMARY KEY,
        natural_key TEXT NOT NULL UNIQUE,
        subject_key TEXT NOT NULL,
        reference_capability_id TEXT NOT NULL,
        breachsignal_capability_ids_json TEXT NOT NULL,
        mapping_id TEXT NOT NULL,
        score_id TEXT,
        material_delta_ids_json TEXT NOT NULL DEFAULT '[]',
        evidence_ids_json TEXT NOT NULL DEFAULT '[]',
        benchmark_run_ids_json TEXT NOT NULL DEFAULT '[]',
        verdict TEXT NOT NULL CHECK (verdict IN ('GAP','PARTIAL')),
        impact_score REAL NOT NULL CHECK (impact_score >= 0.0 AND impact_score <= 100.0),
        confidence REAL NOT NULL CHECK (confidence >= 0.0 AND confidence <= 1.0),
        confidence_band TEXT NOT NULL CHECK (
            confidence_band IN ('LOW','MODERATE','HIGH','VERY_HIGH')
        ),
        reproducibility_state TEXT NOT NULL CHECK (
            reproducibility_state IN (
                'REPRODUCED_BENCHMARK','REPRODUCED_EVIDENCE',
                'SINGLE_RUN','NOT_TESTED'
            )
        ),
        estimated_cost_score REAL NOT NULL CHECK (
            estimated_cost_score >= 0.0 AND estimated_cost_score <= 100.0
        ),
        risk_score REAL NOT NULL CHECK (risk_score >= 0.0 AND risk_score <= 100.0),
        priority_score REAL NOT NULL CHECK (
            priority_score >= 0.0 AND priority_score <= 100.0
        ),
        policy_state TEXT NOT NULL CHECK (policy_state IN ('PASS','BLOCKED')),
        policy_reasons_json TEXT NOT NULL DEFAULT '[]',
        planner_rule_id TEXT NOT NULL,
        planner_trace_json TEXT NOT NULL,
        status TEXT NOT NULL CHECK (
            status IN (
                'PENDING_REVIEW','POLICY_BLOCKED','APPROVED_FOR_ROADMAP',
                'REJECTED','DEFERRED','CLOSED_STALE'
            )
        ),
        implementation_authorized INTEGER NOT NULL DEFAULT 0 CHECK (
            implementation_authorized = 0
        ),
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        FOREIGN KEY (reference_capability_id)
            REFERENCES cci_capabilities(id) ON DELETE RESTRICT,
        FOREIGN KEY (mapping_id)
            REFERENCES cci_mappings(id) ON DELETE RESTRICT,
        FOREIGN KEY (score_id)
            REFERENCES cci_scores(id) ON DELETE RESTRICT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS cci_candidate_decisions (
        id TEXT PRIMARY KEY,
        candidate_id TEXT NOT NULL,
        sequence_no INTEGER NOT NULL CHECK (sequence_no >= 1),
        decision TEXT NOT NULL CHECK (
            decision IN ('APPROVE_ROADMAP','REJECT','DEFER','CLOSE_STALE')
        ),
        resulting_status TEXT NOT NULL CHECK (
            resulting_status IN (
                'PENDING_REVIEW','POLICY_BLOCKED','APPROVED_FOR_ROADMAP',
                'REJECTED','DEFERRED','CLOSED_STALE'
            )
        ),
        rationale TEXT NOT NULL,
        implementation_authorized INTEGER NOT NULL DEFAULT 0 CHECK (
            implementation_authorized = 0
        ),
        decided_by TEXT NOT NULL,
        decided_at TEXT NOT NULL,
        FOREIGN KEY (candidate_id)
            REFERENCES cci_roadmap_candidates(id) ON DELETE RESTRICT,
        UNIQUE (candidate_id, sequence_no)
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_cci_roadmap_status_priority
        ON cci_roadmap_candidates(status, priority_score DESC, created_at)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_cci_roadmap_subject
        ON cci_roadmap_candidates(subject_key, created_at)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_cci_candidate_decisions_candidate
        ON cci_candidate_decisions(candidate_id, sequence_no)
    """,
)


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _parse_json(value: str | None, default: Any) -> Any:
    if not value:
        return default
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default


_SENSITIVE_DLQ_KEYS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-breachsignal-signature",
    "x-breachsignal-timestamp",
    "x-breachsignal-nonce",
    "secret",
    "token",
    "password",
}


def _redact_dlq_value(value: Any) -> tuple[Any, int]:
    """Recursively redact credentials and replayable signatures from DLQ data."""
    if isinstance(value, dict):
        redacted: dict[str, Any] = {}
        count = 0
        for key, item in value.items():
            if str(key).strip().lower() in _SENSITIVE_DLQ_KEYS:
                redacted[key] = "[REDACTED]"
                count += 1
            else:
                redacted[key], nested = _redact_dlq_value(item)
                count += nested
        return redacted, count
    if isinstance(value, list):
        items = []
        count = 0
        for item in value:
            clean, nested = _redact_dlq_value(item)
            items.append(clean)
            count += nested
        return items, count
    return value, 0


class Database:
    def __init__(self, path: Path | str, audit_log_path: Path | str | None = None):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.audit_log_path = (
            Path(audit_log_path) if audit_log_path else self.path.parent / "audit.jsonl"
        )
        self.audit_log_path.parent.mkdir(parents=True, exist_ok=True)
        self._audit_lock = threading.Lock()
        self._rate_limit_calls = 0

    # ------------------------------------------------------------------
    # Connection / transaction helpers
    # ------------------------------------------------------------------
    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            self.path,
            timeout=10.0,
            isolation_level=None,  # explicit transaction control
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=5000")
        return conn

    @contextmanager
    def _write(self) -> Iterator[sqlite3.Connection]:
        """Open one write transaction, retrying only lock acquisition.

        The context manager must yield exactly once. Errors raised by the
        transaction body are rolled back and propagated; they are never
        retried by yielding a second time.
        """
        conn: sqlite3.Connection | None = None
        last_error: sqlite3.OperationalError | None = None
        for attempt in range(4):
            candidate = self._connect()
            try:
                candidate.execute("BEGIN IMMEDIATE")
                conn = candidate
                break
            except sqlite3.OperationalError as exc:
                candidate.close()
                last_error = exc
                if "locked" in str(exc).lower() and attempt < 3:
                    time.sleep(0.05 * (2**attempt))
                    continue
                raise

        if conn is None:
            if last_error is not None:
                raise last_error
            raise RuntimeError("Unable to open SQLite write transaction")

        try:
            yield conn
            conn.execute("COMMIT")
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    @contextmanager
    def _read(self) -> Iterator[sqlite3.Connection]:
        conn = self._connect()
        try:
            yield conn
        finally:
            conn.close()

    # ------------------------------------------------------------------
    # Schema
    # ------------------------------------------------------------------
    def init(self) -> None:
        conn = self._connect()
        try:
            conn.executescript(_DDL)
            self._migrate(conn)
            conn.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
        finally:
            conn.close()

    @staticmethod
    def _columns(conn: sqlite3.Connection, table: str) -> set[str]:
        return {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}

    def _migrate(self, conn: sqlite3.Connection) -> None:
        """Version-aware additive migrations for older databases.

        ``PRAGMA user_version`` is the migration cursor. Migrations remain
        additive for this single-node deployment; destructive changes require
        an explicit backup and are never applied automatically.
        """
        current = int(conn.execute("PRAGMA user_version").fetchone()[0] or 0)
        if current > SCHEMA_VERSION:
            raise RuntimeError(
                f"Database schema version {current} is newer than this build "
                f"({SCHEMA_VERSION}); upgrade the application instead of downgrading."
            )
        additions = {
            "assets": {
                "data_origin": "TEXT DEFAULT 'LIVE'",
                "verification_token": "TEXT",
                "verification_status": "TEXT NOT NULL DEFAULT 'UNVERIFIED'",
                "verification_method": "TEXT NOT NULL DEFAULT ''",
                "verified_at": "TEXT",
            },
            "threats": {"data_origin": "TEXT DEFAULT 'LIVE'"},
            "stealers": {"data_origin": "TEXT DEFAULT 'LIVE'"},
            "iab_listings": {"data_origin": "TEXT DEFAULT 'LIVE'"},
            "audit_logs": {"prev_hash": "TEXT", "entry_hash": "TEXT"},
            "dlq_tasks": {
                "updated_at": "TEXT",
                "last_status_code": "INTEGER",
                "next_retry_at": "TEXT",
            },
            "api_keys": {"expires_at": "TEXT", "rotated_from": "TEXT"},
        }
        for table, columns in additions.items():
            existing = self._columns(conn, table)
            for column, ddl in columns.items():
                if column not in existing:
                    conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")
                    logger.info("migrated column %s.%s", table, column)
        # New tables introduced in schema version 7 (scan_jobs, admin_users,
        # sessions, login_attempts). These are additive and safe to create.
        new_tables = {
            "scan_jobs": """
                CREATE TABLE IF NOT EXISTS scan_jobs (
                    id TEXT PRIMARY KEY,
                    target TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'QUEUED',
                    created_at TEXT NOT NULL,
                    started_at TEXT,
                    finished_at TEXT,
                    result_id TEXT,
                    error TEXT,
                    request_id TEXT,
                    data_origin TEXT NOT NULL DEFAULT 'LIVE'
                )
            """,
            "admin_users": """
                CREATE TABLE IF NOT EXISTS admin_users (
                    id TEXT PRIMARY KEY,
                    username TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    active INTEGER NOT NULL DEFAULT 1
                )
            """,
            "sessions": """
                CREATE TABLE IF NOT EXISTS sessions (
                    id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    token_hash TEXT UNIQUE NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    last_seen_at TEXT,
                    active INTEGER NOT NULL DEFAULT 1,
                    FOREIGN KEY (user_id) REFERENCES admin_users(id)
                )
            """,
            "login_attempts": """
                CREATE TABLE IF NOT EXISTS login_attempts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL,
                    ip TEXT NOT NULL,
                    success INTEGER NOT NULL DEFAULT 0,
                    attempted_at TEXT NOT NULL
                )
            """,
        }
        for table, ddl in new_tables.items():
            existing = self._columns(conn, table)
            if not existing:
                conn.execute(ddl)
                logger.info("created table %s", table)

        # Adaptive Intelligence schema (v9). Create adaptive tables first, then
        # add v9 columns for existing v8 databases. Fresh databases receive the
        # columns from the canonical DDL and never ALTER a missing table.
        conn.executescript(_ADAPTIVE_DDL)
        adaptive_additions = {
            "execution_policies": {
                "authorized_validation_allowed": "INTEGER NOT NULL DEFAULT 0",
                "mutation_allowed": "INTEGER NOT NULL DEFAULT 0",
                "execution_grant_id": "TEXT",
            },
        }
        for table, columns in adaptive_additions.items():
            existing = self._columns(conn, table)
            for column, ddl in columns.items():
                if column not in existing:
                    conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")
                    logger.info("migrated adaptive column %s.%s", table, column)

        if current < 11:
            conn.execute("BEGIN IMMEDIATE")
            try:
                for statement in _CCI_V11_STATEMENTS:
                    conn.execute(statement)
                conn.execute("PRAGMA user_version=11")
                conn.execute("COMMIT")
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            logger.info("database schema migrated from %s to 11 (CCI source registry)", current)
            current = 11

        if current < 12:
            conn.execute("BEGIN IMMEDIATE")
            try:
                for statement in _CCI_V12_STATEMENTS:
                    conn.execute(statement)
                now = _utc_now()
                for root_id, canonical_name, normalized_name in _CCI_V12_OVP_ROOTS:
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO cci_capabilities (
                            id, natural_key, canonical_name, normalized_name,
                            version, behavior_scope, parent_id, ovp_class_id,
                            immutable_ovp_root, description, created_by,
                            created_at, updated_at
                        ) VALUES (?, ?, ?, ?, '1.0', ?, NULL, ?, 1, ?, ?, ?, ?)
                        """,
                        (
                            root_id,
                            f"ovp-root:{root_id}",
                            canonical_name,
                            normalized_name,
                            canonical_name,
                            root_id,
                            (
                                "Frozen closed OVP capability class; "
                                "CCI ontology mapping root only."
                            ),
                            "system:cci-phase2-seed",
                            now,
                            now,
                        ),
                    )
                for root_id, canonical_name, normalized_name in _CCI_V12_OVP_ROOTS:
                    row = conn.execute(
                        """
                        SELECT id, canonical_name, normalized_name, ovp_class_id,
                               immutable_ovp_root, parent_id
                        FROM cci_capabilities WHERE id = ?
                        """,
                        (root_id,),
                    ).fetchone()
                    if (
                        row is None
                        or str(row["canonical_name"]) != canonical_name
                        or str(row["normalized_name"]) != normalized_name
                        or str(row["ovp_class_id"]) != root_id
                        or int(row["immutable_ovp_root"]) != 1
                        or row["parent_id"] is not None
                    ):
                        raise RuntimeError(
                            f"CCI OVP root identity collision for {root_id}"
                        )
                conn.execute("PRAGMA user_version=12")
                conn.execute("COMMIT")
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            logger.info(
                "database schema migrated from %s to 12 (CCI capability ontology)",
                current,
            )
            current = 12

        if current < 13:
            conn.execute("BEGIN IMMEDIATE")
            try:
                for statement in _CCI_V13_STATEMENTS:
                    conn.execute(statement)
                conn.execute("PRAGMA user_version=13")
                conn.execute("COMMIT")
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            logger.info(
                "database schema migrated from %s to 13 (CCI evidence model)",
                current,
            )
            current = 13

        if current < 14:
            conn.execute("BEGIN IMMEDIATE")
            try:
                for statement in _CCI_V14_STATEMENTS:
                    conn.execute(statement)
                conn.execute("PRAGMA user_version=14")
                conn.execute("COMMIT")
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            logger.info(
                "database schema migrated from %s to 14 (CCI capability mapping)",
                current,
            )
            current = 14

        if current < 15:
            conn.execute("BEGIN IMMEDIATE")
            try:
                for statement in _CCI_V15_STATEMENTS:
                    conn.execute(statement)
                conn.execute("PRAGMA user_version=15")
                conn.execute("COMMIT")
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            logger.info(
                "database schema migrated from %s to 15 (CCI benchmark registry)",
                current,
            )
            current = 15

        if current < 16:
            conn.execute("BEGIN IMMEDIATE")
            try:
                for statement in _CCI_V16_STATEMENTS:
                    conn.execute(statement)
                conn.execute("PRAGMA user_version=16")
                conn.execute("COMMIT")
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            logger.info(
                "database schema migrated from %s to 16 (CCI comparative scoring)",
                current,
            )
            current = 16

        if current < 17:
            conn.execute("BEGIN IMMEDIATE")
            try:
                for statement in _CCI_V17_STATEMENTS:
                    conn.execute(statement)
                conn.execute("PRAGMA user_version=17")
                conn.execute("COMMIT")
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            logger.info(
                "database schema migrated from %s to 17 (CCI freshness and material delta)",
                current,
            )
            current = 17


        if current < 18:
            conn.execute("BEGIN IMMEDIATE")
            try:
                for statement in _CCI_V18_STATEMENTS:
                    conn.execute(statement)
                conn.execute("PRAGMA user_version=18")
                conn.execute("COMMIT")
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            logger.info(
                "database schema migrated from %s to 18 (CCI roadmap candidates)",
                current,
            )
            current = 18

        if current < SCHEMA_VERSION:
            conn.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
            logger.info("database schema migrated from %s to %s", current, SCHEMA_VERSION)
        conn.commit()

    def healthcheck(self) -> bool:
        try:
            with self._read() as conn:
                conn.execute("SELECT 1").fetchone()
            return True
        except sqlite3.Error:
            return False

    # ------------------------------------------------------------------
    # API keys, shared rate limits and cross-process events
    # ------------------------------------------------------------------
    @staticmethod
    def hash_api_key(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    def sync_bootstrap_key(self, token: str) -> None:
        """Create the environment bootstrap key once.

        The key is never reactivated and its role is never forced on every
        boot. An administrator can therefore revoke a leaked environment key
        permanently; restarting the process will not resurrect it. Rotating the
        environment variable intentionally creates a new bootstrap key.
        """
        key_hash = self.hash_api_key(token)
        now = _utc_now()
        with self._write() as conn:
            row = conn.execute("SELECT id FROM api_keys WHERE key_hash = ?", (key_hash,)).fetchone()
            if row:
                return
            # Only the previous environment bootstrap key is retired when the
            # operator deliberately rotates the environment variable.
            conn.execute(
                "UPDATE api_keys SET active = 0 WHERE source = 'env' AND key_hash <> ?",
                (key_hash,),
            )
            conn.execute(
                "INSERT INTO api_keys "
                "(id, key_hash, label, role, tenant_id, active, source, created_at) "
                "VALUES (?, ?, ?, 'admin', 'default', 1, 'env', ?)",
                (f"key-{uuid.uuid4().hex[:12]}", key_hash, "environment", now),
            )

    def create_api_key(
        self,
        token: str,
        label: str,
        role: str,
        tenant_id: str,
        expires_at: str | None = None,
        source: str = "api",
        rotated_from: str | None = None,
    ) -> dict[str, Any]:
        key_id = f"key-{uuid.uuid4().hex[:12]}"
        now = _utc_now()
        with self._write() as conn:
            conn.execute(
                "INSERT INTO api_keys "
                "(id, key_hash, label, role, tenant_id, active, source, created_at, "
                "expires_at, rotated_from) "
                "VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?)",
                (
                    key_id,
                    self.hash_api_key(token),
                    label,
                    role,
                    tenant_id,
                    source,
                    now,
                    expires_at,
                    rotated_from,
                ),
            )
        return {
            "id": key_id,
            "label": label,
            "role": role,
            "tenant_id": tenant_id,
            "active": True,
            "source": source,
            "created_at": now,
            "last_used_at": None,
            "expires_at": expires_at,
            "rotated_from": rotated_from,
        }

    def authenticate_api_key(self, token: str) -> dict[str, Any] | None:
        if not token:
            return None
        now = datetime.now(UTC)
        with self._read() as conn:
            row = conn.execute(
                "SELECT id, label, role, tenant_id, expires_at FROM api_keys "
                "WHERE key_hash = ? AND active = 1",
                (self.hash_api_key(token),),
            ).fetchone()
        if not row:
            return None
        expires_at = row["expires_at"]
        if expires_at:
            try:
                expiry = datetime.fromisoformat(str(expires_at).replace("Z", "+00:00"))
            except ValueError:
                logger.warning("API key %s has an invalid expiry; rejecting it", row["id"])
                return None
            if expiry.tzinfo is None:
                expiry = expiry.replace(tzinfo=UTC)
            if expiry <= now:
                return None
        # Touch last_used_at at most once per minute to avoid a write on every
        # single API request while still providing key-lifecycle evidence.
        cutoff = now.timestamp() - 60
        with self._write() as conn:
            conn.execute(
                "UPDATE api_keys SET last_used_at = ? WHERE id = ? AND "
                "(last_used_at IS NULL OR last_used_at < ?)",
                (now.isoformat(), row["id"], datetime.fromtimestamp(cutoff, UTC).isoformat()),
            )
        return dict(row)

    def list_api_keys(self) -> list[dict[str, Any]]:
        with self._read() as conn:
            rows = conn.execute(
                "SELECT id, label, role, tenant_id, active, source, created_at, "
                "last_used_at, expires_at, rotated_from "
                "FROM api_keys ORDER BY created_at DESC"
            ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["active"] = bool(item["active"])
            result.append(item)
        return result

    def revoke_api_key(self, key_id: str) -> bool:
        with self._write() as conn:
            cursor = conn.execute(
                "UPDATE api_keys SET active = 0 WHERE id = ? AND active = 1",
                (key_id,),
            )
            return cursor.rowcount > 0

    def get_api_key(self, key_id: str) -> dict[str, Any] | None:
        with self._read() as conn:
            row = conn.execute(
                "SELECT id, label, role, tenant_id, active, source, created_at, "
                "last_used_at, expires_at, rotated_from FROM api_keys WHERE id = ?",
                (key_id,),
            ).fetchone()
        if not row:
            return None
        item = dict(row)
        item["active"] = bool(item["active"])
        return item

    def rotate_api_key(self, key_id: str, new_token: str) -> dict[str, Any] | None:
        with self._read() as conn:
            row = conn.execute(
                "SELECT * FROM api_keys WHERE id = ? AND active = 1", (key_id,)
            ).fetchone()
        if not row:
            return None
        created = self.create_api_key(
            new_token,
            str(row["label"]),
            str(row["role"]),
            str(row["tenant_id"]),
            expires_at=row["expires_at"],
            source=str(row["source"]),
            rotated_from=key_id,
        )
        self.revoke_api_key(key_id)
        return created

    def register_webhook_nonce(self, nonce: str, seen_at: str, window_seconds: int) -> bool:
        """Record a webhook nonce and return False when it was already used."""
        cutoff = (datetime.now(UTC) - timedelta(seconds=window_seconds)).isoformat()
        with self._write() as conn:
            conn.execute("DELETE FROM webhook_replay WHERE seen_at < ?", (cutoff,))
            try:
                conn.execute(
                    "INSERT INTO webhook_replay (nonce, seen_at) VALUES (?, ?)",
                    (nonce, seen_at),
                )
            except sqlite3.IntegrityError:
                return False
        return True

    def consume_rate_limit(
        self, key: str, limit: int, window_seconds: float = 60.0
    ) -> tuple[bool, int]:
        """Sliding-window limiter shared by every process using this database."""
        now = time.time()
        cutoff = now - window_seconds
        with self._write() as conn:
            conn.execute("DELETE FROM rate_limit_hits WHERE key = ? AND ts < ?", (key, cutoff))
            row = conn.execute(
                "SELECT COUNT(*) AS c, MIN(ts) AS oldest FROM rate_limit_hits WHERE key = ?",
                (key,),
            ).fetchone()
            count = int(row["c"] or 0)
            if count >= limit:
                oldest = float(row["oldest"] or now)
                retry_after = max(1, int(window_seconds - (now - oldest)) + 1)
                return False, retry_after
            conn.execute("INSERT INTO rate_limit_hits (key, ts) VALUES (?, ?)", (key, now))
            self._rate_limit_calls += 1
            if self._rate_limit_calls % 500 == 0:
                conn.execute("DELETE FROM rate_limit_hits WHERE ts < ?", (cutoff,))
            return True, 0

    def publish_event(self, payload: dict[str, Any], tenant_id: str = "default") -> int:
        encoded = json.dumps(payload, ensure_ascii=False)
        with self._write() as conn:
            cursor = conn.execute(
                "INSERT INTO events (tenant_id, created_at, payload_json) VALUES (?, ?, ?)",
                (tenant_id, _utc_now(), encoded),
            )
            event_id = int(cursor.lastrowid or 0)
            conn.execute(
                "DELETE FROM events WHERE tenant_id = ? AND id NOT IN "
                "(SELECT id FROM events WHERE tenant_id = ? ORDER BY id DESC LIMIT 2000)",
                (tenant_id, tenant_id),
            )
            return event_id

    def latest_event_id(self, tenant_id: str = "default") -> int:
        with self._read() as conn:
            row = conn.execute(
                "SELECT COALESCE(MAX(id), 0) AS event_id FROM events WHERE tenant_id = ?",
                (tenant_id,),
            ).fetchone()
        return int(row["event_id"] or 0)

    def fetch_events(
        self, tenant_id: str = "default", after_id: int = 0, limit: int = 100
    ) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 500))
        with self._read() as conn:
            rows = conn.execute(
                "SELECT id, payload_json FROM events "
                "WHERE tenant_id = ? AND id > ? ORDER BY id ASC LIMIT ?",
                (tenant_id, int(after_id), limit),
            ).fetchall()
        events = []
        for row in rows:
            payload = _parse_json(row["payload_json"], {})
            if isinstance(payload, dict):
                events.append({"_event_id": int(row["id"]), **payload})
        return events

    # ------------------------------------------------------------------
    # Adaptive Intelligence persistence foundation (schema v9)
    # ------------------------------------------------------------------

    def create_adaptive_execution_grant(
        self,
        *,
        target: str,
        policy_profile: str,
        mutation_allowed: bool,
        created_by: str,
        reason: str,
        ttl_minutes: int = 30,
    ) -> dict[str, Any]:
        grant_id = f"grant-{uuid.uuid4().hex[:16]}"
        now_dt = datetime.now(UTC)
        now = now_dt.isoformat()
        expires_at = (
            now_dt + timedelta(minutes=max(1, min(int(ttl_minutes), 1440)))
        ).isoformat()
        with self._write() as conn:
            conn.execute(
                """
                INSERT INTO adaptive_execution_grants (
                    id, target, policy_profile, mutation_allowed, created_by,
                    reason, created_at, expires_at, status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE')
                """,
                (
                    grant_id,
                    target.lower(),
                    policy_profile,
                    1 if mutation_allowed else 0,
                    created_by,
                    reason,
                    now,
                    expires_at,
                ),
            )
            row = conn.execute(
                "SELECT * FROM adaptive_execution_grants WHERE id = ?",
                (grant_id,),
            ).fetchone()
        return dict(row) if row else {}

    def get_adaptive_execution_grant(self, grant_id: str) -> dict[str, Any] | None:
        with self._read() as conn:
            row = conn.execute(
                "SELECT * FROM adaptive_execution_grants WHERE id = ?",
                (grant_id,),
            ).fetchone()
        return dict(row) if row else None

    @staticmethod
    def _validate_execution_grant_row(
        row: sqlite3.Row | dict[str, Any] | None,
        *,
        target: str,
        policy_profile: str,
    ) -> dict[str, Any]:
        if not row:
            raise ValueError("Execution grant not found")
        grant = dict(row)
        if str(grant.get("status")) != "ACTIVE":
            raise ValueError("Execution grant is not active")
        if str(grant.get("target", "")).lower() != target.lower():
            raise ValueError("Execution grant target does not match scan target")
        if str(grant.get("policy_profile", "")) != policy_profile:
            raise ValueError(
                "Execution grant policy profile does not match requested profile"
            )
        try:
            expiry = datetime.fromisoformat(
                str(grant.get("expires_at", "")).replace("Z", "+00:00")
            )
        except ValueError as exc:
            raise ValueError("Execution grant has invalid expiry") from exc
        if expiry <= datetime.now(UTC):
            raise ValueError("Execution grant has expired")
        return grant

    def validate_adaptive_execution_grant(
        self,
        grant_id: str,
        *,
        target: str,
        policy_profile: str,
    ) -> dict[str, Any]:
        with self._read() as conn:
            row = conn.execute(
                "SELECT * FROM adaptive_execution_grants WHERE id = ?",
                (grant_id,),
            ).fetchone()
        return self._validate_execution_grant_row(
            row, target=target, policy_profile=policy_profile
        )

    def consume_adaptive_execution_grant(
        self,
        grant_id: str,
        *,
        target: str,
        policy_profile: str,
        consumed_by: str,
    ) -> dict[str, Any]:
        with self._write() as conn:
            row = conn.execute(
                "SELECT * FROM adaptive_execution_grants WHERE id = ?",
                (grant_id,),
            ).fetchone()
            self._validate_execution_grant_row(
                row, target=target, policy_profile=policy_profile
            )
            now = _utc_now()
            cursor = conn.execute(
                """
                UPDATE adaptive_execution_grants
                SET status = 'CONSUMED', consumed_at = ?, consumed_by = ?
                WHERE id = ? AND status = 'ACTIVE'
                """,
                (now, consumed_by, grant_id),
            )
            if cursor.rowcount != 1:
                raise ValueError("Execution grant could not be consumed atomically")
            updated = conn.execute(
                "SELECT * FROM adaptive_execution_grants WHERE id = ?",
                (grant_id,),
            ).fetchone()
        return dict(updated) if updated else {}

    def upsert_adaptive_run(self, run: dict[str, Any]) -> dict[str, Any]:
        now = _utc_now()
        created_at = str(run.get("created_at") or now)
        updated_at = str(run.get("updated_at") or now)
        with self._write() as conn:
            conn.execute(
                """
                INSERT INTO adaptive_runs (
                    id, target, status, trigger, previous_run_id, started_at,
                    completed_at, created_at, updated_at, provenance_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    target = excluded.target,
                    status = excluded.status,
                    trigger = excluded.trigger,
                    previous_run_id = excluded.previous_run_id,
                    started_at = excluded.started_at,
                    completed_at = excluded.completed_at,
                    updated_at = excluded.updated_at,
                    provenance_json = excluded.provenance_json
                """,
                (
                    run["id"],
                    run["target"],
                    run.get("status", "CREATED"),
                    run.get("trigger", "MANUAL"),
                    run.get("previous_run_id"),
                    run.get("started_at"),
                    run.get("completed_at"),
                    created_at,
                    updated_at,
                    json.dumps(run.get("provenance", {}), ensure_ascii=False, sort_keys=True),
                ),
            )
            row = conn.execute(
                "SELECT * FROM adaptive_runs WHERE id = ?", (run["id"],)
            ).fetchone()
        return dict(row) if row else {}

    def upsert_adaptive_entity(self, entity: dict[str, Any]) -> dict[str, Any]:
        now = _utc_now()
        created_at = str(entity.get("created_at") or now)
        updated_at = str(entity.get("updated_at") or now)
        with self._write() as conn:
            conn.execute(
                """
                INSERT INTO entities (
                    id, run_id, target, entity_type, natural_key, label,
                    attributes_json, provenance_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(run_id, entity_type, natural_key) DO UPDATE SET
                    label = excluded.label,
                    attributes_json = excluded.attributes_json,
                    provenance_json = excluded.provenance_json,
                    updated_at = excluded.updated_at
                """,
                (
                    entity["id"],
                    entity["run_id"],
                    entity["target"],
                    entity["entity_type"],
                    entity["natural_key"],
                    entity.get("label", ""),
                    json.dumps(entity.get("attributes", {}), ensure_ascii=False, sort_keys=True),
                    json.dumps(entity.get("provenance", {}), ensure_ascii=False, sort_keys=True),
                    created_at,
                    updated_at,
                ),
            )
            row = conn.execute(
                "SELECT * FROM entities WHERE run_id = ? AND entity_type = ? AND natural_key = ?",
                (entity["run_id"], entity["entity_type"], entity["natural_key"]),
            ).fetchone()
        return dict(row) if row else {}

    def upsert_adaptive_observation(self, observation: dict[str, Any]) -> dict[str, Any]:
        now = _utc_now()
        observed_at = str(observation.get("observed_at") or now)
        created_at = str(observation.get("created_at") or now)
        updated_at = str(observation.get("updated_at") or now)
        with self._write() as conn:
            conn.execute(
                """
                INSERT INTO observations (
                    id, run_id, entity_id, collector, observation_type, natural_key,
                    value_json, confidence, provenance_json, observed_at, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(run_id, collector, observation_type, natural_key) DO UPDATE SET
                    entity_id = excluded.entity_id,
                    value_json = excluded.value_json,
                    confidence = excluded.confidence,
                    provenance_json = excluded.provenance_json,
                    observed_at = excluded.observed_at,
                    updated_at = excluded.updated_at
                """,
                (
                    observation["id"],
                    observation["run_id"],
                    observation.get("entity_id"),
                    observation["collector"],
                    observation["observation_type"],
                    observation["natural_key"],
                    json.dumps(observation.get("value", {}), ensure_ascii=False, sort_keys=True),
                    float(observation.get("confidence", 0.5)),
                    json.dumps(
                        observation.get("provenance", {}), ensure_ascii=False, sort_keys=True
                    ),
                    observed_at,
                    created_at,
                    updated_at,
                ),
            )
            row = conn.execute(
                """
                SELECT * FROM observations
                WHERE run_id = ? AND collector = ? AND observation_type = ? AND natural_key = ?
                """,
                (
                    observation["run_id"],
                    observation["collector"],
                    observation["observation_type"],
                    observation["natural_key"],
                ),
            ).fetchone()
        return dict(row) if row else {}

    def persist_adaptive_evidence(self, bundle: dict[str, Any]) -> None:
        run = bundle["run"]
        entities = list(bundle.get("entities", []))
        relationships = list(bundle.get("relationships", []))
        observations = list(bundle.get("observations", []))
        evidence_links = list(bundle.get("evidence_links", []))

        with self._write() as conn:
            conn.execute(
                """
                INSERT INTO adaptive_runs (
                    id, target, status, trigger, previous_run_id, started_at,
                    completed_at, created_at, updated_at, provenance_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    target = excluded.target,
                    status = excluded.status,
                    trigger = excluded.trigger,
                    previous_run_id = excluded.previous_run_id,
                    started_at = excluded.started_at,
                    completed_at = excluded.completed_at,
                    updated_at = excluded.updated_at,
                    provenance_json = excluded.provenance_json
                """,
                (
                    run["id"],
                    run["target"],
                    run.get("status", "COMPLETED"),
                    run.get("trigger", "SCAN"),
                    run.get("previous_run_id"),
                    run.get("started_at"),
                    run.get("completed_at"),
                    run.get("created_at", _utc_now()),
                    run.get("updated_at", _utc_now()),
                    json.dumps(run.get("provenance", {}), ensure_ascii=False, sort_keys=True),
                ),
            )

            for entity in entities:
                conn.execute(
                    """
                    INSERT INTO entities (
                        id, run_id, target, entity_type, natural_key, label,
                        attributes_json, provenance_json, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(run_id, entity_type, natural_key) DO UPDATE SET
                        label = excluded.label,
                        attributes_json = excluded.attributes_json,
                        provenance_json = excluded.provenance_json,
                        updated_at = excluded.updated_at
                    """,
                    (
                        entity["id"],
                        entity["run_id"],
                        entity["target"],
                        entity["entity_type"],
                        entity["natural_key"],
                        entity.get("label", ""),
                        json.dumps(
                            entity.get("attributes", {}),
                            ensure_ascii=False,
                            sort_keys=True,
                        ),
                        json.dumps(
                            entity.get("provenance", {}),
                            ensure_ascii=False,
                            sort_keys=True,
                        ),
                        entity.get("created_at", _utc_now()),
                        entity.get("updated_at", _utc_now()),
                    ),
                )

            for relationship in relationships:
                conn.execute(
                    """
                    INSERT INTO relationships (
                        id, run_id, source_entity_id, target_entity_id,
                        relationship_type, attributes_json, provenance_json,
                        created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(
                        run_id, source_entity_id, relationship_type, target_entity_id
                    ) DO UPDATE SET
                        attributes_json = excluded.attributes_json,
                        provenance_json = excluded.provenance_json,
                        updated_at = excluded.updated_at
                    """,
                    (
                        relationship["id"],
                        relationship["run_id"],
                        relationship["source_entity_id"],
                        relationship["target_entity_id"],
                        relationship["relationship_type"],
                        json.dumps(
                            relationship.get("attributes", {}),
                            ensure_ascii=False,
                            sort_keys=True,
                        ),
                        json.dumps(
                            relationship.get("provenance", {}),
                            ensure_ascii=False,
                            sort_keys=True,
                        ),
                        relationship.get("created_at", _utc_now()),
                        relationship.get("updated_at", _utc_now()),
                    ),
                )

            for observation in observations:
                conn.execute(
                    """
                    INSERT INTO observations (
                        id, run_id, entity_id, collector, observation_type,
                        natural_key, value_json, confidence, provenance_json,
                        observed_at, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(
                        run_id, collector, observation_type, natural_key
                    ) DO UPDATE SET
                        entity_id = excluded.entity_id,
                        value_json = excluded.value_json,
                        confidence = excluded.confidence,
                        provenance_json = excluded.provenance_json,
                        observed_at = excluded.observed_at,
                        updated_at = excluded.updated_at
                    """,
                    (
                        observation["id"],
                        observation["run_id"],
                        observation.get("entity_id"),
                        observation["collector"],
                        observation["observation_type"],
                        observation["natural_key"],
                        json.dumps(
                            observation.get("value", {}),
                            ensure_ascii=False,
                            sort_keys=True,
                        ),
                        float(observation.get("confidence", 0.5)),
                        json.dumps(
                            observation.get("provenance", {}),
                            ensure_ascii=False,
                            sort_keys=True,
                        ),
                        observation.get("observed_at", _utc_now()),
                        observation.get("created_at", _utc_now()),
                        observation.get("updated_at", _utc_now()),
                    ),
                )

            for evidence in evidence_links:
                conn.execute(
                    """
                    INSERT INTO evidence_links (
                        id, run_id, observation_id, entity_id, evidence_type,
                        artifact_ref, provenance_json, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(
                        run_id, observation_id, evidence_type, artifact_ref
                    ) DO UPDATE SET
                        entity_id = excluded.entity_id,
                        provenance_json = excluded.provenance_json
                    """,
                    (
                        evidence["id"],
                        evidence["run_id"],
                        evidence["observation_id"],
                        evidence.get("entity_id"),
                        evidence["evidence_type"],
                        evidence.get("artifact_ref", ""),
                        json.dumps(
                            evidence.get("provenance", {}),
                            ensure_ascii=False,
                            sort_keys=True,
                        ),
                        evidence.get("created_at", _utc_now()),
                    ),
                )

    def list_adaptive_runs(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        target: str | None = None,
        status: str | None = None,
    ) -> tuple[list[dict[str, Any]], int]:
        limit = max(1, min(int(limit), 200))
        offset = max(0, int(offset))
        where = ["1=1"]
        params: list[Any] = []
        if target:
            where.append("LOWER(target) = LOWER(?)")
            params.append(target)
        if status:
            where.append("UPPER(status) = UPPER(?)")
            params.append(status)
        clause = " AND ".join(where)
        with self._read() as conn:
            total = int(
                conn.execute(
                    f"SELECT COUNT(*) AS c FROM adaptive_runs WHERE {clause}",  # nosec B608 -- static predicates; values parameterized
                    params,
                ).fetchone()["c"]
            )
            rows = conn.execute(
                f"""
                SELECT * FROM adaptive_runs
                WHERE {clause}
                ORDER BY created_at DESC, id DESC
                LIMIT ? OFFSET ?
                """,  # nosec B608 -- static predicates; values parameterized
                [*params, limit, offset],
            ).fetchall()
        return [dict(row) for row in rows], total

    def get_adaptive_run(self, run_id: str) -> dict[str, Any] | None:
        with self._read() as conn:
            row = conn.execute(
                "SELECT * FROM adaptive_runs WHERE id = ?",
                (run_id,),
            ).fetchone()
        return dict(row) if row else None

    def get_adaptive_entity(self, entity_id: str) -> dict[str, Any] | None:
        with self._read() as conn:
            row = conn.execute(
                "SELECT * FROM entities WHERE id = ?",
                (entity_id,),
            ).fetchone()
        return dict(row) if row else None

    def adaptive_observations_page(
        self, run_id: str, *, limit: int = 50, offset: int = 0
    ) -> tuple[list[dict[str, Any]], int]:
        limit = max(1, min(int(limit), 200))
        offset = max(0, int(offset))
        with self._read() as conn:
            total = int(
                conn.execute(
                    "SELECT COUNT(*) AS c FROM observations WHERE run_id = ?",
                    (run_id,),
                ).fetchone()["c"]
            )
            rows = conn.execute(
                """
                SELECT * FROM observations
                WHERE run_id = ?
                ORDER BY collector, observation_type, natural_key, id
                LIMIT ? OFFSET ?
                """,
                (run_id, limit, offset),
            ).fetchall()
        return [dict(row) for row in rows], total

    def adaptive_hypotheses_page(
        self, run_id: str, *, limit: int = 50, offset: int = 0
    ) -> tuple[list[dict[str, Any]], int]:
        limit = max(1, min(int(limit), 200))
        offset = max(0, int(offset))
        with self._read() as conn:
            total = int(
                conn.execute(
                    "SELECT COUNT(*) AS c FROM hypotheses WHERE run_id = ?",
                    (run_id,),
                ).fetchone()["c"]
            )
            rows = conn.execute(
                """
                SELECT
                    h.*,
                    (
                        SELECT COUNT(*) FROM hypothesis_evidence he
                        WHERE he.hypothesis_id = h.id
                          AND he.relationship_type IN ('SUPPORTS', 'CONFIRMS')
                    ) AS supporting_evidence_count,
                    (
                        SELECT COUNT(*) FROM hypothesis_evidence he
                        WHERE he.hypothesis_id = h.id
                          AND he.relationship_type IN ('CONTRADICTS', 'REJECTS')
                    ) AS contradicting_evidence_count,
                    (
                        SELECT COUNT(*) FROM hypothesis_evidence he
                        WHERE he.hypothesis_id = h.id
                          AND he.relationship_type = 'WEAKENS'
                    ) AS weakening_evidence_count
                FROM hypotheses h
                WHERE h.run_id = ?
                ORDER BY h.hypothesis_type, h.natural_key, h.id
                LIMIT ? OFFSET ?
                """,
                (run_id, limit, offset),
            ).fetchall()
        return [dict(row) for row in rows], total

    def adaptive_decisions_page(
        self, run_id: str, *, limit: int = 50, offset: int = 0
    ) -> tuple[list[dict[str, Any]], int]:
        limit = max(1, min(int(limit), 200))
        offset = max(0, int(offset))
        with self._read() as conn:
            total = int(
                conn.execute(
                    "SELECT COUNT(*) AS c FROM planner_decisions WHERE run_id = ?",
                    (run_id,),
                ).fetchone()["c"]
            )
            rows = conn.execute(
                """
                SELECT
                    d.id,
                    d.run_id,
                    d.decision,
                    d.reason,
                    d.score,
                    d.decided_at,
                    c.id AS candidate_id,
                    c.candidate_key,
                    c.action_type,
                    c.collector_name,
                    c.priority,
                    c.rationale AS candidate_rationale,
                    c.policy_class,
                    c.status AS candidate_status,
                    c.hypothesis_id,
                    c.target_entity_id,
                    p.name AS policy_name,
                    p.profile AS policy_profile,
                    p.external_submission_allowed,
                    p.authorized_validation_allowed,
                    p.mutation_allowed,
                    p.execution_grant_id,
                    t.input_state_json,
                    t.output_state_json,
                    t.rationale AS trace_rationale
                FROM planner_decisions d
                JOIN planner_candidates c ON c.id = d.candidate_id
                LEFT JOIN execution_policies p ON p.id = d.policy_id
                LEFT JOIN planner_traces t
                  ON t.decision_id = d.id
                 AND t.event_type = 'PLANNER_DECISION'
                WHERE d.run_id = ?
                ORDER BY d.score DESC, c.candidate_key, d.id
                LIMIT ? OFFSET ?
                """,
                (run_id, limit, offset),
            ).fetchall()
        return [dict(row) for row in rows], total

    def latest_adaptive_run(self, target: str) -> dict[str, Any] | None:
        with self._read() as conn:
            row = conn.execute(
                """
                SELECT * FROM adaptive_runs
                WHERE LOWER(target) = LOWER(?)
                ORDER BY created_at DESC, id DESC
                LIMIT 1
                """,
                (target,),
            ).fetchone()
        return dict(row) if row else None

    def adaptive_entities_for_target(
        self, target: str, run_id: str | None = None
    ) -> list[dict[str, Any]]:
        with self._read() as conn:
            if run_id:
                rows = conn.execute(
                    """
                    SELECT * FROM entities
                    WHERE LOWER(target) = LOWER(?) AND run_id = ?
                    ORDER BY entity_type, natural_key
                    """,
                    (target, run_id),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM entities
                    WHERE LOWER(target) = LOWER(?)
                    ORDER BY created_at DESC, entity_type, natural_key
                    """,
                    (target,),
                ).fetchall()
        return [dict(row) for row in rows]

    def adaptive_relationships_for_entity(self, entity_id: str) -> list[dict[str, Any]]:
        with self._read() as conn:
            rows = conn.execute(
                """
                SELECT r.*,
                       source.entity_type AS source_type,
                       source.natural_key AS source_key,
                       target.entity_type AS target_type,
                       target.natural_key AS target_key
                FROM relationships r
                JOIN entities source ON source.id = r.source_entity_id
                JOIN entities target ON target.id = r.target_entity_id
                WHERE r.source_entity_id = ? OR r.target_entity_id = ?
                ORDER BY r.relationship_type, r.id
                """,
                (entity_id, entity_id),
            ).fetchall()
        return [dict(row) for row in rows]

    def adaptive_observations_for_run(self, run_id: str) -> list[dict[str, Any]]:
        with self._read() as conn:
            rows = conn.execute(
                """
                SELECT * FROM observations
                WHERE run_id = ?
                ORDER BY collector, observation_type, natural_key
                """,
                (run_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def adaptive_evidence_for_reference(self, reference: str) -> list[dict[str, Any]]:
        with self._read() as conn:
            rows = conn.execute(
                """
                SELECT DISTINCT el.*
                FROM evidence_links el
                LEFT JOIN hypothesis_evidence he
                  ON he.evidence_link_id = el.id
                WHERE el.artifact_ref = ? OR he.hypothesis_id = ?
                ORDER BY el.created_at, el.id
                """,
                (reference, reference),
            ).fetchall()
        return [dict(row) for row in rows]

    def adaptive_graph_snapshot(self, run_id: str) -> dict[str, Any]:
        with self._read() as conn:
            run_row = conn.execute(
                "SELECT * FROM adaptive_runs WHERE id = ?",
                (run_id,),
            ).fetchone()
            entities = [
                dict(row)
                for row in conn.execute(
                    """
                    SELECT * FROM entities
                    WHERE run_id = ?
                    ORDER BY entity_type, natural_key
                    """,
                    (run_id,),
                ).fetchall()
            ]
            relationships = [
                dict(row)
                for row in conn.execute(
                    """
                    SELECT r.*,
                           source.entity_type AS source_type,
                           source.natural_key AS source_key,
                           target.entity_type AS target_type,
                           target.natural_key AS target_key
                    FROM relationships r
                    JOIN entities source ON source.id = r.source_entity_id
                    JOIN entities target ON target.id = r.target_entity_id
                    WHERE r.run_id = ?
                    ORDER BY r.relationship_type, r.id
                    """,
                    (run_id,),
                ).fetchall()
            ]
            observations = [
                dict(row)
                for row in conn.execute(
                    """
                    SELECT * FROM observations
                    WHERE run_id = ?
                    ORDER BY collector, observation_type, natural_key
                    """,
                    (run_id,),
                ).fetchall()
            ]
        return {
            "run": dict(run_row) if run_row else None,
            "entities": entities,
            "relationships": relationships,
            "observations": observations,
        }

    def adaptive_evidence_for_run(self, run_id: str) -> list[dict[str, Any]]:
        with self._read() as conn:
            rows = conn.execute(
                """
                SELECT
                    el.id,
                    el.run_id,
                    el.observation_id,
                    el.entity_id,
                    el.evidence_type,
                    el.artifact_ref,
                    el.provenance_json AS evidence_provenance_json,
                    el.created_at,
                    o.collector,
                    o.observation_type,
                    o.natural_key AS observation_natural_key,
                    o.value_json AS observation_value_json,
                    o.provenance_json AS observation_provenance_json,
                    e.entity_type,
                    e.natural_key AS entity_natural_key
                FROM evidence_links el
                JOIN observations o ON o.id = el.observation_id
                LEFT JOIN entities e ON e.id = el.entity_id
                WHERE el.run_id = ?
                ORDER BY o.collector, o.observation_type, o.natural_key, el.id
                """,
                (run_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def create_hypothesis_record(self, hypothesis: dict[str, Any]) -> dict[str, Any]:
        now = str(hypothesis.get("updated_at") or _utc_now())
        created_at = str(hypothesis.get("created_at") or now)
        with self._write() as conn:
            conn.execute(
                """
                INSERT INTO hypotheses (
                    id, run_id, target, hypothesis_type, natural_key,
                    statement, status, confidence, rationale,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(run_id, hypothesis_type, natural_key) DO UPDATE SET
                    statement = excluded.statement,
                    updated_at = excluded.updated_at
                """,
                (
                    hypothesis["id"],
                    hypothesis["run_id"],
                    hypothesis["target"],
                    hypothesis["hypothesis_type"],
                    hypothesis["natural_key"],
                    hypothesis["statement"],
                    hypothesis.get("status", "OPEN"),
                    float(hypothesis.get("confidence", 0.5)),
                    hypothesis.get("rationale", ""),
                    created_at,
                    now,
                ),
            )
            row = conn.execute(
                """
                SELECT * FROM hypotheses
                WHERE run_id = ? AND hypothesis_type = ? AND natural_key = ?
                """,
                (
                    hypothesis["run_id"],
                    hypothesis["hypothesis_type"],
                    hypothesis["natural_key"],
                ),
            ).fetchone()
        return dict(row) if row else {}

    def get_hypothesis(self, hypothesis_id: str) -> dict[str, Any] | None:
        with self._read() as conn:
            row = conn.execute(
                "SELECT * FROM hypotheses WHERE id = ?",
                (hypothesis_id,),
            ).fetchone()
        return dict(row) if row else None

    def add_hypothesis_evidence(
        self,
        hypothesis_id: str,
        evidence_link_id: str,
        relationship_type: str,
        weight: float,
    ) -> bool:
        with self._write() as conn:
            hypothesis = conn.execute(
                "SELECT run_id FROM hypotheses WHERE id = ?",
                (hypothesis_id,),
            ).fetchone()
            if not hypothesis:
                raise ValueError("Unknown hypothesis")
            evidence = conn.execute(
                "SELECT run_id FROM evidence_links WHERE id = ?",
                (evidence_link_id,),
            ).fetchone()
            if not evidence:
                raise ValueError("Unknown evidence link")
            if str(hypothesis["run_id"]) != str(evidence["run_id"]):
                raise ValueError("Hypothesis and evidence must belong to the same adaptive run")

            cursor = conn.execute(
                """
                INSERT OR IGNORE INTO hypothesis_evidence (
                    hypothesis_id, evidence_link_id, relationship_type, weight, created_at
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    hypothesis_id,
                    evidence_link_id,
                    relationship_type,
                    float(weight),
                    _utc_now(),
                ),
            )
        return bool(cursor.rowcount)

    def update_hypothesis_state(
        self,
        hypothesis_id: str,
        *,
        status: str,
        confidence: float,
        rationale: str,
    ) -> dict[str, Any]:
        with self._write() as conn:
            cursor = conn.execute(
                """
                UPDATE hypotheses
                SET status = ?, confidence = ?, rationale = ?, updated_at = ?
                WHERE id = ?
                """,
                (status, float(confidence), rationale, _utc_now(), hypothesis_id),
            )
            if cursor.rowcount != 1:
                raise ValueError("Unknown hypothesis")
            row = conn.execute(
                "SELECT * FROM hypotheses WHERE id = ?",
                (hypothesis_id,),
            ).fetchone()
        return dict(row) if row else {}

    def hypothesis_evidence_rows(self, hypothesis_id: str) -> list[dict[str, Any]]:
        with self._read() as conn:
            rows = conn.execute(
                """
                SELECT
                    he.hypothesis_id,
                    he.evidence_link_id,
                    he.relationship_type,
                    he.weight,
                    he.created_at,
                    el.evidence_type,
                    el.artifact_ref,
                    el.provenance_json AS evidence_provenance_json,
                    o.collector,
                    o.observation_type,
                    o.natural_key AS observation_natural_key,
                    o.value_json AS observation_value_json,
                    o.provenance_json AS observation_provenance_json
                FROM hypothesis_evidence he
                JOIN evidence_links el ON el.id = he.evidence_link_id
                JOIN observations o ON o.id = el.observation_id
                WHERE he.hypothesis_id = ?
                ORDER BY he.created_at, he.evidence_link_id, he.relationship_type
                """,
                (hypothesis_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def list_hypotheses_for_run(self, run_id: str) -> list[dict[str, Any]]:
        with self._read() as conn:
            rows = conn.execute(
                """
                SELECT
                    h.*,
                    (
                        SELECT COUNT(*)
                        FROM hypothesis_evidence he
                        WHERE he.hypothesis_id = h.id
                          AND he.relationship_type IN ('SUPPORTS', 'CONFIRMS')
                    ) AS supporting_evidence_count,
                    (
                        SELECT COUNT(*)
                        FROM hypothesis_evidence he
                        WHERE he.hypothesis_id = h.id
                          AND he.relationship_type IN ('CONTRADICTS', 'REJECTS')
                    ) AS contradicting_evidence_count,
                    (
                        SELECT COUNT(*)
                        FROM hypothesis_evidence he
                        WHERE he.hypothesis_id = h.id
                          AND he.relationship_type = 'WEAKENS'
                    ) AS weakening_evidence_count
                FROM hypotheses h
                WHERE h.run_id = ?
                ORDER BY h.hypothesis_type, h.natural_key, h.id
                """,
                (run_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def persist_planner_plan(self, plan: dict[str, Any]) -> None:
        policy = plan["policy"]
        candidates = list(plan.get("candidates", []))
        decisions = list(plan.get("decisions", []))
        traces = list(plan.get("traces", []))

        with self._write() as conn:
            conn.execute(
                """
                INSERT INTO execution_policies (
                    id, run_id, name, profile, allowed_collectors_json,
                    max_concurrency, external_submission_allowed,
                    authorized_validation_allowed, mutation_allowed,
                    execution_grant_id, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(run_id, name) DO UPDATE SET
                    profile = excluded.profile,
                    allowed_collectors_json = excluded.allowed_collectors_json,
                    max_concurrency = excluded.max_concurrency,
                    external_submission_allowed = excluded.external_submission_allowed,
                    authorized_validation_allowed = excluded.authorized_validation_allowed,
                    mutation_allowed = excluded.mutation_allowed,
                    execution_grant_id = excluded.execution_grant_id,
                    updated_at = excluded.updated_at
                """,
                (
                    policy["id"],
                    policy["run_id"],
                    policy["name"],
                    policy.get("profile", "LOCAL_SAFE"),
                    json.dumps(
                        policy.get("allowed_collectors", []),
                        ensure_ascii=False,
                        sort_keys=True,
                    ),
                    int(policy.get("max_concurrency", 1)),
                    1 if policy.get("external_submission_allowed", False) else 0,
                    1 if policy.get("authorized_validation_allowed", False) else 0,
                    1 if policy.get("mutation_allowed", False) else 0,
                    policy.get("execution_grant_id"),
                    policy.get("created_at", _utc_now()),
                    policy.get("updated_at", _utc_now()),
                ),
            )

            for candidate in candidates:
                conn.execute(
                    """
                    INSERT INTO planner_candidates (
                        id, run_id, hypothesis_id, target_entity_id, candidate_key,
                        action_type, collector_name, priority, rationale,
                        policy_class, status, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(run_id, candidate_key) DO UPDATE SET
                        hypothesis_id = excluded.hypothesis_id,
                        target_entity_id = excluded.target_entity_id,
                        action_type = excluded.action_type,
                        collector_name = excluded.collector_name,
                        priority = excluded.priority,
                        rationale = excluded.rationale,
                        policy_class = excluded.policy_class,
                        status = excluded.status,
                        updated_at = excluded.updated_at
                    """,
                    (
                        candidate["id"],
                        candidate["run_id"],
                        candidate.get("hypothesis_id"),
                        candidate.get("target_entity_id"),
                        candidate["candidate_key"],
                        candidate["action_type"],
                        candidate["collector_name"],
                        float(candidate["priority"]),
                        candidate.get("rationale", ""),
                        candidate.get("policy_class", "LOCAL_SAFE"),
                        candidate.get("status", "CANDIDATE"),
                        candidate.get("created_at", _utc_now()),
                        candidate.get("updated_at", _utc_now()),
                    ),
                )

            for decision in decisions:
                conn.execute(
                    """
                    INSERT INTO planner_decisions (
                        id, run_id, candidate_id, policy_id, decision,
                        reason, score, decided_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(run_id, candidate_id) DO UPDATE SET
                        policy_id = excluded.policy_id,
                        decision = excluded.decision,
                        reason = excluded.reason,
                        score = excluded.score,
                        decided_at = excluded.decided_at
                    """,
                    (
                        decision["id"],
                        decision["run_id"],
                        decision["candidate_id"],
                        decision.get("policy_id"),
                        decision["decision"],
                        decision.get("reason", ""),
                        float(decision.get("score", 0.0)),
                        decision.get("decided_at", _utc_now()),
                    ),
                )

            decision_by_candidate = {
                str(row["candidate_id"]): str(row["decision"])
                for row in decisions
            }
            for candidate in candidates:
                decision = decision_by_candidate.get(str(candidate["id"]))
                if decision:
                    conn.execute(
                        """
                        UPDATE planner_candidates
                        SET status = ?, updated_at = ?
                        WHERE id = ?
                        """,
                        (decision, _utc_now(), candidate["id"]),
                    )

            for trace in traces:
                conn.execute(
                    """
                    INSERT INTO planner_traces (
                        id, run_id, decision_id, event_type, sequence_no,
                        input_state_json, output_state_json, rationale, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(run_id, sequence_no) DO UPDATE SET
                        decision_id = excluded.decision_id,
                        event_type = excluded.event_type,
                        input_state_json = excluded.input_state_json,
                        output_state_json = excluded.output_state_json,
                        rationale = excluded.rationale
                    """,
                    (
                        trace["id"],
                        trace["run_id"],
                        trace.get("decision_id"),
                        trace["event_type"],
                        int(trace["sequence_no"]),
                        json.dumps(
                            trace.get("input_state", {}),
                            ensure_ascii=False,
                            sort_keys=True,
                        ),
                        json.dumps(
                            trace.get("output_state", {}),
                            ensure_ascii=False,
                            sort_keys=True,
                        ),
                        trace.get("rationale", ""),
                        trace.get("created_at", _utc_now()),
                    ),
                )

    def update_adaptive_run_state(
        self,
        run_id: str,
        *,
        status: str,
        provenance_update: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Persist adaptive-loop state without replacing evidence."""
        now = _utc_now()
        terminal = status in {"COMPLETED", "FAILED", "SATURATED"}
        with self._write() as conn:
            row = conn.execute(
                "SELECT * FROM adaptive_runs WHERE id = ?",
                (run_id,),
            ).fetchone()
            if not row:
                raise ValueError("Unknown adaptive run")
            provenance = _parse_json(row["provenance_json"], {})
            if not isinstance(provenance, dict):
                provenance = {}
            provenance.update(provenance_update or {})
            conn.execute(
                """
                UPDATE adaptive_runs
                SET status = ?,
                    started_at = CASE
                        WHEN ? = 'RUNNING' THEN COALESCE(started_at, ?)
                        ELSE started_at
                    END,
                    completed_at = ?,
                    updated_at = ?,
                    provenance_json = ?
                WHERE id = ?
                """,
                (
                    status,
                    status,
                    now,
                    now if terminal else None,
                    now,
                    json.dumps(provenance, ensure_ascii=False, sort_keys=True),
                    run_id,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM adaptive_runs WHERE id = ?",
                (run_id,),
            ).fetchone()
        return dict(updated) if updated else {}

    def record_planner_execution(
        self,
        *,
        run_id: str,
        decision_id: str,
        candidate_id: str,
        trace_id: str,
        candidate_status: str,
        input_state: dict[str, Any],
        output_state: dict[str, Any],
        rationale: str,
    ) -> None:
        """Append an execution trace and update the candidate lifecycle."""
        with self._write() as conn:
            decision = conn.execute(
                """
                SELECT 1 FROM planner_decisions
                WHERE id = ? AND run_id = ? AND candidate_id = ?
                """,
                (decision_id, run_id, candidate_id),
            ).fetchone()
            if not decision:
                raise ValueError("Unknown planner decision for adaptive run")
            conn.execute(
                """
                UPDATE planner_candidates
                SET status = ?, updated_at = ?
                WHERE id = ? AND run_id = ?
                """,
                (candidate_status, _utc_now(), candidate_id, run_id),
            )
            sequence = int(
                conn.execute(
                    """
                    SELECT COALESCE(MAX(sequence_no), -1) + 1
                    FROM planner_traces WHERE run_id = ?
                    """,
                    (run_id,),
                ).fetchone()[0]
            )
            conn.execute(
                """
                INSERT INTO planner_traces (
                    id, run_id, decision_id, event_type, sequence_no,
                    input_state_json, output_state_json, rationale, created_at
                ) VALUES (?, ?, ?, 'COLLECTOR_EXECUTION', ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    input_state_json = excluded.input_state_json,
                    output_state_json = excluded.output_state_json,
                    rationale = excluded.rationale,
                    created_at = excluded.created_at
                """,
                (
                    trace_id,
                    run_id,
                    decision_id,
                    sequence,
                    json.dumps(input_state, ensure_ascii=False, sort_keys=True),
                    json.dumps(output_state, ensure_ascii=False, sort_keys=True),
                    rationale,
                    _utc_now(),
                ),
            )

    def planner_decisions_for_run(self, run_id: str) -> list[dict[str, Any]]:
        with self._read() as conn:
            rows = conn.execute(
                """
                SELECT
                    d.id,
                    d.run_id,
                    d.decision,
                    d.reason,
                    d.score,
                    d.decided_at,
                    c.id AS candidate_id,
                    c.candidate_key,
                    c.action_type,
                    c.collector_name,
                    c.priority,
                    c.rationale AS candidate_rationale,
                    c.policy_class,
                    c.status AS candidate_status,
                    c.hypothesis_id,
                    c.target_entity_id,
                    p.name AS policy_name,
                    p.profile AS policy_profile,
                    p.external_submission_allowed,
                    p.authorized_validation_allowed,
                    p.mutation_allowed,
                    p.execution_grant_id,
                    t.input_state_json,
                    t.output_state_json,
                    t.rationale AS trace_rationale
                FROM planner_decisions d
                JOIN planner_candidates c ON c.id = d.candidate_id
                LEFT JOIN execution_policies p ON p.id = d.policy_id
                LEFT JOIN planner_traces t
                  ON t.decision_id = d.id
                 AND t.event_type = 'PLANNER_DECISION'
                WHERE d.run_id = ?
                ORDER BY d.score DESC, c.candidate_key, d.id
                """,
                (run_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def planner_candidate_signatures_for_run(self, run_id: str) -> set[str]:
        with self._read() as conn:
            rows = conn.execute(
                """
                SELECT action_type, collector_name, candidate_key
                FROM planner_candidates
                WHERE run_id = ?
                ORDER BY candidate_key
                """,
                (run_id,),
            ).fetchall()
        return {
            f"{row['action_type']}|{row['collector_name']}|{row['candidate_key'].rsplit(':', 1)[-1]}"
            for row in rows
        }

    def adaptive_readback(self, run_id: str) -> dict[str, Any]:
        count_queries = {
            "entities": "SELECT COUNT(*) FROM entities WHERE run_id = ?",
            "relationships": "SELECT COUNT(*) FROM relationships WHERE run_id = ?",
            "observations": "SELECT COUNT(*) FROM observations WHERE run_id = ?",
            "evidence_links": "SELECT COUNT(*) FROM evidence_links WHERE run_id = ?",
            "hypotheses": "SELECT COUNT(*) FROM hypotheses WHERE run_id = ?",
            "execution_policies": "SELECT COUNT(*) FROM execution_policies WHERE run_id = ?",
            "planner_candidates": "SELECT COUNT(*) FROM planner_candidates WHERE run_id = ?",
            "planner_decisions": "SELECT COUNT(*) FROM planner_decisions WHERE run_id = ?",
            "planner_traces": "SELECT COUNT(*) FROM planner_traces WHERE run_id = ?",
        }
        with self._read() as conn:
            version = int(conn.execute("PRAGMA user_version").fetchone()[0] or 0)
            run_row = conn.execute(
                "SELECT * FROM adaptive_runs WHERE id = ?", (run_id,)
            ).fetchone()
            counts = {
                name: int(conn.execute(query, (run_id,)).fetchone()[0])
                for name, query in count_queries.items()
            }
            counts["hypothesis_evidence"] = int(
                conn.execute(
                    """
                    SELECT COUNT(*) FROM hypothesis_evidence he
                    JOIN hypotheses h ON h.id = he.hypothesis_id
                    WHERE h.run_id = ?
                    """,
                    (run_id,),
                ).fetchone()[0]
            )
            fk_issues = [dict(row) for row in conn.execute("PRAGMA foreign_key_check").fetchall()]
        return {
            "schema_version": version,
            "run": dict(run_row) if run_row else None,
            "counts": counts,
            "foreign_key_issues": fk_issues,
        }

    # ------------------------------------------------------------------
    # Assets
    # ------------------------------------------------------------------
    def upsert_asset(self, asset: dict[str, Any]) -> dict[str, Any]:
        with self._write() as conn:
            conn.execute(
                """
                INSERT INTO assets (
                    id, domain, organization_name, industry, criticality, created_at,
                    monitored_keywords, total_threats_detected, average_risk_score,
                    data_origin, verification_token
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(domain) DO UPDATE SET
                    organization_name = excluded.organization_name,
                    industry = excluded.industry,
                    criticality = excluded.criticality,
                    monitored_keywords = excluded.monitored_keywords,
                    data_origin = excluded.data_origin
                """,
                (
                    asset["id"],
                    asset["domain"].lower(),
                    asset["organization_name"],
                    asset.get("industry", "Commercial Enterprise"),
                    asset.get("criticality", "HIGH"),
                    asset.get("created_at", _utc_now()),
                    json.dumps(asset.get("monitored_keywords", [])),
                    int(asset.get("total_threats_detected", 0)),
                    float(asset.get("average_risk_score", 0.0)),
                    asset.get("data_origin", "LIVE"),
                    asset.get("verification_token"),
                ),
            )
            row = conn.execute(
                "SELECT * FROM assets WHERE domain = ?", (asset["domain"].lower(),)
            ).fetchone()
        return self._asset_row(row) if row else {}

    def recompute_asset_stats(self, domain: str) -> None:
        with self._write() as conn:
            conn.execute(
                """
                UPDATE assets SET
                    total_threats_detected = (
                        SELECT COUNT(*) FROM threats WHERE LOWER(target_domain) = LOWER(?)
                    ),
                    average_risk_score = COALESCE((
                        SELECT ROUND(AVG(risk_score), 1) FROM threats
                        WHERE LOWER(target_domain) = LOWER(?)
                    ), 0.0)
                WHERE LOWER(domain) = LOWER(?)
                """,
                (domain, domain, domain),
            )

    def persist_scan_atomic(
        self,
        asset: dict[str, Any],
        findings: list[dict[str, Any]],
        stealers: list[dict[str, Any]],
        iab_listings: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Persist an entire scan result in a single transaction.

        Asset upsert, threat/stealer/IAB inserts and stats recomputation all
        commit or roll back together, so a partial failure can never leave the
        datastore in an inconsistent state.
        """
        with self._write() as conn:
            # --- Asset upsert ---
            conn.execute(
                """
                INSERT INTO assets (
                    id, domain, organization_name, industry, criticality, created_at,
                    monitored_keywords, total_threats_detected, average_risk_score,
                    data_origin, verification_token
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(domain) DO UPDATE SET
                    organization_name = excluded.organization_name,
                    industry = excluded.industry,
                    criticality = excluded.criticality,
                    monitored_keywords = excluded.monitored_keywords,
                    data_origin = excluded.data_origin
                """,
                (
                    asset["id"],
                    asset["domain"].lower(),
                    asset.get("organization_name"),
                    asset.get("industry", "Commercial Enterprise"),
                    asset.get("criticality", "HIGH"),
                    asset.get("created_at", _utc_now()),
                    json.dumps(asset.get("monitored_keywords", [])),
                    int(asset.get("total_threats_detected", 0)),
                    float(asset.get("average_risk_score", 0.0)),
                    asset.get("data_origin", "LIVE"),
                    asset.get("verification_token"),
                ),
            )
            asset_cursor = conn.execute(
                "SELECT * FROM assets WHERE domain = ?", (asset["domain"].lower(),)
            )
            asset_row = asset_cursor.fetchone()

            # --- Threats ---
            for threat in findings or []:
                original = float(threat.get("original_risk_score", threat.get("risk_score", 0.0)))
                conn.execute(
                    """
                    INSERT INTO threats (
                        id, timestamp, target_domain, target_entity, source, source_channel,
                        severity, risk_score, original_risk_score, title, summary,
                        raw_payload_snippet, mitre_attack_technique, confidence,
                        remediation_action, status, metadata_json, data_origin
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        timestamp = excluded.timestamp,
                        target_domain = excluded.target_domain,
                        target_entity = excluded.target_entity,
                        source = excluded.source,
                        source_channel = excluded.source_channel,
                        severity = excluded.severity,
                        original_risk_score = CASE
                            WHEN threats.analyst_override IS NULL THEN excluded.original_risk_score
                            ELSE threats.original_risk_score END,
                        risk_score = CASE
                            WHEN threats.analyst_override IS NULL THEN excluded.risk_score
                            ELSE threats.risk_score END,
                        title = excluded.title,
                        summary = excluded.summary,
                        raw_payload_snippet = excluded.raw_payload_snippet,
                        mitre_attack_technique = excluded.mitre_attack_technique,
                        confidence = excluded.confidence,
                        remediation_action = excluded.remediation_action,
                        metadata_json = excluded.metadata_json,
                        data_origin = excluded.data_origin
                    """,
                    (
                        threat["id"],
                        threat.get("timestamp", _utc_now()),
                        threat["target_domain"],
                        threat.get("target_entity", threat["target_domain"].split(".")[0].upper()),
                        str(threat["source"]),
                        threat.get("source_channel", "Unknown"),
                        str(threat["severity"]),
                        float(threat.get("risk_score", 0.0)),
                        original,
                        threat["title"],
                        threat["summary"],
                        threat.get("raw_payload_snippet", ""),
                        threat.get("mitre_attack_technique", ""),
                        float(threat.get("confidence", 0.5)),
                        threat.get("remediation_action", ""),
                        threat.get("status", "ACTIVE"),
                        json.dumps(threat.get("metadata", {}), ensure_ascii=False),
                        str(threat.get("data_origin", "LIVE")),
                    ),
                )

            # --- Stealers ---
            for record in stealers or []:
                conn.execute(
                    """
                    INSERT INTO stealers (
                        id, timestamp, target_domain, username, password_masked,
                        compromised_service_url, stealer_malware_family, infected_machine_os,
                        infected_machine_ip, infected_machine_country, antivirus_installed,
                        cookies_count, autofill_count, has_active_session, remediation_status,
                        data_origin
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        timestamp = excluded.timestamp,
                        username = excluded.username,
                        compromised_service_url = excluded.compromised_service_url,
                        stealer_malware_family = excluded.stealer_malware_family,
                        infected_machine_os = excluded.infected_machine_os,
                        infected_machine_ip = excluded.infected_machine_ip,
                        infected_machine_country = excluded.infected_machine_country,
                        antivirus_installed = excluded.antivirus_installed,
                        cookies_count = excluded.cookies_count,
                        autofill_count = excluded.autofill_count,
                        has_active_session = CASE
                            WHEN stealers.remediation_status LIKE 'REVOKED%' THEN 0
                            ELSE excluded.has_active_session END,
                        data_origin = excluded.data_origin
                    """,
                    (
                        record["id"],
                        record.get("timestamp", _utc_now()),
                        record["target_domain"],
                        record["username"],
                        record.get("password_masked", "********"),
                        record.get("compromised_service_url", ""),
                        record.get("stealer_malware_family", "Unknown"),
                        record.get("infected_machine_os", "Unknown"),
                        record.get("infected_machine_ip", ""),
                        record.get("infected_machine_country", "Unknown"),
                        record.get("antivirus_installed", "Unknown"),
                        int(record.get("cookies_count", 0)),
                        int(record.get("autofill_count", 0)),
                        1 if record.get("has_active_session") else 0,
                        record.get("remediation_status", "PENDING"),
                        str(record.get("data_origin", "LIVE")),
                    ),
                )

            # --- IAB listings ---
            for listing in iab_listings or []:
                conn.execute(
                    """
                    INSERT INTO iab_listings (
                        id, discovered_at, broker_handle, target_industry, target_country,
                        target_domain_hint, revenue_range, access_type, privilege_level,
                        asking_price_usd, asking_price_crypto, forum_origin, escrow_verified,
                        mitre_kill_chain_stage, recommended_mitigation, data_origin
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        discovered_at = excluded.discovered_at,
                        broker_handle = excluded.broker_handle,
                        target_industry = excluded.target_industry,
                        target_country = excluded.target_country,
                        target_domain_hint = excluded.target_domain_hint,
                        revenue_range = excluded.revenue_range,
                        access_type = excluded.access_type,
                        privilege_level = excluded.privilege_level,
                        asking_price_usd = excluded.asking_price_usd,
                        asking_price_crypto = excluded.asking_price_crypto,
                        forum_origin = excluded.forum_origin,
                        escrow_verified = excluded.escrow_verified,
                        mitre_kill_chain_stage = excluded.mitre_kill_chain_stage,
                        recommended_mitigation = excluded.recommended_mitigation,
                        data_origin = excluded.data_origin
                    """,
                    (
                        listing["id"],
                        listing.get("discovered_at", _utc_now()),
                        listing["broker_handle"],
                        listing.get("target_industry", "Unknown"),
                        listing.get("target_country", "Unknown"),
                        listing["target_domain_hint"],
                        listing.get("revenue_range", ""),
                        listing["access_type"],
                        listing["privilege_level"],
                        int(listing.get("asking_price_usd", 0)),
                        listing.get("asking_price_crypto", ""),
                        listing["forum_origin"],
                        1 if listing.get("escrow_verified") else 0,
                        listing.get("mitre_kill_chain_stage", "Initial Access (TA0001)"),
                        listing.get("recommended_mitigation", ""),
                        str(listing.get("data_origin", "MANUAL")),
                    ),
                )

            # --- Recompute asset stats ---
            conn.execute(
                """
                UPDATE assets SET
                    total_threats_detected = (
                        SELECT COUNT(*) FROM threats WHERE LOWER(target_domain) = LOWER(?)
                    ),
                    average_risk_score = COALESCE((
                        SELECT ROUND(AVG(risk_score), 1) FROM threats
                        WHERE LOWER(target_domain) = LOWER(?)
                    ), 0.0)
                WHERE LOWER(domain) = LOWER(?)
                """,
                (asset["domain"], asset["domain"], asset["domain"]),
            )

        return self._asset_row(asset_row) if asset_row else {}

    def get_asset(self, domain: str) -> dict[str, Any] | None:
        with self._read() as conn:
            row = conn.execute(
                "SELECT * FROM assets WHERE LOWER(domain) = LOWER(?)", (domain,)
            ).fetchone()
        return self._asset_row(row) if row else None

    def list_assets(self, limit: int = 200, offset: int = 0) -> list[dict[str, Any]]:
        with self._read() as conn:
            rows = conn.execute(
                "SELECT * FROM assets ORDER BY average_risk_score DESC, domain LIMIT ? OFFSET ?",
                (limit, offset),
            ).fetchall()
        return [self._asset_row(row) for row in rows]

    def delete_asset(self, domain: str) -> bool:
        """Delete an asset and every finding scoped exactly to it.

        Cascading in one transaction prevents stale alerts from reappearing
        when the same domain is added again. Audit records are intentionally
        retained as an immutable trail.
        """
        normalized = domain.strip().lower()
        with self._write() as conn:
            conn.execute("DELETE FROM threats WHERE LOWER(target_domain) = ?", (normalized,))
            conn.execute("DELETE FROM stealers WHERE LOWER(target_domain) = ?", (normalized,))
            conn.execute(
                "DELETE FROM iab_listings WHERE LOWER(target_domain_hint) = ?", (normalized,)
            )
            cursor = conn.execute("DELETE FROM assets WHERE LOWER(domain) = ?", (normalized,))
            return cursor.rowcount > 0

    def set_asset_verification(
        self, domain: str, status: str, method: str, verified_at: str | None
    ) -> dict[str, Any] | None:
        with self._write() as conn:
            cursor = conn.execute(
                "UPDATE assets SET verification_status = ?, verification_method = ?, "
                "verified_at = ? WHERE LOWER(domain) = LOWER(?)",
                (status, method, verified_at, domain),
            )
            if cursor.rowcount == 0:
                return None
            row = conn.execute(
                "SELECT * FROM assets WHERE LOWER(domain) = LOWER(?)", (domain,)
            ).fetchone()
        return self._asset_row(row) if row else None

    def get_asset_verification(self, domain: str) -> dict[str, Any] | None:
        asset = self.get_asset(domain)
        if not asset:
            return None
        return {
            "domain": asset["domain"],
            "status": asset.get("verification_status", "UNVERIFIED"),
            "method": asset.get("verification_method", ""),
            "verified_at": asset.get("verified_at"),
            "token": asset.get("verification_token"),
        }

    def ensure_verification_token(self, domain: str, token: str) -> str | None:
        with self._write() as conn:
            conn.execute(
                "UPDATE assets SET verification_token = COALESCE(verification_token, ?) "
                "WHERE LOWER(domain) = LOWER(?)",
                (token, domain),
            )
            row = conn.execute(
                "SELECT verification_token FROM assets WHERE LOWER(domain) = LOWER(?)",
                (domain,),
            ).fetchone()
        return str(row["verification_token"]) if row and row["verification_token"] else None

    @staticmethod
    def _asset_row(row: sqlite3.Row) -> dict[str, Any]:
        data = dict(row)
        data["monitored_keywords"] = _parse_json(data.get("monitored_keywords"), [])
        data["average_risk_score"] = round(float(data.get("average_risk_score") or 0), 1)
        return data

    # ------------------------------------------------------------------
    # Threats
    # ------------------------------------------------------------------
    def insert_threats(self, threats: list[dict[str, Any]]) -> int:
        if not threats:
            return 0
        with self._write() as conn:
            for threat in threats:
                original = float(threat.get("original_risk_score", threat.get("risk_score", 0.0)))
                conn.execute(
                    """
                    INSERT INTO threats (
                        id, timestamp, target_domain, target_entity, source, source_channel,
                        severity, risk_score, original_risk_score, title, summary,
                        raw_payload_snippet, mitre_attack_technique, confidence,
                        remediation_action, status, metadata_json, data_origin
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        timestamp = excluded.timestamp,
                        target_domain = excluded.target_domain,
                        target_entity = excluded.target_entity,
                        source = excluded.source,
                        source_channel = excluded.source_channel,
                        severity = excluded.severity,
                        original_risk_score = CASE
                            WHEN threats.analyst_override IS NULL THEN excluded.original_risk_score
                            ELSE threats.original_risk_score END,
                        risk_score = CASE
                            WHEN threats.analyst_override IS NULL THEN excluded.risk_score
                            ELSE threats.risk_score END,
                        title = excluded.title,
                        summary = excluded.summary,
                        raw_payload_snippet = excluded.raw_payload_snippet,
                        mitre_attack_technique = excluded.mitre_attack_technique,
                        confidence = excluded.confidence,
                        remediation_action = excluded.remediation_action,
                        metadata_json = excluded.metadata_json,
                        data_origin = excluded.data_origin
                    """,
                    (
                        threat["id"],
                        threat.get("timestamp", _utc_now()),
                        threat["target_domain"],
                        threat.get("target_entity", threat["target_domain"].split(".")[0].upper()),
                        str(threat["source"]),
                        threat.get("source_channel", "Unknown"),
                        str(threat["severity"]),
                        float(threat.get("risk_score", 0.0)),
                        original,
                        threat["title"],
                        threat["summary"],
                        threat.get("raw_payload_snippet", ""),
                        threat.get("mitre_attack_technique", ""),
                        float(threat.get("confidence", 0.5)),
                        threat.get("remediation_action", ""),
                        threat.get("status", "ACTIVE"),
                        json.dumps(threat.get("metadata", {}), ensure_ascii=False),
                        str(threat.get("data_origin", "LIVE")),
                    ),
                )
        return len(threats)

    def list_threats(
        self,
        *,
        domain: str | None = None,
        severity: str | None = None,
        source: str | None = None,
        origin: str | None = None,
        status: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        limit = max(1, min(int(limit), 5000))
        offset = max(0, int(offset))
        where = ["1=1"]
        params: list[Any] = []
        if domain:
            where.append("LOWER(target_domain) = ?")
            params.append(domain.lower())
        if severity and severity.upper() != "ALL":
            where.append("UPPER(severity) = ?")
            params.append(severity.upper())
        if source and source.upper() != "ALL":
            where.append("LOWER(source) LIKE ?")
            params.append(f"%{source.lower()}%")
        if origin and origin.upper() != "ALL":
            where.append("UPPER(data_origin) = ?")
            params.append(origin.upper())
        if status and status.upper() != "ALL":
            where.append("UPPER(status) = ?")
            params.append(status.upper())
        clause = " AND ".join(where)
        with self._read() as conn:
            total = conn.execute(
                f"SELECT COUNT(*) AS c FROM threats WHERE {clause}", params  # nosec B608 -- clause uses static predicates; values are parameterized
            ).fetchone()["c"]
            rows = conn.execute(
                f"SELECT * FROM threats WHERE {clause} ORDER BY timestamp DESC, id LIMIT ? OFFSET ?",  # nosec B608 -- static predicates only
                [*params, limit, offset],
            ).fetchall()
        return [self._threat_row(row) for row in rows], int(total)

    def get_threat(self, threat_id: str) -> dict[str, Any] | None:
        with self._read() as conn:
            row = conn.execute("SELECT * FROM threats WHERE id = ?", (threat_id,)).fetchone()
        return self._threat_row(row) if row else None

    @staticmethod
    def _threat_row(row: sqlite3.Row) -> dict[str, Any]:
        data = dict(row)
        data["metadata"] = _parse_json(data.get("metadata_json"), {})
        data["analyst_override_by"] = data.get("analyst_id")
        data["override_reason"] = data.get("analyst_override_reason")
        data["risk_score"] = round(float(data.get("risk_score") or 0), 1)
        data["original_risk_score"] = round(float(data.get("original_risk_score") or 0), 1)
        return data

    def apply_analyst_override(
        self, threat_id: str, new_score: float, analyst_id: str, reason: str
    ) -> dict[str, Any] | None:
        with self._write() as conn:
            existing = conn.execute("SELECT * FROM threats WHERE id = ?", (threat_id,)).fetchone()
            if not existing:
                return None
            conn.execute(
                """
                UPDATE threats SET risk_score = ?, analyst_override = ?,
                    analyst_override_reason = ?, analyst_id = ?
                WHERE id = ?
                """,
                (new_score, new_score, reason, analyst_id, threat_id),
            )
            row = conn.execute("SELECT * FROM threats WHERE id = ?", (threat_id,)).fetchone()
        self.add_audit_log(
            event_type="ANALYST_OVERRIDE",
            target_id=threat_id,
            action_details=(
                f"Risk score changed from {existing['risk_score']} to {new_score}. Reason: {reason}"
            ),
            analyst_id=analyst_id,
        )
        return self._threat_row(row) if row else None

    def remediate_threat(
        self,
        threat_id: str,
        action_details: str | None = None,
        analyst_id: str = "system",
    ) -> bool:
        with self._write() as conn:
            cursor = conn.execute(
                "UPDATE threats SET status = 'REMEDIATED_AUTOMATICALLY' "
                "WHERE id = ? AND status NOT LIKE 'REMEDIATED%'",
                (threat_id,),
            )
            changed = cursor.rowcount > 0
        if changed:
            self.add_audit_log(
                event_type="SOAR_REMEDIATION_RECORDED",
                target_id=threat_id,
                action_details=(
                    action_details or "Remediation recorded. No external system was called."
                ),
                analyst_id=analyst_id,
            )
        return changed

    # ------------------------------------------------------------------
    # Stealer credentials
    # ------------------------------------------------------------------
    def insert_stealers(self, records: list[dict[str, Any]]) -> int:
        if not records:
            return 0
        with self._write() as conn:
            for record in records:
                conn.execute(
                    """
                    INSERT INTO stealers (
                        id, timestamp, target_domain, username, password_masked,
                        compromised_service_url, stealer_malware_family, infected_machine_os,
                        infected_machine_ip, infected_machine_country, antivirus_installed,
                        cookies_count, autofill_count, has_active_session, remediation_status,
                        data_origin
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        timestamp = excluded.timestamp,
                        username = excluded.username,
                        compromised_service_url = excluded.compromised_service_url,
                        stealer_malware_family = excluded.stealer_malware_family,
                        infected_machine_os = excluded.infected_machine_os,
                        infected_machine_ip = excluded.infected_machine_ip,
                        infected_machine_country = excluded.infected_machine_country,
                        antivirus_installed = excluded.antivirus_installed,
                        cookies_count = excluded.cookies_count,
                        autofill_count = excluded.autofill_count,
                        has_active_session = CASE
                            WHEN stealers.remediation_status LIKE 'REVOKED%' THEN 0
                            ELSE excluded.has_active_session END,
                        data_origin = excluded.data_origin
                    """,
                    (
                        record["id"],
                        record.get("timestamp", _utc_now()),
                        record["target_domain"],
                        record["username"],
                        record.get("password_masked", "********"),
                        record.get("compromised_service_url", ""),
                        record.get("stealer_malware_family", "Unknown"),
                        record.get("infected_machine_os", "Unknown"),
                        record.get("infected_machine_ip", ""),
                        record.get("infected_machine_country", "Unknown"),
                        record.get("antivirus_installed", "Unknown"),
                        int(record.get("cookies_count", 0)),
                        int(record.get("autofill_count", 0)),
                        1 if record.get("has_active_session") else 0,
                        record.get("remediation_status", "PENDING"),
                        str(record.get("data_origin", "LIVE")),
                    ),
                )
        return len(records)

    def list_stealers(
        self,
        *,
        domain: str | None = None,
        origin: str | None = None,
        active_only: bool = False,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        limit = max(1, min(int(limit), 200))
        offset = max(0, int(offset))
        where = ["1=1"]
        params: list[Any] = []
        if domain:
            where.append("LOWER(target_domain) = ?")
            params.append(domain.lower())
        if origin and origin.upper() != "ALL":
            where.append("UPPER(data_origin) = ?")
            params.append(origin.upper())
        if active_only:
            where.append("has_active_session = 1")
        clause = " AND ".join(where)
        with self._read() as conn:
            total = conn.execute(
                f"SELECT COUNT(*) AS c FROM stealers WHERE {clause}", params  # nosec B608 -- clause uses static predicates; values are parameterized
            ).fetchone()["c"]
            rows = conn.execute(
                f"SELECT * FROM stealers WHERE {clause} ORDER BY timestamp DESC LIMIT ? OFFSET ?",  # nosec B608 -- static predicates only
                [*params, limit, offset],
            ).fetchall()
        return [self._stealer_row(row) for row in rows], int(total)

    @staticmethod
    def _stealer_row(row: sqlite3.Row) -> dict[str, Any]:
        data = dict(row)
        data["has_active_session"] = bool(data.get("has_active_session"))
        return data

    def revoke_stealer(self, stealer_id: str, analyst_id: str = "system") -> bool:
        with self._write() as conn:
            cursor = conn.execute(
                """
                UPDATE stealers SET has_active_session = 0,
                    remediation_status = 'REVOKED_AND_QUARANTINED'
                WHERE id = ? AND remediation_status NOT LIKE 'REVOKED%'
                """,
                (stealer_id,),
            )
            changed = cursor.rowcount > 0
        if changed:
            self.add_audit_log(
                event_type="STEALER_SESSION_REVOKED",
                target_id=stealer_id,
                action_details="Session marked revoked in the platform datastore.",
                analyst_id=analyst_id,
            )
        return changed

    # ------------------------------------------------------------------
    # Initial Access Broker listings
    # ------------------------------------------------------------------
    def insert_iab_listings(self, listings: list[dict[str, Any]]) -> int:
        if not listings:
            return 0
        with self._write() as conn:
            for listing in listings:
                conn.execute(
                    """
                    INSERT INTO iab_listings (
                        id, discovered_at, broker_handle, target_industry, target_country,
                        target_domain_hint, revenue_range, access_type, privilege_level,
                        asking_price_usd, asking_price_crypto, forum_origin, escrow_verified,
                        mitre_kill_chain_stage, recommended_mitigation, data_origin
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        discovered_at = excluded.discovered_at,
                        broker_handle = excluded.broker_handle,
                        target_industry = excluded.target_industry,
                        target_country = excluded.target_country,
                        target_domain_hint = excluded.target_domain_hint,
                        revenue_range = excluded.revenue_range,
                        access_type = excluded.access_type,
                        privilege_level = excluded.privilege_level,
                        asking_price_usd = excluded.asking_price_usd,
                        asking_price_crypto = excluded.asking_price_crypto,
                        forum_origin = excluded.forum_origin,
                        escrow_verified = excluded.escrow_verified,
                        mitre_kill_chain_stage = excluded.mitre_kill_chain_stage,
                        recommended_mitigation = excluded.recommended_mitigation,
                        data_origin = excluded.data_origin
                    """,
                    (
                        listing["id"],
                        listing.get("discovered_at", _utc_now()),
                        listing["broker_handle"],
                        listing.get("target_industry", "Unknown"),
                        listing.get("target_country", "Unknown"),
                        listing["target_domain_hint"],
                        listing.get("revenue_range", ""),
                        listing["access_type"],
                        listing["privilege_level"],
                        int(listing.get("asking_price_usd", 0)),
                        listing.get("asking_price_crypto", ""),
                        listing["forum_origin"],
                        1 if listing.get("escrow_verified") else 0,
                        listing.get("mitre_kill_chain_stage", "Initial Access (TA0001)"),
                        listing.get("recommended_mitigation", ""),
                        str(listing.get("data_origin", "MANUAL")),
                    ),
                )
        return len(listings)

    def list_iab_listings(
        self,
        *,
        domain: str | None = None,
        origin: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        limit = max(1, min(int(limit), 200))
        offset = max(0, int(offset))
        where = ["1=1"]
        params: list[Any] = []
        if domain:
            where.append("LOWER(target_domain_hint) = ?")
            params.append(domain.lower())
        if origin and origin.upper() != "ALL":
            where.append("UPPER(data_origin) = ?")
            params.append(origin.upper())
        clause = " AND ".join(where)
        with self._read() as conn:
            total = conn.execute(
                f"SELECT COUNT(*) AS c FROM iab_listings WHERE {clause}", params  # nosec B608 -- clause uses static predicates; values are parameterized
            ).fetchone()["c"]
            rows = conn.execute(
                f"SELECT * FROM iab_listings WHERE {clause} ORDER BY discovered_at DESC LIMIT ? OFFSET ?",  # nosec B608 -- static predicates only
                [*params, limit, offset],
            ).fetchall()
        return [self._iab_row(row) for row in rows], int(total)

    @staticmethod
    def _iab_row(row: sqlite3.Row) -> dict[str, Any]:
        data = dict(row)
        data["escrow_verified"] = bool(data.get("escrow_verified"))
        return data

    # ------------------------------------------------------------------
    # Audit log (hash chain)
    # ------------------------------------------------------------------
    def add_audit_log(
        self,
        event_type: str,
        target_id: str,
        action_details: str,
        analyst_id: str = "system",
    ) -> dict[str, Any]:
        timestamp = _utc_now()
        with self._audit_lock:
            with self._write() as conn:
                previous = conn.execute(
                    "SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1"
                ).fetchone()
                prev_hash = (
                    previous["entry_hash"] if previous and previous["entry_hash"] else "GENESIS"
                )
                material = "|".join(
                    [timestamp, event_type, target_id, analyst_id, action_details, prev_hash]
                )
                entry_hash = hashlib.sha256(material.encode("utf-8")).hexdigest()
                cursor = conn.execute(
                    """
                    INSERT INTO audit_logs (
                        timestamp, event_type, target_id, action_details, analyst_id,
                        prev_hash, entry_hash
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        timestamp,
                        event_type,
                        target_id,
                        action_details,
                        analyst_id,
                        prev_hash,
                        entry_hash,
                    ),
                )
                entry_id = cursor.lastrowid
        record = {
            "id": entry_id,
            "timestamp": timestamp,
            "event_type": event_type,
            "target_id": target_id,
            "action_details": action_details,
            "analyst_id": analyst_id,
            "prev_hash": prev_hash,
            "entry_hash": entry_hash,
        }
        self._append_audit_file(record)
        return record

    def _append_audit_file(self, record: dict[str, Any]) -> None:
        try:
            with open(self.audit_log_path, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, ensure_ascii=False) + "\n")
        except OSError as exc:  # pragma: no cover - log file is best effort
            logger.warning("Could not append audit log file: %s", exc)

    def list_audit(self, limit: int = 100, offset: int = 0) -> tuple[list[dict[str, Any]], int]:
        limit = max(1, min(int(limit), 500))
        offset = max(0, int(offset))
        with self._read() as conn:
            total = conn.execute("SELECT COUNT(*) AS c FROM audit_logs").fetchone()["c"]
            rows = conn.execute(
                "SELECT * FROM audit_logs ORDER BY id DESC LIMIT ? OFFSET ?",
                (limit, offset),
            ).fetchall()
        return [dict(row) for row in rows], int(total)

    def verify_audit_chain(self) -> dict[str, Any]:
        """Verify the hash chain with bounded memory (streaming cursor)."""
        previous = "GENESIS"
        legacy = 0
        entries = 0
        with self._read() as conn:
            total = int(conn.execute("SELECT COUNT(*) AS c FROM audit_logs").fetchone()["c"])
            cursor = conn.execute(
                "SELECT id, timestamp, event_type, target_id, analyst_id, "
                "action_details, prev_hash, entry_hash "
                "FROM audit_logs ORDER BY id ASC"
            )
            while True:
                rows = cursor.fetchmany(500)
                if not rows:
                    break
                for row in rows:
                    entries += 1
                    if not row["entry_hash"]:
                        legacy += 1
                        previous = "GENESIS"
                        continue
                    material = "|".join(
                        [
                            row["timestamp"],
                            row["event_type"],
                            row["target_id"],
                            row["analyst_id"],
                            row["action_details"],
                            row["prev_hash"] or "",
                        ]
                    )
                    expected = hashlib.sha256(material.encode("utf-8")).hexdigest()
                    if row["prev_hash"] != previous or row["entry_hash"] != expected:
                        return {
                            "valid": False,
                            "entries": total,
                            "checked_entries": entries,
                            "broken_at": row["id"],
                            "legacy_entries": legacy,
                        }
                    previous = row["entry_hash"]
        return {
            "valid": True,
            "entries": total,
            "checked_entries": entries,
            "broken_at": None,
            "legacy_entries": legacy,
        }

    def audit_chain_head(self) -> dict[str, Any]:
        with self._read() as conn:
            row = conn.execute(
                "SELECT id, timestamp, entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1"
            ).fetchone()
            count = int(conn.execute("SELECT COUNT(*) AS c FROM audit_logs").fetchone()["c"])
        return {
            "head": row["entry_hash"] if row and row["entry_hash"] else "GENESIS",
            "entry_count": count,
            "last_entry_id": int(row["id"]) if row else 0,
            "last_timestamp": row["timestamp"] if row else None,
        }

    def record_audit_anchor(
        self,
        audit_head: str,
        entry_count: int,
        remote_status: int | None = None,
        remote_ip: str = "",
        receipt: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        anchor_id = f"anchor-{uuid.uuid4().hex[:16]}"
        anchored_at = _utc_now()
        receipt_json = json.dumps(receipt or {}, ensure_ascii=False)
        with self._write() as conn:
            conn.execute(
                "INSERT INTO audit_anchors "
                "(id, anchored_at, audit_head, entry_count, remote_status, remote_ip, receipt_json) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    anchor_id,
                    anchored_at,
                    audit_head,
                    int(entry_count),
                    remote_status,
                    remote_ip,
                    receipt_json,
                ),
            )
        return {
            "id": anchor_id,
            "anchored_at": anchored_at,
            "audit_head": audit_head,
            "entry_count": int(entry_count),
            "remote_status": remote_status,
            "remote_ip": remote_ip,
            "receipt": receipt or {},
        }

    def list_audit_anchors(
        self, limit: int = 50, offset: int = 0
    ) -> tuple[list[dict[str, Any]], int]:
        limit = max(1, min(int(limit), 200))
        offset = max(0, int(offset))
        with self._read() as conn:
            total = int(conn.execute("SELECT COUNT(*) AS c FROM audit_anchors").fetchone()["c"])
            rows = conn.execute(
                "SELECT * FROM audit_anchors ORDER BY anchored_at DESC LIMIT ? OFFSET ?",
                (limit, offset),
            ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["receipt"] = _parse_json(item.pop("receipt_json", "{}"), {})
            result.append(item)
        return result, total

    # ------------------------------------------------------------------
    # Provider delivery idempotency / readback
    # ------------------------------------------------------------------

    def reserve_provider_delivery(
        self,
        *,
        provider: str,
        kind: str,
        idempotency_key: str,
        details: dict[str, Any] | None = None,
    ) -> bool:
        delivery_id = f"provider-delivery-{uuid.uuid4().hex[:16]}"
        with self._write() as conn:
            cursor = conn.execute(
                """
                INSERT OR IGNORE INTO provider_deliveries (
                    id, provider, kind, idempotency_key, status,
                    details_json, created_at, completed_at
                ) VALUES (?, ?, ?, ?, 'PENDING', ?, ?, NULL)
                """,
                (
                    delivery_id,
                    provider,
                    kind,
                    idempotency_key,
                    json.dumps(details or {}, ensure_ascii=False),
                    _utc_now(),
                ),
            )
        return cursor.rowcount == 1

    def complete_provider_delivery(
        self,
        *,
        idempotency_key: str,
        status: str,
        details: dict[str, Any] | None = None,
    ) -> bool:
        with self._write() as conn:
            cursor = conn.execute(
                """
                UPDATE provider_deliveries
                SET status = ?, details_json = ?, completed_at = ?
                WHERE idempotency_key = ?
                """,
                (
                    status,
                    json.dumps(details or {}, ensure_ascii=False),
                    _utc_now(),
                    idempotency_key,
                ),
            )
        return cursor.rowcount == 1

    def list_provider_deliveries(
        self, limit: int = 100, offset: int = 0
    ) -> tuple[list[dict[str, Any]], int]:
        limit = max(1, min(int(limit), 200))
        offset = max(0, int(offset))
        with self._read() as conn:
            total = int(
                conn.execute(
                    "SELECT COUNT(*) AS c FROM provider_deliveries"
                ).fetchone()["c"]
            )
            rows = conn.execute(
                """
                SELECT * FROM provider_deliveries
                ORDER BY created_at DESC, id DESC
                LIMIT ? OFFSET ?
                """,
                (limit, offset),
            ).fetchall()
        items: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["details"] = _parse_json(item.pop("details_json", "{}"), {})
            items.append(item)
        return items, total

    # ------------------------------------------------------------------
    # Dead letter queue
    # ------------------------------------------------------------------
    def push_to_dlq(self, task_name: str, payload: dict[str, Any], failure_reason: str) -> str:
        task_id = f"dlq-{datetime.now(UTC).strftime('%Y%m%d%H%M%S')}-{time.time_ns() % 1_000_000}"
        now = _utc_now()
        with self._write() as conn:
            conn.execute(
                """
                INSERT INTO dlq_tasks (
                    id, task_name, payload_json, failure_reason, retry_count,
                    created_at, updated_at, status
                ) VALUES (?, ?, ?, ?, 0, ?, ?, 'DEAD_LETTER')
                """,
                (
                    task_id,
                    task_name,
                    json.dumps(payload, ensure_ascii=False),
                    failure_reason,
                    now,
                    now,
                ),
            )
        return task_id

    def list_dlq(
        self, limit: int = 100, offset: int = 0, redact: bool = True
    ) -> tuple[list[dict[str, Any]], int]:
        limit = max(1, min(int(limit), 200))
        offset = max(0, int(offset))
        with self._read() as conn:
            total = conn.execute("SELECT COUNT(*) AS c FROM dlq_tasks").fetchone()["c"]
            rows = conn.execute(
                "SELECT * FROM dlq_tasks ORDER BY created_at DESC LIMIT ? OFFSET ?",
                (limit, offset),
            ).fetchall()
        results = []
        for row in rows:
            data = dict(row)
            payload = _parse_json(data.get("payload_json"), {})
            if redact:
                payload, redacted = _redact_dlq_value(payload)
                data["redacted_fields"] = redacted
            data["payload"] = payload
            results.append(data)
        return results, int(total)

    def get_dlq(self, task_id: str, redact: bool = True) -> dict[str, Any] | None:
        with self._read() as conn:
            row = conn.execute("SELECT * FROM dlq_tasks WHERE id = ?", (task_id,)).fetchone()
        if not row:
            return None
        data = dict(row)
        payload = _parse_json(data.get("payload_json"), {})
        if redact:
            payload, redacted = _redact_dlq_value(payload)
            data["redacted_fields"] = redacted
        data["payload"] = payload
        return data

    def update_dlq(self, task_id: str, status: str, failure_reason: str | None = None) -> bool:
        with self._write() as conn:
            cursor = conn.execute(
                """
                UPDATE dlq_tasks SET status = ?, retry_count = retry_count + 1,
                    updated_at = ?, failure_reason = COALESCE(?, failure_reason)
                WHERE id = ?
                """,
                (status, _utc_now(), failure_reason, task_id),
            )
            return cursor.rowcount > 0

    # ------------------------------------------------------------------
    # Scan jobs (persistent, replacing the in-memory scan_jobs dict)
    # ------------------------------------------------------------------
    def create_scan_job(
        self,
        job_id: str,
        target: str,
        request_id: str | None = None,
        data_origin: str = "LIVE",
    ) -> dict[str, Any]:
        now = _utc_now()
        with self._write() as conn:
            conn.execute(
                """
                INSERT INTO scan_jobs (
                    id, target, status, created_at, started_at, finished_at,
                    result_id, error, request_id, data_origin
                ) VALUES (?, ?, 'QUEUED', ?, NULL, NULL, NULL, NULL, ?, ?)
                """,
                (job_id, target, now, request_id, data_origin),
            )
        return {
            "id": job_id,
            "target": target,
            "status": "QUEUED",
            "created_at": now,
            "started_at": None,
            "finished_at": None,
            "result": None,
            "error": None,
            "request_id": request_id,
            "data_origin": data_origin,
        }

    def get_scan_job(self, job_id: str) -> dict[str, Any] | None:
        with self._read() as conn:
            row = conn.execute(
                "SELECT * FROM scan_jobs WHERE id = ?", (job_id,)
            ).fetchone()
        if not row:
            return None
        return self._scan_job_row(row)

    def list_scan_jobs(
        self, limit: int = 100, offset: int = 0
    ) -> tuple[list[dict[str, Any]], int]:
        limit = max(1, min(int(limit), 200))
        offset = max(0, int(offset))
        with self._read() as conn:
            total = conn.execute("SELECT COUNT(*) AS c FROM scan_jobs").fetchone()["c"]
            rows = conn.execute(
                "SELECT * FROM scan_jobs ORDER BY created_at DESC LIMIT ? OFFSET ?",
                (limit, offset),
            ).fetchall()
        return [self._scan_job_row(row) for row in rows], int(total)

    def count_active_scan_jobs(self) -> int:
        """Jobs that still occupy a queue slot; finished history does not count."""
        with self._read() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS c FROM scan_jobs WHERE status IN ('QUEUED', 'RUNNING')"
            ).fetchone()
        return int(row["c"])

    def prune_finished_scan_jobs(self, keep: int) -> None:
        """Bound the history of finished jobs."""
        with self._write() as conn:
            conn.execute(
                "DELETE FROM scan_jobs WHERE status IN ('COMPLETED', 'FAILED') "
                "AND id NOT IN (SELECT id FROM scan_jobs "
                "WHERE status IN ('COMPLETED', 'FAILED') "
                "ORDER BY finished_at DESC LIMIT ?)",
                (keep,),
            )

    def update_scan_job(
        self,
        job_id: str,
        status: str | None = None,
        started_at: str | None = None,
        finished_at: str | None = None,
        result: dict[str, Any] | None = None,
        result_id: str | None = None,
        error: str | None = None,
    ) -> bool:
        updates: list[str] = []
        params: list[Any] = []
        if status is not None:
            updates.append("status = ?")
            params.append(status)
        if started_at is not None:
            updates.append("started_at = ?")
            params.append(started_at)
        if finished_at is not None:
            updates.append("finished_at = ?")
            params.append(finished_at)
        if result is not None or result_id is not None:
            updates.append("result_id = ?")
            params.append(result_id or f"result-{uuid.uuid4().hex[:12]}")
        if error is not None:
            updates.append("error = ?")
            params.append(error)
        if not updates:
            return False
        params.append(job_id)
        with self._write() as conn:
            cursor = conn.execute(
                f"UPDATE scan_jobs SET {', '.join(updates)} WHERE id = ?",  # nosec B608 -- update columns are selected from fixed code paths
                tuple(params),
            )
        return cursor.rowcount > 0

    def cleanup_stale_jobs(self, older_than_seconds: int = 3600) -> int:
        """Mark RUNNING jobs older than the threshold as FAILED (crash recovery).

        Returns the number of jobs recovered.
        """
        with self._write() as conn:
            rows = conn.execute(
                "SELECT id, created_at FROM scan_jobs WHERE status = 'RUNNING'"
            ).fetchall()
            recovered = 0
            for row in rows:
                try:
                    created = datetime.fromisoformat(
                        str(row["created_at"]).replace("Z", "+00:00")
                    )
                    if created.tzinfo is None:
                        created = created.replace(tzinfo=UTC)
                    age = (datetime.now(UTC) - created).total_seconds()
                except (ValueError, TypeError):
                    age = float(older_than_seconds)
                if age > older_than_seconds:
                    conn.execute(
                        "UPDATE scan_jobs SET status = 'FAILED', error = ?, "
                        "finished_at = ? WHERE id = ?",
                        (
                            "Job interrupted by process restart; no completion recorded.",
                            _utc_now(),
                            row["id"],
                        ),
                    )
                    recovered += 1
            return recovered

    @staticmethod
    def _scan_job_row(row: sqlite3.Row) -> dict[str, Any]:
        data = dict(row)
        data["result"] = None  # results are referenced by result_id, not embedded
        return data

    # ------------------------------------------------------------------
    # Single admin user
    # ------------------------------------------------------------------
    def create_admin_user(
        self, username: str, password_hash: str
    ) -> dict[str, Any] | None:
        user_id = f"admin-{uuid.uuid4().hex[:12]}"
        now = _utc_now()
        try:
            with self._write() as conn:
                conn.execute(
                    "INSERT INTO admin_users "
                    "(id, username, password_hash, created_at, active) "
                    "VALUES (?, ?, ?, ?, 1)",
                    (user_id, username, password_hash, now),
                )
        except sqlite3.IntegrityError:
            return None
        return {
            "id": user_id,
            "username": username,
            "created_at": now,
            "active": True,
        }

    def get_admin_user(self, username: str) -> dict[str, Any] | None:
        with self._read() as conn:
            row = conn.execute(
                "SELECT * FROM admin_users WHERE username = ? AND active = 1",
                (username,),
            ).fetchone()
        if not row:
            return None
        return dict(row)

    def get_admin_user_by_id(self, user_id: str) -> dict[str, Any] | None:
        with self._read() as conn:
            row = conn.execute(
                "SELECT * FROM admin_users WHERE id = ? AND active = 1",
                (user_id,),
            ).fetchone()
        if not row:
            return None
        return dict(row)

    def set_admin_password(self, user_id: str, password_hash: str) -> None:
        with self._write() as conn:
            conn.execute(
                "UPDATE admin_users SET password_hash = ? WHERE id = ?",
                (password_hash, user_id),
            )

    def admin_user_exists(self) -> bool:
        with self._read() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS c FROM admin_users WHERE active = 1"
            ).fetchone()
        return int(row["c"] or 0) > 0

    # ------------------------------------------------------------------
    # Sessions
    # ------------------------------------------------------------------
    def create_session(
        self, user_id: str, token_hash: str, expires_at: str
    ) -> dict[str, Any] | None:
        session_id = f"sess-{uuid.uuid4().hex[:16]}"
        now = _utc_now()
        try:
            with self._write() as conn:
                conn.execute(
                    "INSERT INTO sessions "
                    "(id, user_id, token_hash, created_at, expires_at, last_seen_at, active) "
                    "VALUES (?, ?, ?, ?, ?, ?, 1)",
                    (session_id, user_id, token_hash, now, expires_at, now),
                )
        except sqlite3.IntegrityError:
            return None
        return {
            "id": session_id,
            "user_id": user_id,
            "created_at": now,
            "expires_at": expires_at,
            "active": True,
        }

    def get_session(self, token_hash: str) -> dict[str, Any] | None:
        with self._read() as conn:
            row = conn.execute(
                "SELECT * FROM sessions WHERE token_hash = ? AND active = 1",
                (token_hash,),
            ).fetchone()
        if not row:
            return None
        # Check expiry
        try:
            expires = datetime.fromisoformat(str(row["expires_at"]).replace("Z", "+00:00"))
            if expires.tzinfo is None:
                expires = expires.replace(tzinfo=UTC)
            now = datetime.now(UTC)
            if expires <= now:
                return None
            last_seen = datetime.fromisoformat(str(row["last_seen_at"]).replace("Z", "+00:00"))
            if last_seen.tzinfo is None:
                last_seen = last_seen.replace(tzinfo=UTC)
            if now - last_seen > timedelta(seconds=SESSION_IDLE_SECONDS):
                return None
        except (ValueError, TypeError):
            return None
        return dict(row)

    def touch_session(self, token_hash: str) -> None:
        with self._write() as conn:
            conn.execute(
                "UPDATE sessions SET last_seen_at = ? WHERE token_hash = ? AND active = 1",
                (_utc_now(), token_hash),
            )

    def revoke_session(self, token_hash: str) -> bool:
        with self._write() as conn:
            cursor = conn.execute(
                "UPDATE sessions SET active = 0 WHERE token_hash = ?", (token_hash,)
            )
            return cursor.rowcount > 0

    def revoke_all_sessions(self, user_id: str) -> int:
        with self._write() as conn:
            cursor = conn.execute(
                "UPDATE sessions SET active = 0 WHERE user_id = ?", (user_id,)
            )
            return cursor.rowcount or 0

    # ------------------------------------------------------------------
    # Login attempt tracking (for throttling / backoff)
    # ------------------------------------------------------------------
    def record_login_attempt(
        self, username: str, ip: str, success: bool
    ) -> None:
        with self._write() as conn:
            conn.execute(
                "INSERT INTO login_attempts "
                "(username, ip, success, attempted_at) VALUES (?, ?, ?, ?)",
                (username, ip, 1 if success else 0, _utc_now()),
            )
            # Prune old attempts (keep last 1000 per IP)
            conn.execute(
                "DELETE FROM login_attempts WHERE ip = ? AND id NOT IN "
                "(SELECT id FROM login_attempts WHERE ip = ? ORDER BY id DESC LIMIT 1000)",
                (ip, ip),
            )

    def failed_login_count(self, ip: str, window_seconds: int = 900) -> int:
        cutoff = (datetime.now(UTC) - timedelta(seconds=window_seconds)).isoformat()
        with self._read() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS c FROM login_attempts "
                "WHERE ip = ? AND success = 0 AND attempted_at > ?",
                (ip, cutoff),
            ).fetchone()
        return int(row["c"] or 0)

    # ------------------------------------------------------------------
    # CCI reference/source registry
    # ------------------------------------------------------------------
    def create_cci_source(
        self,
        source: dict[str, Any],
        revision: dict[str, Any],
    ) -> dict[str, Any]:
        with self._write() as conn:
            conn.execute(
                """
                INSERT INTO cci_sources (
                    id, natural_key, name, source_type, access_class,
                    canonical_reference, license_identifier, provenance,
                    health_state, freshness_state, policy_decision, policy_reason,
                    last_successful_read_at, last_checked_at, fresh_until, notes,
                    created_by, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    source["id"],
                    source["natural_key"],
                    source["name"],
                    source["source_type"],
                    source["access_class"],
                    source["canonical_reference"],
                    source.get("license_identifier", ""),
                    source["provenance"],
                    source.get("health_state", "UNKNOWN"),
                    source.get("freshness_state", "UNKNOWN"),
                    source["policy_decision"],
                    source.get("policy_reason", ""),
                    source.get("last_successful_read_at"),
                    source.get("last_checked_at"),
                    source.get("fresh_until"),
                    source.get("notes", ""),
                    source["created_by"],
                    source["created_at"],
                    source["updated_at"],
                ),
            )
            conn.execute(
                """
                INSERT INTO cci_source_revisions (
                    id, source_id, revision_no, snapshot_sha256,
                    snapshot_json, created_by, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    revision["id"],
                    revision["source_id"],
                    int(revision["revision_no"]),
                    revision["snapshot_sha256"],
                    revision["snapshot_json"],
                    revision["created_by"],
                    revision["created_at"],
                ),
            )
            row = conn.execute(
                "SELECT * FROM cci_sources WHERE id = ?",
                (source["id"],),
            ).fetchone()
        return dict(row) if row else {}

    def get_cci_source(self, source_id: str) -> dict[str, Any] | None:
        with self._read() as conn:
            row = conn.execute(
                "SELECT * FROM cci_sources WHERE id = ?",
                (source_id,),
            ).fetchone()
        return dict(row) if row else None

    def list_cci_sources(
        self,
        *,
        access_class: str | None = None,
        health_state: str | None = None,
        freshness_state: str | None = None,
        policy_decision: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        clauses: list[str] = []
        params: list[Any] = []
        for column, value in (
            ("access_class", access_class),
            ("health_state", health_state),
            ("freshness_state", freshness_state),
            ("policy_decision", policy_decision),
        ):
            if value is not None:
                clauses.append(f"{column} = ?")
                params.append(value)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        bounded_limit = max(1, min(int(limit), 200))
        bounded_offset = max(0, int(offset))
        with self._read() as conn:
            total_row = conn.execute(
                "SELECT COUNT(*) FROM cci_sources" + where,  # nosec B608 -- fixed predicates; values parameterized
                tuple(params),
            ).fetchone()
            rows = conn.execute(
                "SELECT * FROM cci_sources"  # nosec B608 -- fixed predicates; values parameterized
                + where
                + " ORDER BY created_at DESC, id LIMIT ? OFFSET ?",  # nosec B608 -- fixed predicates; values parameterized
                (*params, bounded_limit, bounded_offset),
            ).fetchall()
        return [dict(row) for row in rows], int(total_row[0] if total_row else 0)

    def list_cci_source_revisions(self, source_id: str) -> list[dict[str, Any]]:
        with self._read() as conn:
            rows = conn.execute(
                """
                SELECT * FROM cci_source_revisions
                WHERE source_id = ?
                ORDER BY revision_no ASC
                """,
                (source_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def cci_source_summary(self) -> dict[str, Any]:
        with self._read() as conn:
            total = int(conn.execute("SELECT COUNT(*) FROM cci_sources").fetchone()[0])

            def grouped(column: str) -> dict[str, int]:
                rows = conn.execute(
                    f"SELECT {column}, COUNT(*) AS count FROM cci_sources GROUP BY {column}"  # nosec B608 -- column selected only from fixed internal allowlist
                ).fetchall()
                return {str(row[0]): int(row[1]) for row in rows}

            return {
                "total_sources": total,
                "by_access_class": grouped("access_class"),
                "by_health_state": grouped("health_state"),
                "by_freshness_state": grouped("freshness_state"),
                "by_policy_decision": grouped("policy_decision"),
                "schema_version": SCHEMA_VERSION,
            }

    # ------------------------------------------------------------------
    # CCI capability ontology
    # ------------------------------------------------------------------
    def create_cci_capability(
        self,
        capability: dict[str, Any],
        aliases: list[dict[str, Any]],
    ) -> dict[str, Any]:
        with self._write() as conn:
            conn.execute(
                """
                INSERT INTO cci_capabilities (
                    id, natural_key, canonical_name, normalized_name,
                    version, behavior_scope, parent_id, ovp_class_id,
                    immutable_ovp_root, description, created_by,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    capability["id"],
                    capability["natural_key"],
                    capability["canonical_name"],
                    capability["normalized_name"],
                    capability["version"],
                    capability["behavior_scope"],
                    capability.get("parent_id"),
                    capability["ovp_class_id"],
                    int(capability.get("immutable_ovp_root", 0)),
                    capability.get("description", ""),
                    capability["created_by"],
                    capability["created_at"],
                    capability["updated_at"],
                ),
            )
            for alias in aliases:
                conn.execute(
                    """
                    INSERT INTO cci_capability_aliases (
                        id, capability_id, alias, normalized_alias,
                        created_by, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        alias["id"],
                        alias["capability_id"],
                        alias["alias"],
                        alias["normalized_alias"],
                        alias["created_by"],
                        alias["created_at"],
                    ),
                )
            row = conn.execute(
                "SELECT * FROM cci_capabilities WHERE id = ?",
                (capability["id"],),
            ).fetchone()
        return dict(row) if row else {}

    def create_cci_capability_alias(self, alias: dict[str, Any]) -> dict[str, Any]:
        with self._write() as conn:
            conn.execute(
                """
                INSERT INTO cci_capability_aliases (
                    id, capability_id, alias, normalized_alias,
                    created_by, created_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    alias["id"],
                    alias["capability_id"],
                    alias["alias"],
                    alias["normalized_alias"],
                    alias["created_by"],
                    alias["created_at"],
                ),
            )
            row = conn.execute(
                "SELECT * FROM cci_capability_aliases WHERE id = ?",
                (alias["id"],),
            ).fetchone()
        return dict(row) if row else {}

    def get_cci_capability(self, capability_id: str) -> dict[str, Any] | None:
        with self._read() as conn:
            row = conn.execute(
                "SELECT * FROM cci_capabilities WHERE id = ?",
                (capability_id,),
            ).fetchone()
        return dict(row) if row else None

    def find_cci_capabilities_by_normalized_name(
        self,
        normalized_name: str,
    ) -> list[dict[str, Any]]:
        with self._read() as conn:
            rows = conn.execute(
                """
                SELECT * FROM cci_capabilities
                WHERE normalized_name = ?
                ORDER BY immutable_ovp_root DESC, ovp_class_id, id
                """,
                (normalized_name,),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_cci_capability_alias_by_normalized(
        self,
        normalized_alias: str,
    ) -> dict[str, Any] | None:
        with self._read() as conn:
            row = conn.execute(
                """
                SELECT * FROM cci_capability_aliases
                WHERE normalized_alias = ?
                """,
                (normalized_alias,),
            ).fetchone()
        return dict(row) if row else None

    def list_cci_capability_aliases(
        self,
        capability_id: str,
    ) -> list[dict[str, Any]]:
        with self._read() as conn:
            rows = conn.execute(
                """
                SELECT * FROM cci_capability_aliases
                WHERE capability_id = ?
                ORDER BY normalized_alias, id
                """,
                (capability_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def list_cci_capabilities(
        self,
        *,
        ovp_class_id: str | None = None,
        parent_id: str | None = None,
        roots_only: bool = False,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        clauses: list[str] = []
        params: list[Any] = []
        if ovp_class_id is not None:
            clauses.append("ovp_class_id = ?")
            params.append(ovp_class_id)
        if parent_id is not None:
            clauses.append("parent_id = ?")
            params.append(parent_id)
        if roots_only:
            clauses.append("immutable_ovp_root = 1")
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        bounded_limit = max(1, min(int(limit), 200))
        bounded_offset = max(0, int(offset))
        with self._read() as conn:
            total_row = conn.execute(
                "SELECT COUNT(*) FROM cci_capabilities" + where,  # nosec B608 -- fixed predicates; values parameterized
                tuple(params),
            ).fetchone()
            rows = conn.execute(
                "SELECT * FROM cci_capabilities"  # nosec B608 -- fixed predicates; values parameterized
                + where
                + " ORDER BY ovp_class_id, immutable_ovp_root DESC, "
                  "canonical_name, id LIMIT ? OFFSET ?",  # nosec B608 -- fixed predicates; values parameterized
                (*params, bounded_limit, bounded_offset),
            ).fetchall()
        return [dict(row) for row in rows], int(total_row[0] if total_row else 0)

    # ------------------------------------------------------------------
    # CCI evidence, confidence and contradiction graph
    # ------------------------------------------------------------------
    @staticmethod
    def _cci_confidence_band_value(value: float) -> str:
        if value < 0.40:
            return "LOW"
        if value < 0.70:
            return "MODERATE"
        if value < 0.85:
            return "HIGH"
        return "VERY_HIGH"

    def _recompute_cci_claim_conn(
        self,
        conn: sqlite3.Connection,
        claim_id: str,
    ) -> None:
        evidence = conn.execute(
            """
            SELECT confidence, freshness_state
            FROM cci_evidence
            WHERE claim_id = ?
            ORDER BY captured_at, id
            """,
            (claim_id,),
        ).fetchall()
        if not evidence:
            return

        confidence = max(float(row["confidence"]) for row in evidence)
        freshness_values = {str(row["freshness_state"]) for row in evidence}
        if "CURRENT" in freshness_values:
            freshness = "CURRENT"
        elif "STALE" in freshness_values:
            freshness = "STALE"
        elif "EXPIRED" in freshness_values:
            freshness = "EXPIRED"
        else:
            freshness = "UNKNOWN"

        contradiction_rows = conn.execute(
            "SELECT state FROM cci_contradictions WHERE claim_id = ?",
            (claim_id,),
        ).fetchall()
        open_count = sum(1 for row in contradiction_rows if str(row["state"]) == "OPEN")
        if open_count:
            contradiction_state = "OPEN"
            confidence = min(confidence, 0.69)
        elif contradiction_rows:
            contradiction_state = "RESOLVED"
        else:
            contradiction_state = "NONE"

        confidence = round(max(0.0, min(confidence, 1.0)), 4)
        conn.execute(
            """
            UPDATE cci_claims
            SET confidence = ?, confidence_band = ?, freshness_state = ?,
                contradiction_state = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                confidence,
                self._cci_confidence_band_value(confidence),
                freshness,
                contradiction_state,
                _utc_now(),
                claim_id,
            ),
        )

    def create_cci_evidence_import(
        self,
        *,
        claim: dict[str, Any],
        evidence: dict[str, Any],
        contradictions: list[dict[str, Any]],
    ) -> dict[str, str]:
        with self._write() as conn:
            existing_claim = conn.execute(
                "SELECT * FROM cci_claims WHERE natural_key = ?",
                (claim["natural_key"],),
            ).fetchone()
            if existing_claim is None:
                conn.execute(
                    """
                    INSERT INTO cci_claims (
                        id, natural_key, capability_id, statement,
                        normalized_statement, classification, confidence,
                        confidence_band, freshness_state, contradiction_state,
                        supersedes_claim_id, created_by, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        claim["id"],
                        claim["natural_key"],
                        claim["capability_id"],
                        claim["statement"],
                        claim["normalized_statement"],
                        claim["classification"],
                        float(claim["confidence"]),
                        claim["confidence_band"],
                        claim["freshness_state"],
                        claim["contradiction_state"],
                        claim.get("supersedes_claim_id"),
                        claim["created_by"],
                        claim["created_at"],
                        claim["updated_at"],
                    ),
                )
                claim_id = str(claim["id"])
            else:
                claim_id = str(existing_claim["id"])

            conn.execute(
                """
                INSERT INTO cci_evidence (
                    id, natural_key, claim_id, source_id, capability_id,
                    relationship_type, content_sha256, provenance_sha256,
                    source_reference, source_access_class, source_type,
                    license_identifier, source_provenance, extraction_method,
                    content_format, safe_excerpt, redaction_count, sensitivity,
                    confidence, confidence_band, freshness_state, effective_at,
                    captured_at, created_by, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                          ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    evidence["id"],
                    evidence["natural_key"],
                    claim_id,
                    evidence["source_id"],
                    evidence["capability_id"],
                    evidence["relationship_type"],
                    evidence["content_sha256"],
                    evidence["provenance_sha256"],
                    evidence["source_reference"],
                    evidence["source_access_class"],
                    evidence["source_type"],
                    evidence.get("license_identifier", ""),
                    evidence["source_provenance"],
                    evidence["extraction_method"],
                    evidence["content_format"],
                    evidence["safe_excerpt"],
                    int(evidence.get("redaction_count", 0)),
                    evidence["sensitivity"],
                    float(evidence["confidence"]),
                    evidence["confidence_band"],
                    evidence["freshness_state"],
                    evidence.get("effective_at"),
                    evidence["captured_at"],
                    evidence["created_by"],
                    evidence["created_at"],
                ),
            )

            target_claim_ids: set[str] = set()
            for contradiction in contradictions:
                target_id = str(contradiction["claim_id"])
                target_claim_ids.add(target_id)
                conn.execute(
                    """
                    INSERT OR IGNORE INTO cci_contradictions (
                        id, claim_id, contradicting_claim_id, evidence_id,
                        state, rationale, created_by, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        contradiction["id"],
                        target_id,
                        claim_id,
                        evidence["id"],
                        contradiction["state"],
                        contradiction["rationale"],
                        contradiction["created_by"],
                        contradiction["created_at"],
                    ),
                )

            self._recompute_cci_claim_conn(conn, claim_id)
            for target_id in target_claim_ids:
                self._recompute_cci_claim_conn(conn, target_id)

        return {"claim_id": claim_id, "evidence_id": str(evidence["id"])}

    def get_cci_claim(self, claim_id: str) -> dict[str, Any] | None:
        with self._read() as conn:
            row = conn.execute(
                "SELECT * FROM cci_claims WHERE id = ?",
                (claim_id,),
            ).fetchone()
        return dict(row) if row else None

    def get_cci_claim_with_counts(self, claim_id: str) -> dict[str, Any] | None:
        with self._read() as conn:
            row = conn.execute(
                """
                SELECT c.*,
                    (
                        SELECT COUNT(*) FROM cci_evidence e
                        WHERE e.claim_id = c.id
                    ) AS supporting_evidence_count,
                    (
                        SELECT COUNT(*) FROM cci_contradictions x
                        WHERE x.claim_id = c.id AND x.state = 'OPEN'
                    ) AS open_contradiction_count
                FROM cci_claims c
                WHERE c.id = ?
                """,
                (claim_id,),
            ).fetchone()
        return dict(row) if row else None

    def _cci_evidence_join_sql(self) -> str:
        return """
            SELECT e.*,
                c.statement AS statement,
                c.classification AS classification,
                c.confidence AS claim_confidence,
                c.confidence_band AS claim_confidence_band,
                c.freshness_state AS claim_freshness_state,
                c.contradiction_state AS contradiction_state,
                c.supersedes_claim_id AS supersedes_claim_id,
                (
                    SELECT COUNT(*) FROM cci_evidence e2
                    WHERE e2.claim_id = c.id
                ) AS supporting_evidence_count,
                (
                    SELECT COUNT(*) FROM cci_contradictions x
                    WHERE x.claim_id = c.id AND x.state = 'OPEN'
                ) AS open_contradiction_count
            FROM cci_evidence e
            JOIN cci_claims c ON c.id = e.claim_id
        """

    def get_cci_evidence_with_claim(
        self,
        evidence_id: str,
    ) -> dict[str, Any] | None:
        with self._read() as conn:
            row = conn.execute(
                self._cci_evidence_join_sql() + " WHERE e.id = ?",
                (evidence_id,),
            ).fetchone()
        return dict(row) if row else None

    def list_cci_evidence_with_claims(
        self,
        *,
        source_id: str | None = None,
        capability_id: str | None = None,
        classification: str | None = None,
        freshness_state: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        clauses: list[str] = []
        params: list[Any] = []
        if source_id is not None:
            clauses.append("e.source_id = ?")
            params.append(source_id)
        if capability_id is not None:
            clauses.append("e.capability_id = ?")
            params.append(capability_id)
        if classification is not None:
            clauses.append("c.classification = ?")
            params.append(classification)
        if freshness_state is not None:
            clauses.append("e.freshness_state = ?")
            params.append(freshness_state)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        bounded_limit = max(1, min(int(limit), 200))
        bounded_offset = max(0, int(offset))
        base = self._cci_evidence_join_sql()
        with self._read() as conn:
            total = conn.execute(
                "SELECT COUNT(*) FROM cci_evidence e "
                "JOIN cci_claims c ON c.id = e.claim_id" + where,  # nosec B608 -- fixed predicates; values parameterized
                tuple(params),
            ).fetchone()
            rows = conn.execute(
                base
                + where
                + " ORDER BY e.captured_at DESC, e.id LIMIT ? OFFSET ?",
                (*params, bounded_limit, bounded_offset),
            ).fetchall()
        return [dict(row) for row in rows], int(total[0] if total else 0)

    def list_cci_contradictions_by_evidence(
        self,
        evidence_id: str,
    ) -> list[dict[str, Any]]:
        with self._read() as conn:
            rows = conn.execute(
                """
                SELECT * FROM cci_contradictions
                WHERE evidence_id = ?
                ORDER BY created_at, id
                """,
                (evidence_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def list_cci_contradictions_for_claim(
        self,
        claim_id: str,
        *,
        include_as_contradicting: bool = False,
    ) -> list[dict[str, Any]]:
        with self._read() as conn:
            if include_as_contradicting:
                rows = conn.execute(
                    """
                    SELECT * FROM cci_contradictions
                    WHERE claim_id = ? OR contradicting_claim_id = ?
                    ORDER BY created_at, id
                    """,
                    (claim_id, claim_id),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM cci_contradictions
                    WHERE claim_id = ?
                    ORDER BY created_at, id
                    """,
                    (claim_id,),
                ).fetchall()
        return [dict(row) for row in rows]

    def get_cci_contradiction(
        self,
        contradiction_id: str,
    ) -> dict[str, Any] | None:
        with self._read() as conn:
            row = conn.execute(
                "SELECT * FROM cci_contradictions WHERE id = ?",
                (contradiction_id,),
            ).fetchone()
        return dict(row) if row else None

    def resolve_cci_contradiction(
        self,
        contradiction_id: str,
        *,
        resolution_evidence_id: str,
        rationale: str,
        actor: str,
        resolved_at: str,
    ) -> dict[str, Any]:
        with self._write() as conn:
            current = conn.execute(
                "SELECT * FROM cci_contradictions WHERE id = ?",
                (contradiction_id,),
            ).fetchone()
            if current is None:
                return {}
            cursor = conn.execute(
                """
                UPDATE cci_contradictions
                SET state = 'RESOLVED', resolution_rationale = ?,
                    resolved_by_evidence_id = ?, resolved_by = ?, resolved_at = ?
                WHERE id = ? AND state = 'OPEN'
                """,
                (
                    rationale,
                    resolution_evidence_id,
                    actor,
                    resolved_at,
                    contradiction_id,
                ),
            )
            if cursor.rowcount != 1:
                raise ValueError("Contradiction could not be resolved atomically.")
            self._recompute_cci_claim_conn(conn, str(current["claim_id"]))
            row = conn.execute(
                "SELECT * FROM cci_contradictions WHERE id = ?",
                (contradiction_id,),
            ).fetchone()
        return dict(row) if row else {}

    # ------------------------------------------------------------------
    # CCI capability mappings
    # ------------------------------------------------------------------
    def create_cci_mapping(self, mapping: dict[str, Any]) -> dict[str, Any]:
        with self._write() as conn:
            conn.execute(
                """
                INSERT INTO cci_mappings (
                    id, natural_key, reference_capability_id,
                    reference_ovp_class_id, breachsignal_capability_ids_json,
                    breachsignal_ovp_class_ids_json, verdict, confidence,
                    confidence_band, freshness_state,
                    material_contradiction_open,
                    supporting_evidence_ids_json,
                    contradicting_evidence_ids_json, benchmark_ids_json,
                    dimensions_json, dimension_explanation,
                    enrichment_plan_json, supersedes_mapping_id,
                    created_by, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    mapping["id"],
                    mapping["natural_key"],
                    mapping["reference_capability_id"],
                    mapping["reference_ovp_class_id"],
                    mapping["breachsignal_capability_ids_json"],
                    mapping["breachsignal_ovp_class_ids_json"],
                    mapping["verdict"],
                    float(mapping["confidence"]),
                    mapping["confidence_band"],
                    mapping["freshness_state"],
                    int(mapping["material_contradiction_open"]),
                    mapping["supporting_evidence_ids_json"],
                    mapping["contradicting_evidence_ids_json"],
                    mapping.get("benchmark_ids_json", "[]"),
                    mapping["dimensions_json"],
                    mapping["dimension_explanation"],
                    mapping["enrichment_plan_json"],
                    mapping.get("supersedes_mapping_id"),
                    mapping["created_by"],
                    mapping["created_at"],
                ),
            )
            row = conn.execute(
                "SELECT * FROM cci_mappings WHERE id = ?",
                (mapping["id"],),
            ).fetchone()
        return dict(row) if row else {}

    def get_cci_mapping(self, mapping_id: str) -> dict[str, Any] | None:
        with self._read() as conn:
            row = conn.execute(
                "SELECT * FROM cci_mappings WHERE id = ?",
                (mapping_id,),
            ).fetchone()
        return dict(row) if row else None

    def list_cci_mappings(
        self,
        *,
        verdict: str | None = None,
        reference_capability_id: str | None = None,
        active_only: bool = True,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        clauses: list[str] = []
        params: list[Any] = []
        if verdict is not None:
            clauses.append("m.verdict = ?")
            params.append(verdict)
        if reference_capability_id is not None:
            clauses.append("m.reference_capability_id = ?")
            params.append(reference_capability_id)
        if active_only:
            clauses.append(
                "NOT EXISTS (SELECT 1 FROM cci_mappings newer "
                "WHERE newer.supersedes_mapping_id = m.id)"
            )
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        bounded_limit = max(1, min(int(limit), 200))
        bounded_offset = max(0, int(offset))
        with self._read() as conn:
            total_row = conn.execute(
                "SELECT COUNT(*) FROM cci_mappings m" + where,  # nosec B608 -- fixed predicates; values parameterized
                tuple(params),
            ).fetchone()
            rows = conn.execute(
                "SELECT m.* FROM cci_mappings m"  # nosec B608 -- fixed predicates; values parameterized
                + where
                + " ORDER BY m.created_at DESC, m.id LIMIT ? OFFSET ?",  # nosec B608 -- fixed predicates; values parameterized
                (*params, bounded_limit, bounded_offset),
            ).fetchall()
        return [dict(row) for row in rows], int(total_row[0] if total_row else 0)

    def cci_mapping_summary(self) -> dict[str, Any]:
        with self._read() as conn:
            total = int(conn.execute("SELECT COUNT(*) FROM cci_mappings").fetchone()[0])
            active = int(
                conn.execute(
                    """
                    SELECT COUNT(*) FROM cci_mappings m
                    WHERE NOT EXISTS (
                        SELECT 1 FROM cci_mappings newer
                        WHERE newer.supersedes_mapping_id = m.id
                    )
                    """
                ).fetchone()[0]
            )
            rows = conn.execute(
                """
                SELECT verdict, COUNT(*) AS count
                FROM cci_mappings m
                WHERE NOT EXISTS (
                    SELECT 1 FROM cci_mappings newer
                    WHERE newer.supersedes_mapping_id = m.id
                )
                GROUP BY verdict
                ORDER BY verdict
                """
            ).fetchall()
        return {
            "total_mappings": total,
            "active_mappings": active,
            "by_verdict": {str(row[0]): int(row[1]) for row in rows},
        }

    # ------------------------------------------------------------------
    # SQLite integrity check
    # ------------------------------------------------------------------
    def integrity_check(self) -> dict[str, Any]:
        with self._read() as conn:
            row = conn.execute("PRAGMA integrity_check").fetchone()
            foreign_key_check = conn.execute("PRAGMA foreign_key_check").fetchall()
        return {
            "integrity": str(row[0]) if row else "unknown",
            "foreign_key_violations": [dict(r) for r in foreign_key_check],
            "valid": str(row[0]) == "ok" if row else False,
            "foreign_key_valid": len(foreign_key_check) == 0,
        }

    # ------------------------------------------------------------------
    # Backup / Restore
    # ------------------------------------------------------------------
    def backup(
        self,
        backup_dir: Path | str,
        evidence_dir: Path | str | None = None,
        reports_dir: Path | str | None = None,
        config_path: Path | str | None = None,
    ) -> dict[str, Any]:
        """Create a consistent backup of the SQLite database and local files.

        Uses SQLite's online backup API to produce a consistent snapshot
        even while the database is in use. WAL files are checkpointed first.
        """
        import shutil

        backup_root = Path(backup_dir)
        backup_root.mkdir(parents=True, exist_ok=True)

        timestamp = _utc_now()
        backup_id = f"backup-{timestamp.replace(':', '').replace('-', '').replace('.', '')}"

        # Get settings for manifest
        from backend.config import load_settings
        settings = load_settings()

        # Checkpoint WAL before backup for consistency. A checkpoint must
        # run outside an explicit write transaction to avoid SQLITE_LOCKED.
        checkpoint_conn = self._connect()
        try:
            checkpoint_conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        finally:
            checkpoint_conn.close()

        # Backup the SQLite database using SQLite's online backup API
        source = sqlite3.connect(str(self.path))
        dest_path = backup_root / "breachsignal.db"
        dest = sqlite3.connect(str(dest_path))
        try:
            source.backup(dest)
        finally:
            dest.close()
            source.close()

        # Verify the backup
        integrity = self.__class__(dest_path, self.audit_log_path).integrity_check()

        # Collect additional files
        backed_files: list[dict[str, str]] = []

        def _add_file(label: str, src_path: Path | str | None) -> None:
            if not src_path:
                return
            src = Path(src_path)
            if not src.exists():
                return
            if src.is_file():
                dst = backup_root / label
                shutil.copy2(src, dst)
                backed_files.append({
                    "label": label,
                    "path": str(dst),
                    "sha256": _sha256_file(dst),
                })
            elif src.is_dir():
                for f in src.rglob("*"):
                    if f.is_file():
                        rel = f.relative_to(src)
                        dst = backup_root / label / rel
                        dst.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(f, dst)
                        backed_files.append({
                            "label": str(label / rel),
                            "path": str(dst),
                            "sha256": _sha256_file(dst),
                        })

        _add_file("audit.jsonl", self.audit_log_path)
        _add_file("evidence", evidence_dir)
        _add_file("reports", reports_dir)
        _add_file("config", config_path or settings.db_path.parent / ".env")

        # Write manifest
        manifest = {
            "backup_id": backup_id,
            "timestamp": timestamp,
            "application": settings.app_name,
            "application_version": settings.version,
            "schema_version": settings.__dict__.get("__dataclass_fields__", {}),
            "database_integrity": integrity,
            "files": backed_files,
        }
        manifest_path = backup_root / "manifest.json"
        manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False))

        return {
            "backup_id": backup_id,
            "timestamp": timestamp,
            "backup_dir": str(backup_root),
            "manifest": manifest,
            "integrity": integrity,
        }

    def verify_backup(self, backup_dir: Path | str) -> dict[str, Any]:
        """Verify a backup directory: manifest, hashes, database integrity."""

        backup_root = Path(backup_dir)
        manifest_path = backup_root / "manifest.json"

        if not manifest_path.exists():
            return {"valid": False, "error": "manifest.json not found"}

        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

        errors: list[str] = []

        # Verify file hashes
        for file_info in manifest.get("files", []):
            fpath = Path(file_info["path"])
            if not fpath.exists():
                errors.append(f"Missing file: {file_info['label']}")
                continue
            actual_hash = _sha256_file(fpath)
            if actual_hash != file_info.get("sha256"):
                errors.append(f"Hash mismatch: {file_info['label']}")

        # Verify database integrity
        db_path = backup_root / "breachsignal.db"
        if db_path.exists():
            integrity = self.__class__(db_path, backup_root / "audit.jsonl").integrity_check()
            if not integrity["valid"]:
                errors.append(f"Database integrity check failed: {integrity['integrity']}")
        else:
            errors.append("Missing breachsignal.db")

        return {
            "valid": len(errors) == 0,
            "errors": errors,
            "manifest": manifest,
        }

    def restore(self, backup_dir: Path | str, target_db: Path | str | None = None) -> dict[str, Any]:
        """Restore from a verified backup.

        Verifies the backup first, then restores the database and files.
        """
        import shutil

        backup_root = Path(backup_dir)

        # Verify first
        verification = self.verify_backup(backup_dir)
        if not verification["valid"]:
            return {
                "restored": False,
                "error": "Backup verification failed",
                "details": verification,
            }

        target = Path(target_db) if target_db else self.path
        target.parent.mkdir(parents=True, exist_ok=True)

        # Restore database
        src_db = backup_root / "breachsignal.db"
        if src_db.exists():
            shutil.copy2(src_db, target)

        # Restore audit log
        src_audit = backup_root / "audit.jsonl"
        if src_audit.exists():
            dst_audit = target.parent / "audit.jsonl"
            shutil.copy2(src_audit, dst_audit)

        # Re-initialize to ensure schema is up to date
        self.__init__(target, target.parent / "audit.jsonl")  # type: ignore[misc]
        self.init()

        return {
            "restored": True,
            "backup_id": verification["manifest"].get("backup_id"),
            "target_db": str(target),
        }

    # ------------------------------------------------------------------
    # Dashboard metrics
    # ------------------------------------------------------------------
    def stats(self) -> dict[str, Any]:
        with self._read() as conn:

            def scalar(sql: str, params: tuple[Any, ...] = ()) -> Any:
                row = conn.execute(sql, params).fetchone()
                return row[0] if row else 0

            total_threats = scalar("SELECT COUNT(*) FROM threats")
            live_findings = scalar("SELECT COUNT(*) FROM threats WHERE data_origin = 'LIVE'")
            manual_findings = scalar("SELECT COUNT(*) FROM threats WHERE data_origin = 'MANUAL'")
            simulated = scalar("SELECT COUNT(*) FROM threats WHERE data_origin = 'SIMULATED'")
            critical_open = scalar(
                "SELECT COUNT(*) FROM threats WHERE severity = 'CRITICAL' "
                "AND data_origin <> 'SIMULATED' AND status NOT LIKE 'REMEDIATED%'"
            )
            high_open = scalar(
                "SELECT COUNT(*) FROM threats WHERE severity = 'HIGH' "
                "AND data_origin <> 'SIMULATED' AND status NOT LIKE 'REMEDIATED%'"
            )
            neutralized = scalar("SELECT COUNT(*) FROM threats WHERE status LIKE 'REMEDIATED%'")
            assets = scalar("SELECT COUNT(*) FROM assets")
            verified_assets = scalar(
                "SELECT COUNT(*) FROM assets WHERE verification_status = 'VERIFIED'"
            )
            stealers = scalar("SELECT COUNT(*) FROM stealers")
            active_sessions = scalar("SELECT COUNT(*) FROM stealers WHERE has_active_session = 1")
            iab = scalar("SELECT COUNT(*) FROM iab_listings")
            dlq = scalar("SELECT COUNT(*) FROM dlq_tasks WHERE status = 'DEAD_LETTER'")
            avg_risk = (
                scalar("SELECT ROUND(AVG(risk_score), 1) FROM threats WHERE data_origin = 'LIVE'")
                or 0.0
            )
            max_risk = (
                scalar("SELECT ROUND(MAX(risk_score), 1) FROM threats WHERE data_origin = 'LIVE'")
                or 0.0
            )
            audit_entries = scalar("SELECT COUNT(*) FROM audit_logs")

        return {
            "platform_summary": {
                "active_assets_count": int(assets),
                "verified_assets_count": int(verified_assets),
                "unresolved_critical_alerts": int(critical_open),
                "high_alerts": int(high_open),
                "total_stealer_identities": int(stealers),
                "active_iab_corporate_bids": int(iab),
                "total_threats": int(total_threats),
                "neutralized": int(neutralized),
            },
            "shock_metrics": {
                "stealer_credentials_tracked": int(stealers),
                "active_sessions": int(active_sessions),
                "iab_listings": int(iab),
                "monitored_assets": int(assets),
                "average_risk_score": float(avg_risk),
                "max_risk_score": float(max_risk),
                "audit_entries": int(audit_entries),
                "dlq_pending": int(dlq),
            },
            "data_quality": {
                "live_findings": int(live_findings),
                "manual_findings": int(manual_findings),
                "simulated_findings": int(simulated),
                "total_findings": int(total_threats),
                "simulated_share": round((simulated / total_threats) * 100, 1)
                if total_threats
                else 0.0,
            },
        }


def _sha256_file(path: Path) -> str:
    """Compute SHA-256 hash of a file."""
    import hashlib

    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()
