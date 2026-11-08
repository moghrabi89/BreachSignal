"""CCI Phase 5 deterministic benchmark registry and local fixture runner."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import UTC, datetime
from statistics import fmean
from typing import Any

from backend.cci.contracts import (
    BenchmarkDefinition,
    BenchmarkDefinitionCreate,
    BenchmarkDefinitionPage,
    BenchmarkDirection,
    BenchmarkOutcome,
    BenchmarkResult,
    BenchmarkRun,
    BenchmarkRunPage,
    BenchmarkRunRequest,
    BenchmarkRunStatus,
    BenchmarkSummary,
)
from backend.database import SCHEMA_VERSION, Database


class BenchmarkConflictError(ValueError):
    pass


class BenchmarkReferenceError(ValueError):
    pass


class BenchmarkPolicyError(ValueError):
    pass


def _canonical_json(payload: Any) -> str:
    return json.dumps(
        payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    )


def _sha256(payload: Any) -> str:
    return hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


class BenchmarkRegistryService:
    """Network-free, command-free deterministic fixture benchmark service."""

    def __init__(self, db: Database) -> None:
        self.db = db

    @staticmethod
    def _now() -> str:
        return datetime.now(UTC).isoformat()

    @staticmethod
    def _definition(row: dict[str, Any]) -> BenchmarkDefinition:
        return BenchmarkDefinition(
            id=str(row["id"]),
            natural_key=str(row["natural_key"]),
            name=str(row["name"]),
            reference_capability_id=str(row["reference_capability_id"]),
            breachsignal_capability_id=str(row["breachsignal_capability_id"]),
            dimension=str(row["dimension"]),
            direction=str(row["direction"]),
            tolerance=float(row["tolerance"]),
            expected_outcome=str(row["expected_outcome"]),
            fixture_id=str(row["fixture_id"]),
            fixture_version=int(row["fixture_version"]),
            fixture_sha256=str(row["fixture_sha256"]),
            sample_count=int(row["sample_count"]),
            unit=str(row["unit"]),
            config_sha256=str(row["config_sha256"]),
            scope_note=str(row["scope_note"]),
            created_by=str(row["created_by"]),
            created_at=str(row["created_at"]),
        )

    @staticmethod
    def _result(row: dict[str, Any]) -> BenchmarkResult:
        return BenchmarkResult(
            outcome=str(row["outcome"]),
            reference_value=float(row["reference_value"]),
            breachsignal_value=float(row["breachsignal_value"]),
            delta=float(row["delta"]),
            tolerance=float(row["tolerance"]),
            expected_outcome=str(row["expected_outcome"]),
            expected_outcome_match=bool(row["expected_outcome_match"]),
            result_sha256=str(row["result_sha256"]),
        )

    @classmethod
    def _run(cls, run: dict[str, Any], result: dict[str, Any]) -> BenchmarkRun:
        reproduced = (
            str(run["reproduced_against_run_id"])
            if run["reproduced_against_run_id"] is not None
            else None
        )
        return BenchmarkRun(
            id=str(run["id"]),
            benchmark_id=str(run["benchmark_id"]),
            idempotency_key=str(run["idempotency_key"]),
            status=str(run["status"]),
            config_sha256=str(run["config_sha256"]),
            result_sha256=str(run["result_sha256"]),
            reproduced_against_run_id=reproduced,
            reproducible=reproduced is not None,
            result=cls._result(result),
            created_by=str(run["created_by"]),
            created_at=str(run["created_at"]),
            completed_at=str(run["completed_at"]),
        )

    def register(
        self, payload: BenchmarkDefinitionCreate, *, actor: str
    ) -> BenchmarkDefinition:
        reference = self.db.get_cci_capability(payload.reference_capability_id)
        breachsignal = self.db.get_cci_capability(payload.breachsignal_capability_id)
        if reference is None:
            raise BenchmarkReferenceError("Reference capability does not exist.")
        if breachsignal is None:
            raise BenchmarkReferenceError("BreachSignal capability does not exist.")
        if bool(reference["immutable_ovp_root"]):
            raise BenchmarkPolicyError(
                "Reference benchmark capability must be an additive reference capability."
            )
        if payload.reference_capability_id == payload.breachsignal_capability_id:
            raise BenchmarkPolicyError("A benchmark cannot compare a capability to itself.")

        fixture_payload = {
            "fixture_id": payload.fixture.fixture_id,
            "fixture_version": payload.fixture.fixture_version,
            "reference_samples": [
                float(value) for value in payload.fixture.reference_samples
            ],
            "breachsignal_samples": [
                float(value) for value in payload.fixture.breachsignal_samples
            ],
            "unit": payload.fixture.unit,
        }
        fixture_sha = _sha256(fixture_payload)
        config_payload = {
            "statistic": "ARITHMETIC_MEAN",
            "direction": payload.direction.value,
            "tolerance": float(payload.tolerance),
        }
        config_sha = _sha256(config_payload)
        identity = {
            "reference_capability_id": payload.reference_capability_id,
            "breachsignal_capability_id": payload.breachsignal_capability_id,
            "dimension": payload.dimension.value,
            "fixture_sha256": fixture_sha,
            "config_sha256": config_sha,
            "expected_outcome": payload.expected_outcome.value,
        }
        natural_key = _sha256(identity)
        benchmark_id = f"cci-bench-{natural_key[:20]}"
        now = self._now()

        with self.db._write() as conn:
            existing_fixture = conn.execute(
                """
                SELECT fixture_sha256 FROM cci_benchmark_definitions
                WHERE fixture_id = ? AND fixture_version = ? LIMIT 1
                """,
                (payload.fixture.fixture_id, payload.fixture.fixture_version),
            ).fetchone()
            if (
                existing_fixture is not None
                and str(existing_fixture["fixture_sha256"]) != fixture_sha
            ):
                raise BenchmarkConflictError(
                    "Fixture ID/version is immutable and bound to different content."
                )
            try:
                conn.execute(
                    """
                    INSERT INTO cci_benchmark_definitions (
                        id,natural_key,name,reference_capability_id,
                        breachsignal_capability_id,dimension,direction,tolerance,
                        expected_outcome,fixture_id,fixture_version,fixture_sha256,
                        fixture_json,sample_count,unit,config_sha256,scope_note,
                        created_by,created_at
                    ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                    """,
                    (
                        benchmark_id,natural_key,payload.name,
                        payload.reference_capability_id,
                        payload.breachsignal_capability_id,payload.dimension.value,
                        payload.direction.value,float(payload.tolerance),
                        payload.expected_outcome.value,payload.fixture.fixture_id,
                        payload.fixture.fixture_version,fixture_sha,
                        _canonical_json(fixture_payload),
                        len(payload.fixture.reference_samples),payload.fixture.unit,
                        config_sha,payload.scope_note,actor,now,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise BenchmarkConflictError(
                    "Benchmark definition identity already exists."
                ) from exc
            row=conn.execute(
                "SELECT * FROM cci_benchmark_definitions WHERE id=?",(benchmark_id,)
            ).fetchone()
        if row is None:
            raise BenchmarkConflictError("Benchmark definition was not persisted.")
        return self._definition(dict(row))

    def get(self, benchmark_id: str) -> BenchmarkDefinition | None:
        with self.db._read() as conn:
            row=conn.execute(
                "SELECT * FROM cci_benchmark_definitions WHERE id=?",(benchmark_id,)
            ).fetchone()
        return self._definition(dict(row)) if row else None

    def _definition_row(self, benchmark_id: str) -> dict[str, Any] | None:
        with self.db._read() as conn:
            row=conn.execute(
                "SELECT * FROM cci_benchmark_definitions WHERE id=?",(benchmark_id,)
            ).fetchone()
        return dict(row) if row else None

    @staticmethod
    def _outcome(
        reference_value: float, breachsignal_value: float, *,
        direction: BenchmarkDirection, tolerance: float,
    ) -> BenchmarkOutcome:
        delta=breachsignal_value-reference_value
        if abs(delta) <= tolerance:
            return BenchmarkOutcome.EQUIVALENT
        if direction == BenchmarkDirection.HIGHER_IS_BETTER:
            return (
                BenchmarkOutcome.BREACHSIGNAL_SUPERIOR
                if delta > tolerance else BenchmarkOutcome.REFERENCE_SUPERIOR
            )
        return (
            BenchmarkOutcome.BREACHSIGNAL_SUPERIOR
            if delta < -tolerance else BenchmarkOutcome.REFERENCE_SUPERIOR
        )

    def run(
        self, benchmark_id: str, payload: BenchmarkRunRequest, *, actor: str
    ) -> BenchmarkRun:
        definition=self._definition_row(benchmark_id)
        if definition is None:
            raise BenchmarkReferenceError("Benchmark definition does not exist.")
        fixture=json.loads(str(definition["fixture_json"]))
        reference_samples=[float(v) for v in fixture["reference_samples"]]
        breachsignal_samples=[float(v) for v in fixture["breachsignal_samples"]]
        if not reference_samples or len(reference_samples) != len(breachsignal_samples):
            raise BenchmarkPolicyError("Persisted benchmark fixture is invalid.")

        reference_value=round(float(fmean(reference_samples)),8)
        breachsignal_value=round(float(fmean(breachsignal_samples)),8)
        delta=round(breachsignal_value-reference_value,8)
        tolerance=float(definition["tolerance"])
        outcome=self._outcome(
            reference_value,breachsignal_value,
            direction=BenchmarkDirection(str(definition["direction"])),
            tolerance=tolerance,
        )
        expected=BenchmarkOutcome(str(definition["expected_outcome"]))
        expected_match=outcome == expected
        result_payload={
            "benchmark_id":benchmark_id,
            "fixture_sha256":str(definition["fixture_sha256"]),
            "config_sha256":str(definition["config_sha256"]),
            "statistic":"ARITHMETIC_MEAN",
            "reference_value":reference_value,
            "breachsignal_value":breachsignal_value,
            "delta":delta,"tolerance":tolerance,"outcome":outcome.value,
            "expected_outcome":expected.value,
            "expected_outcome_match":expected_match,
        }
        result_sha=_sha256(result_payload)
        run_key=_sha256(
            {"benchmark_id":benchmark_id,"idempotency_key":payload.idempotency_key}
        )
        run_id=f"cci-brun-{run_key[:20]}"
        now=self._now()

        with self.db._write() as conn:
            existing=conn.execute(
                """
                SELECT * FROM cci_benchmark_runs
                WHERE benchmark_id=? AND idempotency_key=?
                """,(benchmark_id,payload.idempotency_key)
            ).fetchone()
            if existing is not None:
                result=conn.execute(
                    "SELECT * FROM cci_benchmark_results WHERE run_id=?",
                    (str(existing["id"]),)
                ).fetchone()
                if result is None:
                    raise BenchmarkConflictError("Persisted run has no result.")
                return self._run(dict(existing),dict(result))

            prior=conn.execute(
                """
                SELECT r.id FROM cci_benchmark_runs r
                JOIN cci_benchmark_results x ON x.run_id=r.id
                WHERE r.benchmark_id=? AND x.result_sha256=?
                ORDER BY r.created_at ASC,r.id ASC LIMIT 1
                """,(benchmark_id,result_sha)
            ).fetchone()
            reproduced=str(prior["id"]) if prior is not None else None
            status=(
                BenchmarkRunStatus.COMPLETED
                if expected_match else BenchmarkRunStatus.EXPECTATION_MISMATCH
            )
            conn.execute(
                """
                INSERT INTO cci_benchmark_runs (
                    id,benchmark_id,idempotency_key,status,config_sha256,
                    result_sha256,reproduced_against_run_id,created_by,
                    created_at,completed_at
                ) VALUES (?,?,?,?,?,?,?,?,?,?)
                """,
                (run_id,benchmark_id,payload.idempotency_key,status.value,
                 str(definition["config_sha256"]),result_sha,reproduced,
                 actor,now,now)
            )
            conn.execute(
                """
                INSERT INTO cci_benchmark_results (
                    run_id,benchmark_id,outcome,reference_value,
                    breachsignal_value,delta,tolerance,expected_outcome,
                    expected_outcome_match,result_json,result_sha256,created_at
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (run_id,benchmark_id,outcome.value,reference_value,
                 breachsignal_value,delta,tolerance,expected.value,
                 int(expected_match),_canonical_json(result_payload),
                 result_sha,now)
            )
            rr=conn.execute(
                "SELECT * FROM cci_benchmark_runs WHERE id=?",(run_id,)
            ).fetchone()
            xr=conn.execute(
                "SELECT * FROM cci_benchmark_results WHERE run_id=?",(run_id,)
            ).fetchone()
        if rr is None or xr is None:
            raise BenchmarkConflictError("Benchmark run was not persisted atomically.")
        return self._run(dict(rr),dict(xr))

    def get_run(self, run_id: str) -> BenchmarkRun | None:
        with self.db._read() as conn:
            run=conn.execute(
                "SELECT * FROM cci_benchmark_runs WHERE id=?",(run_id,)
            ).fetchone()
            if run is None:
                return None
            result=conn.execute(
                "SELECT * FROM cci_benchmark_results WHERE run_id=?",(run_id,)
            ).fetchone()
        if result is None:
            raise BenchmarkConflictError("Persisted run has no result.")
        return self._run(dict(run),dict(result))

    def list(
        self, *, dimension: str | None=None, limit: int=100, offset: int=0
    ) -> BenchmarkDefinitionPage:
        clauses = []
        params: list[Any] = []
        if dimension is not None:
            clauses.append("dimension=?")
            params.append(dimension)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        limit = max(1, min(int(limit), 200))
        offset = max(0, int(offset))
        with self.db._read() as conn:
            if dimension is None:
                total = int(
                    conn.execute(
                        "SELECT COUNT(*) FROM cci_benchmark_definitions"
                    ).fetchone()[0]
                )
                rows = conn.execute(
                    """
                    SELECT * FROM cci_benchmark_definitions
                    ORDER BY created_at DESC, id LIMIT ? OFFSET ?
                    """,
                    (limit, offset),
                ).fetchall()
            else:
                total = int(
                    conn.execute(
                        """
                        SELECT COUNT(*) FROM cci_benchmark_definitions
                        WHERE dimension = ?
                        """,
                        (dimension,),
                    ).fetchone()[0]
                )
                rows = conn.execute(
                    """
                    SELECT * FROM cci_benchmark_definitions
                    WHERE dimension = ?
                    ORDER BY created_at DESC, id LIMIT ? OFFSET ?
                    """,
                    (dimension, limit, offset),
                ).fetchall()
        return BenchmarkDefinitionPage(
            items=[self._definition(dict(r)) for r in rows],
            total=total,limit=limit,offset=offset,
        )

    def list_runs(
        self, *, benchmark_id: str | None=None, limit: int=100, offset: int=0
    ) -> BenchmarkRunPage:
        clauses = []
        params: list[Any] = []
        if benchmark_id is not None:
            clauses.append("r.benchmark_id=?")
            params.append(benchmark_id)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        limit = max(1, min(int(limit), 200))
        offset = max(0, int(offset))
        with self.db._read() as conn:
            if benchmark_id is None:
                total = int(
                    conn.execute(
                        "SELECT COUNT(*) FROM cci_benchmark_runs"
                    ).fetchone()[0]
                )
                rows = conn.execute(
                    """
                    SELECT r.*, x.outcome, x.reference_value, x.breachsignal_value,
                           x.delta, x.tolerance, x.expected_outcome,
                           x.expected_outcome_match,
                           x.result_sha256 AS x_result_sha256
                    FROM cci_benchmark_runs r
                    JOIN cci_benchmark_results x ON x.run_id = r.id
                    ORDER BY r.created_at DESC, r.id LIMIT ? OFFSET ?
                    """,
                    (limit, offset),
                ).fetchall()
            else:
                total = int(
                    conn.execute(
                        """
                        SELECT COUNT(*) FROM cci_benchmark_runs
                        WHERE benchmark_id = ?
                        """,
                        (benchmark_id,),
                    ).fetchone()[0]
                )
                rows = conn.execute(
                    """
                    SELECT r.*, x.outcome, x.reference_value, x.breachsignal_value,
                           x.delta, x.tolerance, x.expected_outcome,
                           x.expected_outcome_match,
                           x.result_sha256 AS x_result_sha256
                    FROM cci_benchmark_runs r
                    JOIN cci_benchmark_results x ON x.run_id = r.id
                    WHERE r.benchmark_id = ?
                    ORDER BY r.created_at DESC, r.id LIMIT ? OFFSET ?
                    """,
                    (benchmark_id, limit, offset),
                ).fetchall()
        items=[]
        for row in rows:
            d=dict(row)
            result={
                "outcome":d["outcome"],"reference_value":d["reference_value"],
                "breachsignal_value":d["breachsignal_value"],"delta":d["delta"],
                "tolerance":d["tolerance"],"expected_outcome":d["expected_outcome"],
                "expected_outcome_match":d["expected_outcome_match"],
                "result_sha256":d["x_result_sha256"],
            }
            items.append(self._run(d,result))
        return BenchmarkRunPage(items=items,total=total,limit=limit,offset=offset)

    def summary(self) -> BenchmarkSummary:
        with self.db._read() as conn:
            definitions=int(conn.execute(
                "SELECT COUNT(*) FROM cci_benchmark_definitions"
            ).fetchone()[0])
            runs=int(conn.execute(
                "SELECT COUNT(*) FROM cci_benchmark_runs"
            ).fetchone()[0])
            reproduced=int(conn.execute(
                """
                SELECT COUNT(*) FROM cci_benchmark_runs
                WHERE reproduced_against_run_id IS NOT NULL
                """
            ).fetchone()[0])
            mismatches=int(conn.execute(
                """
                SELECT COUNT(*) FROM cci_benchmark_runs
                WHERE status='EXPECTATION_MISMATCH'
                """
            ).fetchone()[0])
            outcomes=conn.execute(
                """
                SELECT outcome,COUNT(*) FROM cci_benchmark_results
                GROUP BY outcome ORDER BY outcome
                """
            ).fetchall()
        return BenchmarkSummary(
            total_definitions=definitions,total_runs=runs,
            reproducible_runs=reproduced,expectation_mismatches=mismatches,
            by_outcome={str(r[0]):int(r[1]) for r in outcomes},
            schema_version=SCHEMA_VERSION,
        )
