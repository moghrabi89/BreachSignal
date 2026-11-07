"""Workflow Invariant Extractor for BreachSignal Business Logic Validation v1.

Phase A2 analyzes mapped application workflows, input surfaces, transitions, and explicit
metadata to extract candidate business rules and workflow invariants with strict classifications:
- OBSERVED: Directly observed in successful workflow executions.
- DECLARED: Explicitly declared in specifications, contracts, or test fixtures.
- INFERRED: Derived deterministically from transition sequences, parameters, and roles.
- UNVERIFIED: Hypothetical invariants requiring active validation.
"""

from __future__ import annotations

import re
from typing import Any

from backend.adaptive.business_logic_contracts import (
    BusinessRuleType,
    InvariantStatus,
    WorkflowInvariant,
)
from backend.adaptive.input_surface import InputSurface
from backend.adaptive.workflow import Workflow

_QUANTITY_PARAM_RE = re.compile(r"(^|_)(quantity|qty|amount|count|units|items)($|_)", re.IGNORECASE)
_LIMIT_PARAM_RE = re.compile(r"(^|_)(discount|rate|percent|percentage|reduction|rebate)($|_)", re.IGNORECASE)
_SINGLE_USE_PARAM_RE = re.compile(r"(^|_)(coupon|voucher|promo|gift_code|token|nonce)($|_)", re.IGNORECASE)
_APPROVAL_ROUTE_RE = re.compile(r"(approve|reject|authorize|sign-off|review)", re.IGNORECASE)


class WorkflowInvariantExtractor:
    """Extracts, categorizes, and classifies workflow invariants."""

    def __init__(self) -> None:
        pass

    def extract_from_workflow(self, workflow: Workflow) -> list[WorkflowInvariant]:
        """Derive sequence, prerequisite, role, and approval invariants from a workflow."""
        invariants: list[WorkflowInvariant] = []

        # Sort nodes by step index if available
        sorted_nodes = sorted(workflow.nodes.values(), key=lambda n: n.step_index)

        # 1. Sequential and prerequisite invariants
        for i in range(len(sorted_nodes) - 1):
            curr_node = sorted_nodes[i]
            next_node = sorted_nodes[i + 1]

            inv_seq = WorkflowInvariant.create(
                rule_type=BusinessRuleType.SEQUENCE,
                target_operation=next_node.state.route,
                description=f"Step {next_node.state.name} must follow step {curr_node.state.name} in sequence",
                workflow_id=workflow.workflow_id,
                prerequisite_operation=curr_node.state.route,
                status=InvariantStatus.INFERRED,
                metadata={"source_step": curr_node.step_index, "target_step": next_node.step_index},
            )
            invariants.append(inv_seq)

            inv_prereq = WorkflowInvariant.create(
                rule_type=BusinessRuleType.PREREQUISITE,
                target_operation=next_node.state.route,
                description=f"Operation at {next_node.state.route} requires prior completion of {curr_node.state.route}",
                workflow_id=workflow.workflow_id,
                prerequisite_operation=curr_node.state.route,
                status=InvariantStatus.INFERRED,
            )
            invariants.append(inv_prereq)

        # 2. Transition-level invariants (Role and State)
        for t in workflow.transitions:
            if t.persona_role and t.persona_role != "ANONYMOUS":
                inv_role = WorkflowInvariant.create(
                    rule_type=BusinessRuleType.ROLE,
                    target_operation=t.observed_route,
                    description=f"Operation at {t.observed_route} requires role '{t.persona_role}'",
                    workflow_id=workflow.workflow_id,
                    allowed_roles=[t.persona_role],
                    status=InvariantStatus.OBSERVED,
                )
                invariants.append(inv_role)

            if _APPROVAL_ROUTE_RE.search(t.observed_route):
                inv_approval = WorkflowInvariant.create(
                    rule_type=BusinessRuleType.APPROVAL,
                    target_operation=t.observed_route,
                    description=f"Approval operation at {t.observed_route} requires authorized multi-party validation",
                    workflow_id=workflow.workflow_id,
                    status=InvariantStatus.INFERRED,
                    metadata={"approval_trigger": t.trigger.value},
                )
                invariants.append(inv_approval)

        return invariants

    def extract_from_input_surface(self, surface: InputSurface) -> list[WorkflowInvariant]:
        """Derive limit, value boundary, and single-use invariants from input parameters."""
        invariants: list[WorkflowInvariant] = []

        for param in surface.parameters:
            name = param.name.lower()

            if _QUANTITY_PARAM_RE.match(name):
                inv = WorkflowInvariant.create(
                    rule_type=BusinessRuleType.LIMIT,
                    target_operation=surface.route_path,
                    description=f"Parameter '{param.name}' must adhere to positive quantity limits (min=1)",
                    min_value=1.0,
                    max_value=10000.0,
                    status=InvariantStatus.INFERRED,
                    metadata={"param_name": param.name, "location": param.location.value},
                )
                invariants.append(inv)

            elif _LIMIT_PARAM_RE.match(name):
                inv = WorkflowInvariant.create(
                    rule_type=BusinessRuleType.VALUE_BOUNDARY,
                    target_operation=surface.route_path,
                    description=f"Parameter '{param.name}' value must respect percentage boundaries (0-100)",
                    min_value=0.0,
                    max_value=100.0,
                    status=InvariantStatus.INFERRED,
                    metadata={"param_name": param.name, "location": param.location.value},
                )
                invariants.append(inv)

            elif _SINGLE_USE_PARAM_RE.match(name):
                inv = WorkflowInvariant.create(
                    rule_type=BusinessRuleType.SINGLE_USE,
                    target_operation=surface.route_path,
                    description=f"Token/Coupon parameter '{param.name}' must enforce single-use semantics",
                    is_single_use=True,
                    status=InvariantStatus.INFERRED,
                    metadata={"param_name": param.name, "location": param.location.value},
                )
                invariants.append(inv)

        return invariants

    def extract_from_declarations(
        self,
        declarations: list[dict[str, Any]],
        workflow_id: str | None = None,
    ) -> list[WorkflowInvariant]:
        """Parse explicitly declared invariants from test fixtures or configuration."""
        invariants: list[WorkflowInvariant] = []

        for decl in declarations:
            rule_type_str = decl.get("rule_type", "PREREQUISITE")
            rule_type = BusinessRuleType(rule_type_str)
            target_op = decl.get("target_operation", "")
            desc = decl.get("description", f"Declared invariant for {target_op}")

            inv = WorkflowInvariant.create(
                rule_type=rule_type,
                target_operation=target_op,
                description=desc,
                workflow_id=workflow_id or decl.get("workflow_id"),
                prerequisite_operation=decl.get("prerequisite_operation"),
                allowed_roles=decl.get("allowed_roles", []),
                valid_states=decl.get("valid_states", []),
                min_value=decl.get("min_value"),
                max_value=decl.get("max_value"),
                is_single_use=decl.get("is_single_use", False),
                is_idempotent=decl.get("is_idempotent", False),
                status=InvariantStatus.DECLARED,
                metadata=decl.get("metadata", {}),
            )
            invariants.append(inv)

        return invariants
