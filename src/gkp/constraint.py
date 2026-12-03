"""Gatekeeper-style constraint templates, matching and audit reporting.

MIG-58 alignment notes:

* ``apiVersion`` must equal the agreed version string in full.
* Constraint and template names use the lowercase name rule
  (``[a-z0-9-_.]``, separators may not lead or trail).
* Enforcement actions are exactly ``deny`` / ``warn`` / ``dryrun``.
* A template is resolved by exact name only; a miss is an invalid
  constraint and never falls back to another template.
* Parameters are checked against the template's declared table: the four
  types are ``string`` / ``int`` / ``bool`` / ``list``; every declared
  parameter is required; ints reject booleans; bools reject strings;
  lists hold 1..32 name-conforming items.
* Selectors restrict kinds / namespaces / labels; namespaces compare by
  exact equality and labels require key and value to match at once;
  omitted dimensions are unrestricted.
* Rules read dotted paths (a missing path is a violation); ``subset``
  requires every object element to be allowed, ``forbidden`` requires no
  hit, ``max`` requires the value not to exceed the boundary (inclusive),
  ``required`` requires a present, non-empty value.
* Audit conclusions follow the action: only ``deny`` blocks when
  violations exist; ``warn`` and ``dryrun`` record without blocking.
* The stage machine advances one stage at a time; skips and replays are
  recorded as out-of-order and leave state untouched; rollback restores
  the latest successful checkpoint and a late rollback cannot rewrite a
  generated report.
* The report fingerprint is a function of the version, constraint name,
  template name, action, parameters, object names sorted by name,
  violation names and the block conclusion; object order is irrelevant.
"""

from __future__ import annotations

import copy
import hashlib
import json
import string

STAGES = ("received", "parsed", "matched", "evaluated", "reported")
API_VERSION = "gkp/1"
MAX_OBJECTS = 64
MAX_PARAMETER_LIST = 32
NAME_MAX_LEN = 63
PARAMETER_TYPES = ("string", "int", "bool", "list")
ACTIONS = ("deny", "warn", "dryrun")
KINDS = frozenset({"Pod", "Deployment", "Job", "CronJob", "StatefulSet"})
RULE_OPS = ("subset", "forbidden", "max", "required")
NAME_CHARS = frozenset(string.ascii_lowercase + string.digits + "-_.")
SEPARATORS = frozenset("-_.")


def _name_ok(name):
    """True when ``name`` follows the MIG-58 name rule."""
    if not isinstance(name, str) or not 1 <= len(name) <= NAME_MAX_LEN:
        return False
    if name[0] in SEPARATORS or name[-1] in SEPARATORS:
        return False
    return all(ch in NAME_CHARS for ch in name)


def _selector_ok(selector):
    """Structural validation of a match selector.

    The 口径 only defines matching semantics for the three dimensions; it
    does not enumerate allowed kinds or impose the name rule on namespace
    and label values, so only the container shapes and scalar types are
    checked here.
    """
    if selector is None:
        return True
    if not isinstance(selector, dict):
        return False
    kinds = selector.get("kinds")
    if kinds is not None:
        if not isinstance(kinds, list) or not all(isinstance(kind, str) for kind in kinds):
            return False
    namespaces = selector.get("namespaces")
    if namespaces is not None:
        if not isinstance(namespaces, list) or not all(
            isinstance(namespace, str) for namespace in namespaces
        ):
            return False
    labels = selector.get("labels")
    if labels is not None:
        if not isinstance(labels, dict) or not all(
            isinstance(key, str) and isinstance(value, str) for key, value in labels.items()
        ):
            return False
    return True


def validate_parameters(template, params):
    """Check constraint parameters against the template's declared table."""
    specs = template.get("params") if isinstance(template, dict) else None
    if not isinstance(specs, list) or not specs:
        return False
    if not isinstance(params, dict):
        return False
    for spec in specs:
        if not isinstance(spec, dict):
            return False
        key = spec.get("param")
        kind = spec.get("type")
        if not _name_ok(key) or kind not in PARAMETER_TYPES:
            return False
        if key not in params:
            # Every declared parameter is required.
            return False
        value = params[key]
        if kind == "string":
            if not isinstance(value, str) or not _name_ok(value):
                return False
        elif kind == "int":
            # bool is a subclass of int but is not an integer parameter.
            if not isinstance(value, int) or isinstance(value, bool):
                return False
        elif kind == "bool":
            if not isinstance(value, bool):
                return False
        else:  # list
            if not isinstance(value, list) or not 1 <= len(value) <= MAX_PARAMETER_LIST:
                return False
            for item in value:
                if not isinstance(item, str) or not _name_ok(item):
                    return False
    return True


def parse_constraint(raw, templates):
    """Resolve and validate one constraint against the template catalog.

    Returns the canonical constraint dict, or ``None`` when the constraint
    is invalid for any MIG-58 reason.
    """
    if not isinstance(raw, dict) or not isinstance(templates, dict):
        return None
    # The version whole string must equal the agreed value.
    if raw.get("apiVersion") != API_VERSION:
        return None
    name = raw.get("constraint")
    template_name = raw.get("template")
    # Both names follow the same lowercase name rule.
    if not _name_ok(name) or not _name_ok(template_name):
        return None
    # Exact name hit only; a missing template is an invalid constraint.
    template = templates.get(template_name)
    if not isinstance(template, dict):
        return None
    action = raw.get("enforcementAction")
    if action not in ACTIONS:
        return None
    if not _selector_ok(raw.get("match")):
        return None
    rule = template.get("rule")
    if not isinstance(rule, dict):
        return None
    if rule.get("op") not in RULE_OPS:
        return None
    if not isinstance(rule.get("field"), str) or not isinstance(rule.get("param"), str):
        return None
    params = raw.get("parameters")
    if not validate_parameters(template, params):
        return None
    return {
        "apiVersion": API_VERSION,
        "constraint": name,
        "template": template_name,
        "enforcementAction": action,
        "match": copy.deepcopy(raw.get("match")),
        "parameters": copy.deepcopy(params),
        "rule": copy.deepcopy(rule),
    }


def match_object(selector, obj):
    """Return True when the selector admits the object.

    Omitted dimensions impose no restriction; namespace matching is exact
    equality (never a prefix); labels match only when key and value are
    both equal.
    """
    if selector is None:
        return True
    if not isinstance(selector, dict) or not isinstance(obj, dict):
        return False
    kinds = selector.get("kinds")
    if kinds and obj.get("kind") not in kinds:
        return False
    metadata = obj.get("metadata")
    if not isinstance(metadata, dict):
        metadata = {}
    namespaces = selector.get("namespaces")
    if namespaces:
        namespace = metadata.get("namespace")
        if not isinstance(namespace, str) or namespace not in namespaces:
            return False
    labels = selector.get("labels")
    if labels:
        actual = metadata.get("labels")
        if not isinstance(actual, dict):
            return False
        for key, value in labels.items():
            if actual.get(key) != value:
                return False
    return True


def _field_value(obj, field):
    """Read a value along a dot-separated path.

    A missing segment (or a non-container cursor) is reported as not
    found, which the rule layer turns into a violation.
    """
    cursor = obj
    for segment in field.split("."):
        if not isinstance(cursor, dict) or segment not in cursor:
            return False, None
        cursor = cursor[segment]
    return True, cursor


def evaluate_constraint(constraint, obj):
    """Evaluate one constraint rule against one object.

    Returns ``{"violated": bool, "reason": str}``.
    """
    invalid = {"violated": True, "reason": "invalid-constraint"}
    if not isinstance(constraint, dict) or not isinstance(obj, dict):
        return invalid
    rule = constraint.get("rule")
    if not isinstance(rule, dict):
        return invalid
    field = rule.get("field")
    op = rule.get("op")
    param = rule.get("param")
    if not isinstance(field, str) or op not in RULE_OPS or not isinstance(param, str):
        return invalid
    params = constraint.get("parameters")
    if not isinstance(params, dict):
        return invalid
    found, value = _field_value(obj, field)
    if not found:
        # Path missing is itself a violation per the 口径.
        return {"violated": True, "reason": "missing-field"}
    if op == "required":
        if value is None or (
            isinstance(value, (str, list, dict, tuple, set, frozenset)) and len(value) == 0
        ):
            return {"violated": True, "reason": "empty-field"}
        return {"violated": False, "reason": "ok"}
    if op == "subset":
        allowed = params.get(param)
        if not isinstance(allowed, list) or not isinstance(value, list):
            return invalid
        # Every element of the object's value must be inside the allow table.
        for item in value:
            if item not in allowed:
                return {"violated": True, "reason": "not-allowed"}
        return {"violated": False, "reason": "ok"}
    if op == "forbidden":
        denied = params.get(param)
        if not isinstance(denied, list) or not isinstance(value, list):
            return invalid
        # No element of the object's value may hit the deny table.
        for item in value:
            if item in denied:
                return {"violated": True, "reason": "forbidden-value"}
        return {"violated": False, "reason": "ok"}
    # op == "max": the numeric value must not exceed the inclusive boundary.
    limit = params.get(param)
    if not isinstance(limit, int) or isinstance(limit, bool):
        return invalid
    if not isinstance(value, int) or isinstance(value, bool):
        return {"violated": True, "reason": "not-a-number"}
    if value > limit:
        return {"violated": True, "reason": "over-limit"}
    return {"violated": False, "reason": "ok"}


def audit_objects(constraint, objects):
    """Audit a batch of objects against one constraint.

    One violation record is appended per violating object. The block
    conclusion follows the enforcement action: only ``deny`` blocks.
    """
    if not isinstance(constraint, dict):
        return None
    if not isinstance(objects, (list, tuple)) or len(objects) > MAX_OBJECTS:
        return None
    action = constraint.get("enforcementAction")
    if action not in ACTIONS:
        return None
    selector = constraint.get("match")
    violations = []
    for obj in objects:
        if not isinstance(obj, dict):
            return None
        if not match_object(selector, obj):
            continue
        outcome = evaluate_constraint(constraint, obj)
        if not outcome["violated"]:
            continue
        metadata = obj.get("metadata")
        name = metadata.get("name") if isinstance(metadata, dict) else None
        violations.append({"name": name, "reason": outcome["reason"]})
    blocked = bool(violations) and action == "deny"
    return {
        "action": action,
        "count": len(violations),
        "violations": violations,
        "blocked": blocked,
    }


def new_context():
    """Create a fresh audit context parked at the received stage."""
    return {
        "stage": "received",
        "constraint": None,
        "report": None,
        "objects": None,
        "audit": [],
        "checkpoint": {
            "stage": "received",
            "constraint": None,
            "report": None,
            "objects": None,
        },
    }


def _checkpoint(ctx):
    """Snapshot the current successful stage as the rollback checkpoint."""
    ctx["checkpoint"] = {
        "stage": ctx["stage"],
        "constraint": copy.deepcopy(ctx["constraint"]),
        "report": copy.deepcopy(ctx["report"]),
        "objects": copy.deepcopy(ctx["objects"]),
    }


def advance(ctx, stage, payload=None):
    """Move exactly one stage forward.

    Only the immediate next stage is accepted. Any jump ahead, replay of
    the current stage or step backward is recorded as ``out-of-order`` and
    the context is left unchanged.
    """
    if not isinstance(ctx, dict) or stage not in STAGES:
        return False
    current = STAGES.index(ctx["stage"]) if ctx.get("stage") in STAGES else -1
    if STAGES.index(stage) != current + 1:
        ctx["audit"].append("out-of-order:" + str(stage))
        return False
    if not isinstance(payload, dict):
        return False
    if stage == "parsed":
        ctx["constraint"] = copy.deepcopy(payload)
    elif stage == "matched":
        ctx["objects"] = copy.deepcopy(payload.get("objects"))
    elif stage == "evaluated":
        ctx["report"] = copy.deepcopy(payload.get("report"))
    elif stage == "reported":
        ctx["report"] = copy.deepcopy(payload.get("report"))
    ctx["stage"] = stage
    ctx["audit"].append("stage:" + stage)
    _checkpoint(ctx)
    return True


def rollback(ctx, reason="rollback"):
    """Restore the most recent successful stage checkpoint.

    The checkpoint of the latest successful stage already carries the
    generated report once reporting succeeded, so a late rollback
    restores (rather than erases) that report.
    """
    if not isinstance(ctx, dict):
        return None
    checkpoint = ctx.get("checkpoint")
    if not isinstance(checkpoint, dict):
        return None
    ctx["stage"] = checkpoint.get("stage")
    ctx["constraint"] = copy.deepcopy(checkpoint.get("constraint"))
    ctx["report"] = copy.deepcopy(checkpoint.get("report"))
    ctx["objects"] = copy.deepcopy(checkpoint.get("objects"))
    ctx["audit"].append("rollback:" + str(reason))
    return ctx


def _fingerprint(constraint, objects, report):
    """Stable report fingerprint per the MIG-58 determinant list.

    Object names are sorted by name so their input order cannot affect
    the fingerprint; violation names are sorted as well.
    """
    names = sorted(
        str((obj.get("metadata") or {}).get("name"))
        for obj in objects
        if isinstance(obj, dict)
    )
    violation_names = sorted(
        str(item.get("name")) for item in report.get("violations") or []
    )
    payload = {
        "apiVersion": constraint.get("apiVersion"),
        "constraint": constraint.get("constraint"),
        "template": constraint.get("template"),
        "enforcementAction": constraint.get("enforcementAction"),
        "parameters": constraint.get("parameters"),
        "objects": names,
        "violations": violation_names,
        "blocked": bool(report.get("blocked")),
    }
    blob = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def run_audit(raw_constraint, templates, objects):
    """Drive one audit: received -> parsed -> matched -> evaluated -> reported."""
    ctx = new_context()

    def result(fingerprint=None):
        report = ctx.get("report") or {}
        return {
            "constraint": (ctx.get("constraint") or {}).get("constraint"),
            "action": report.get("action"),
            "blocked": bool(report.get("blocked")),
            "count": report.get("count", 0),
            "violations": copy.deepcopy(report.get("violations") or []),
            "stage": ctx["stage"],
            "fingerprint": fingerprint,
            "audit": list(ctx["audit"]),
        }

    constraint = parse_constraint(raw_constraint, templates)
    if constraint is None:
        ctx["audit"].append("parse-failed")
        return result()
    advance(ctx, "parsed", constraint)
    if not isinstance(objects, (list, tuple)):
        ctx["audit"].append("match-failed")
        return result()
    admitted = [obj for obj in objects if match_object(constraint.get("match"), obj)]
    advance(ctx, "matched", {"objects": admitted})
    report = audit_objects(constraint, admitted)
    if report is None:
        ctx["audit"].append("evaluate-failed")
        return result()
    advance(ctx, "evaluated", {"report": report})
    advance(ctx, "reported", {"report": report})
    return result(_fingerprint(constraint, admitted, report))
