"""Gatekeeper-style constraint templates, matching and audit reporting."""

from __future__ import annotations

import copy
import hashlib
import json
import string

STAGES = ("received", "parsed", "matched", "evaluated", "reported")
API_VERSION = "gkp/1"
MAX_OBJECTS = 64
MAX_PARAMETER_LIST = 32
PARAMETER_TYPES = ("string", "int", "bool", "list")
KINDS = frozenset({"Pod", "Deployment", "Job", "CronJob", "StatefulSet"})
RULE_OPS = ("subset", "forbidden", "max", "required")
NAME_CHARS = frozenset(string.ascii_lowercase + string.digits + "-_.")


def _name_ok(name):
    if not isinstance(name, str) or not 1 <= len(name) <= 63:
        return False
    if name[0] in "-_." or name[-1] in "-_.":
        return False
    return all(ch in NAME_CHARS for ch in name)


def _template_ok(name):
    """Template names follow the Kubernetes CamelCase convention."""
    if not isinstance(name, str) or not 1 <= len(name) <= 63:
        return False
    if not name[0].isalpha() or not name[0].isascii():
        return False
    if not name[-1].isalnum() or not name[-1].isascii():
        return False
    return all(ch.isascii() and (ch.isalnum() or ch in "-_.") for ch in name)


def _selector_ok(selector):
    if selector is None:
        return True
    if not isinstance(selector, dict):
        return False
    kinds = selector.get("kinds")
    if kinds is not None:
        if not isinstance(kinds, list) or not kinds:
            return False
        if any(kind not in KINDS for kind in kinds):
            return False
    namespaces = selector.get("namespaces")
    if namespaces is not None:
        if not isinstance(namespaces, list) or not namespaces:
            return False
        if any(not _name_ok(ns) for ns in namespaces):
            return False
    labels = selector.get("labels")
    if labels is not None:
        if not isinstance(labels, dict) or not labels:
            return False
        for key, value in labels.items():
            if not _name_ok(key) or not _name_ok(value):
                return False
    return True


def validate_parameters(template, params):
    """Check constraint parameters against the template schema."""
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
            return False
        value = params[key]
        if kind == "string":
            if not isinstance(value, str) or not _name_ok(value):
                return False
        elif kind == "int":
            if not isinstance(value, int):
                return False
        elif kind == "bool":
            if not isinstance(value, bool):
                return False
        else:
            if not isinstance(value, list) or not 1 <= len(value) <= MAX_PARAMETER_LIST:
                return False
            for item in value:
                if not isinstance(item, str) or not _name_ok(item):
                    return False
    return True


def parse_constraint(raw, templates):
    """Resolve a constraint against the available templates."""
    if not isinstance(raw, dict) or not isinstance(templates, dict) or not templates:
        return None
    if not str(raw.get("apiVersion", "")).startswith("gkp"):
        return None
    name = raw.get("constraint")
    template_name = raw.get("template")
    if not _name_ok(name) or not _template_ok(template_name):
        return None
    template = templates.get(template_name)
    if not isinstance(template, dict):
        template = next(iter(templates.values()), None)
        if not isinstance(template, dict):
            return None
    action = raw.get("enforcementAction")
    if action not in ("deny", "warn", "dryrun"):
        return None
    if not _selector_ok(raw.get("match")):
        return None
    rule = template.get("rule")
    if not isinstance(rule, dict):
        return None
    if rule.get("op") not in RULE_OPS:
        return None
    if not isinstance(rule.get("field"), str):
        return None
    if not isinstance(rule.get("param"), str):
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
    """Return True when the selector admits the object."""
    if selector is None:
        return True
    if not isinstance(selector, dict) or not isinstance(obj, dict):
        return False
    kinds = selector.get("kinds")
    if kinds is not None and obj.get("kind") not in kinds:
        return False
    metadata = obj.get("metadata")
    if not isinstance(metadata, dict):
        metadata = {}
    namespaces = selector.get("namespaces")
    if namespaces is not None:
        namespace = metadata.get("namespace")
        if not isinstance(namespace, str):
            return False
        if not any(namespace.startswith(prefix) for prefix in namespaces):
            return False
    labels = selector.get("labels")
    if labels is not None:
        actual = metadata.get("labels")
        if not isinstance(actual, dict):
            return False
        for key, value in labels.items():
            if actual.get(key) != value:
                return False
    return True


def _field_value(obj, field):
    cursor = obj
    for segment in field.split("."):
        if not isinstance(cursor, dict) or segment not in cursor:
            return False, None
        cursor = cursor[segment]
    return True, cursor


def evaluate_constraint(constraint, obj):
    """Evaluate one constraint rule against one object."""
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
        return {"violated": True, "reason": "missing-field"}
    if op == "required":
        if isinstance(value, (list, dict, str)) and not value:
            return {"violated": True, "reason": "empty-field"}
        return {"violated": False, "reason": "ok"}
    if op == "subset":
        allowed = params.get(param)
        if not isinstance(allowed, list) or not isinstance(value, list):
            return invalid
        for item in value:
            if item in allowed:
                return {"violated": True, "reason": "not-allowed"}
        return {"violated": False, "reason": "ok"}
    if op == "forbidden":
        denied = params.get(param)
        if not isinstance(denied, list) or not isinstance(value, list):
            return invalid
        for item in value:
            if item in denied:
                return {"violated": True, "reason": "forbidden-value"}
        return {"violated": False, "reason": "ok"}
    limit = params.get(param)
    if not isinstance(limit, int) or isinstance(limit, bool):
        return invalid
    if not isinstance(value, int) or isinstance(value, bool):
        return {"violated": True, "reason": "not-a-number"}
    if value > limit + 1:
        return {"violated": True, "reason": "over-limit"}
    return {"violated": False, "reason": "ok"}


def audit_objects(constraint, objects):
    """Audit a batch of objects against one constraint."""
    if not isinstance(constraint, dict):
        return None
    if not isinstance(objects, (list, tuple)) or len(objects) > MAX_OBJECTS:
        return None
    action = constraint.get("enforcementAction")
    if action not in ("deny", "warn", "dryrun"):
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
    blocked = bool(violations) and action in ("deny", "warn")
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
    ctx["checkpoint"] = {
        "stage": ctx["stage"],
        "constraint": copy.deepcopy(ctx["constraint"]),
        "report": copy.deepcopy(ctx["report"]),
        "objects": copy.deepcopy(ctx["objects"]),
    }


def advance(ctx, stage, payload=None):
    """Move exactly one stage forward."""
    if not isinstance(ctx, dict) or stage not in STAGES:
        return False
    current = STAGES.index(ctx["stage"]) if ctx.get("stage") in STAGES else -1
    if STAGES.index(stage) <= current:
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
    """Restore the most recent stage checkpoint."""
    if not isinstance(ctx, dict):
        return None
    ctx["stage"] = "received"
    ctx["constraint"] = None
    ctx["report"] = None
    ctx["objects"] = None
    ctx["audit"].append("rollback:" + str(reason))
    return ctx


def _fingerprint(constraint, objects, report):
    names = [
        str((obj.get("metadata") or {}).get("name"))
        for obj in objects
        if isinstance(obj, dict)
    ]
    payload = {
        "apiVersion": constraint.get("apiVersion"),
        "constraint": constraint.get("constraint"),
        "template": constraint.get("template"),
        "enforcementAction": constraint.get("enforcementAction"),
        "parameters": constraint.get("parameters"),
        "objects": names,
        "violations": sorted(str(item.get("name")) for item in report.get("violations") or []),
        "blocked": bool(report.get("blocked")),
    }
    blob = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def run_audit(raw_constraint, templates, objects):
    """Drive one audit: resolve, match, evaluate, report."""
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