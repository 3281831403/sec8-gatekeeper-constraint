"""Public smoke tests for the constraint audit."""

from __future__ import annotations

from gkp import (
    advance,
    audit_objects,
    match_object,
    new_context,
    parse_constraint,
)

# MIG-58: template names follow the lowercase name rule
# ([a-z0-9-_.], no leading/trailing separator), so the legacy
# CamelCase catalog identifiers are written in the aligned form.
TEMPLATES = {
    "k8s-allowed-repo": {
        "params": [{"param": "allowed", "type": "list"}],
        "rule": {"field": "spec.repos", "op": "subset", "param": "allowed"},
    },
    "k8s-max-replicas": {
        "params": [{"param": "limit", "type": "int"}],
        "rule": {"field": "spec.replicas", "op": "max", "param": "limit"},
    },
}


def _constraint(**over):
    raw = {
        "apiVersion": "gkp/1",
        "constraint": "allow-repos",
        "template": "k8s-allowed-repo",
        "enforcementAction": "deny",
        "match": {"kinds": ["Pod"], "namespaces": ["prod"]},
        "parameters": {"allowed": ["a", "b"]},
    }
    raw.update(over)
    return raw


def _pod(name="p1", namespace="prod", repos=("a",), replicas=1):
    return {
        "kind": "Pod",
        "metadata": {"name": name, "namespace": namespace},
        "spec": {"repos": list(repos), "replicas": replicas},
    }


def test_public_api_version_must_match_exactly() -> None:
    assert parse_constraint(_constraint(), TEMPLATES) is not None
    assert parse_constraint(_constraint(apiVersion="gkp/1x"), TEMPLATES) is None


def test_public_unknown_template_is_rejected() -> None:
    assert parse_constraint(_constraint(template="Missing"), TEMPLATES) is None


def test_public_integer_parameters_reject_booleans() -> None:
    raw = _constraint(template="k8s-max-replicas", parameters={"limit": True})
    assert parse_constraint(raw, TEMPLATES) is None


def test_public_namespaces_match_exactly() -> None:
    assert match_object({"namespaces": ["prod"]}, _pod(namespace="prod")) is True
    assert match_object({"namespaces": ["prod"]}, _pod(namespace="prod-x")) is False


def test_public_warn_action_does_not_block() -> None:
    constraint = parse_constraint(_constraint(enforcementAction="warn"), TEMPLATES)
    report = audit_objects(constraint, [_pod(repos=("a", "c"))])
    assert report["count"] == 1
    assert report["blocked"] is False