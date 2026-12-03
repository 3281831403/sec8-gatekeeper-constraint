"""MIG-58 contract coverage for the gatekeeper constraint framework.

Every clause of the MIG-58 migration note is pinned here with an
independent oracle where the spec is numeric or ordering-sensitive.
The public smoke suite stays untouched in intent; this file only adds
edge-case and end-to-end coverage.
"""

from __future__ import annotations

import copy
import hashlib
import json

import pytest

from gkp import (
    advance,
    audit_objects,
    evaluate_constraint,
    match_object,
    new_context,
    parse_constraint,
    rollback,
    run_audit,
    validate_parameters,
)

API = "gkp/1"

TEMPLATES = {
    "k8s-allowed-repo": {
        "params": [{"param": "allowed", "type": "list"}],
        "rule": {"field": "spec.repos", "op": "subset", "param": "allowed"},
    },
    "k8s-max-replicas": {
        "params": [{"param": "limit", "type": "int"}],
        "rule": {"field": "spec.replicas", "op": "max", "param": "limit"},
    },
    "k8s-deny-image": {
        "params": [{"param": "denied", "type": "list"}],
        "rule": {"field": "spec.images", "op": "forbidden", "param": "denied"},
    },
    "k8s-require-owner": {
        "params": [{"param": "owner", "type": "string"}],
        "rule": {"field": "metadata.labels.owner", "op": "required", "param": "owner"},
    },
    "bool-tpl": {
        "params": [{"param": "enabled", "type": "bool"}],
        "rule": {"field": "spec.enabled", "op": "required", "param": "enabled"},
    },
}


def _constraint(**over):
    raw = {
        "apiVersion": API,
        "constraint": "allow-repos",
        "template": "k8s-allowed-repo",
        "enforcementAction": "deny",
        "match": {"kinds": ["Pod"], "namespaces": ["prod"]},
        "parameters": {"allowed": ["a", "b"]},
    }
    raw.update(over)
    return raw


def _pod(name="p1", namespace="prod", repos=("a",), replicas=1, labels=None, image="img"):
    metadata = {"name": name, "namespace": namespace}
    if labels is not None:
        metadata["labels"] = labels
    return {
        "kind": "Pod",
        "metadata": metadata,
        "spec": {"repos": list(repos), "replicas": replicas, "image": image, "enabled": True},
    }


# ---------------------------------------------------------------------------
# Version and names
# ---------------------------------------------------------------------------


def test_version_string_must_equal_the_conventional_value_in_full():
    assert parse_constraint(_constraint(), TEMPLATES) is not None
    for bad in ("gkp", "gkp/1x", "gkp/2", "GKP/1", " gkp/1", "gkp/1 ", "", None, 1):
        assert parse_constraint(_constraint(apiVersion=bad), TEMPLATES) is None, bad


@pytest.mark.parametrize("name", ["a", "allow-repos", "allow_repos.1", "x-y.z_q", "a1b2", "k8s-allowed-repo"])
def test_constraint_name_accepts_the_name_rule(name):
    assert parse_constraint(_constraint(constraint=name), TEMPLATES) is not None


@pytest.mark.parametrize("name", ["", "-a", "a-", "_a", "a_", ".a", "a.", "A", "Allow", "a b", "a/b", "a@b", "a!"])
def test_constraint_name_rejects_anything_outside_the_rule(name):
    assert parse_constraint(_constraint(constraint=name), TEMPLATES) is None, name


@pytest.mark.parametrize("name", ["k8s-allowed-repo", "a.b_c-d", "t1", "x_y.z-1"])
def test_template_name_uses_the_same_lowercase_rule(name):
    templates = {name: TEMPLATES["k8s-allowed-repo"]}
    raw = _constraint(template=name)
    assert parse_constraint(raw, templates) is not None, name


@pytest.mark.parametrize("name", ["-t", "t-", "_t", "t_", ".t", "t.", "K8sAllowedRepo", "BadTemplate", "tpl!", "t pl", "t/pl", ""])
def test_template_name_rejects_rule_violations_even_if_key_exists(name):
    # The registry literally contains the bad key: exact hit must not
    # bypass the MIG-58 naming rule.
    templates = {name: TEMPLATES["k8s-allowed-repo"]}
    raw = _constraint(template=name)
    assert parse_constraint(raw, templates) is None, name


def test_name_rule_boundary_length():
    long_ok = "a" * 63
    assert parse_constraint(_constraint(constraint=long_ok), TEMPLATES) is not None
    assert parse_constraint(_constraint(constraint="a" * 64), TEMPLATES) is None


# ---------------------------------------------------------------------------
# Actions and template resolution
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("action", ["deny", "warn", "dryrun"])
def test_only_the_three_enforcement_actions_are_accepted(action):
    assert parse_constraint(_constraint(enforcementAction=action), TEMPLATES) is not None


@pytest.mark.parametrize("action", ["block", "audit", "enforce", "Deny", "DRYRUN", "", None])
def test_unknown_enforcement_action_is_invalid(action):
    assert parse_constraint(_constraint(enforcementAction=action), TEMPLATES) is None, action


def test_template_must_hit_exactly_and_never_fallback():
    assert parse_constraint(_constraint(template="missing-template"), TEMPLATES) is None
    assert parse_constraint(_constraint(template="K8sAllowedRepo"), TEMPLATES) is None
    assert parse_constraint(_constraint(), {}) is None
    assert parse_constraint(_constraint(), None) is None
    assert parse_constraint(_constraint(), "not-a-dict") is None


def test_parsed_constraint_is_canonical_and_decoupled_from_input():
    raw = _constraint()
    parsed = parse_constraint(raw, TEMPLATES)
    assert parsed["apiVersion"] == API
    assert parsed["constraint"] == "allow-repos"
    assert parsed["template"] == "k8s-allowed-repo"
    assert parsed["enforcementAction"] == "deny"
    raw["parameters"]["allowed"].append("mutated")
    assert parsed["parameters"] == {"allowed": ["a", "b"]}


# ---------------------------------------------------------------------------
# Parameter schema
# ---------------------------------------------------------------------------


def test_every_declared_parameter_is_required():
    raw = _constraint(template="k8s-max-replicas", parameters={})
    assert parse_constraint(raw, TEMPLATES) is None
    raw = _constraint(template="bool-tpl", parameters={})
    assert parse_constraint(raw, TEMPLATES) is None


def test_string_parameter_must_follow_the_name_rule():
    tpl = {"params": [{"param": "owner", "type": "string"}], "rule": TEMPLATES["k8s-require-owner"]["rule"]}
    catalog = {"string-tpl": tpl}
    for good in ["a", "team-1", "a_b.c", "x-y_z"]:
        assert parse_constraint(_constraint(template="string-tpl", parameters={"owner": good}), catalog) is not None
    for bad in ["", "Bad", "-x", "x-", "a b", "a/b", 1, True, None]:
        assert parse_constraint(_constraint(template="string-tpl", parameters={"owner": bad}), catalog) is None, bad


def test_int_parameter_rejects_booleans_and_floats():
    for good in [0, 1, 3, -2]:
        assert parse_constraint(_constraint(template="k8s-max-replicas", parameters={"limit": good}), TEMPLATES) is not None
    for bad in [True, False, 1.0, "3", None, [3]]:
        assert parse_constraint(_constraint(template="k8s-max-replicas", parameters={"limit": bad}), TEMPLATES) is None, bad


def test_bool_parameter_rejects_strings_and_numbers():
    for good in [True, False]:
        assert parse_constraint(_constraint(template="bool-tpl", parameters={"enabled": good}), TEMPLATES) is not None
    for bad in ["true", "false", "True", 1, 0, None]:
        assert parse_constraint(_constraint(template="bool-tpl", parameters={"enabled": bad}), TEMPLATES) is None, bad


def test_list_parameter_bounds_and_item_names():
    good_1 = ["a"]
    good_32 = [f"n{i:02d}" for i in range(32)]
    assert validate_parameters(TEMPLATES["k8s-allowed-repo"], {"allowed": good_1}) is True
    assert validate_parameters(TEMPLATES["k8s-allowed-repo"], {"allowed": good_32}) is True
    assert validate_parameters(TEMPLATES["k8s-allowed-repo"], {"allowed": []}) is False
    assert validate_parameters(TEMPLATES["k8s-allowed-repo"], {"allowed": good_32 + ["n32"]}) is False
    for bad_items in [["A"], ["-a"], ["a b"], ["a/b"], [1], [True], ["ok", ""], "not-a-list", ("a", "b")]:
        assert validate_parameters(TEMPLATES["k8s-allowed-repo"], {"allowed": bad_items}) is False, bad_items


def test_parameter_table_declarations_must_be_well_formed():
    assert validate_parameters({"params": []}, {"x": 1}) is False
    assert validate_parameters({"params": [{"param": "bad name", "type": "string"}]}, {"bad name": "x"}) is False
    assert validate_parameters({"params": [{"param": "x", "type": "number"}]}, {"x": 1}) is False
    assert validate_parameters("not-a-template", {"x": 1}) is False
    assert validate_parameters(TEMPLATES["k8s-allowed-repo"], "not-a-dict") is False


def test_undeclared_extra_parameters_are_tolerated():
    raw = _constraint(parameters={"allowed": ["a"], "extra": "x"})
    assert parse_constraint(raw, TEMPLATES) is not None


# ---------------------------------------------------------------------------
# Matching
# ---------------------------------------------------------------------------


def test_omitted_selector_dimensions_are_unrestricted():
    assert match_object(None, _pod()) is True
    assert match_object({}, _pod()) is True
    # Restricting kinds still leaves namespace/label dimensions unrestricted.
    assert match_object({"kinds": ["Pod"]}, _pod()) is True
    assert match_object({"namespaces": ["prod"]}, {"kind": "Pod", "metadata": {}}) is False
    # Empty dimension collections impose no restriction (Kubernetes style),
    # including an empty label selector against an object without labels.
    assert match_object({"kinds": []}, {"kind": "ConfigMap", "metadata": {}}) is True
    assert match_object({"namespaces": []}, {"kind": "Pod", "metadata": {}}) is True
    assert match_object({"labels": {}}, {"kind": "Pod", "metadata": {}}) is True
    assert match_object({"labels": {}}, _pod(labels={})) is True
    # A parsed constraint carrying an empty label selector still audits all.
    raw = _constraint(match={"labels": {}})
    parsed = parse_constraint(raw, TEMPLATES)
    assert parsed is not None
    assert audit_objects(parsed, [_pod(repos=("a",))])["count"] == 0


def test_kinds_are_exact_membership():
    sel = {"kinds": ["Pod", "Deployment"]}
    assert match_object(sel, {**_pod(), "kind": "Pod"}) is True
    assert match_object(sel, {**_pod(), "kind": "Deployment"}) is True
    assert match_object(sel, {**_pod(), "kind": "Service"}) is False


def test_namespaces_match_exactly_not_by_prefix():
    sel = {"namespaces": ["prod"]}
    assert match_object(sel, _pod(namespace="prod")) is True
    assert match_object(sel, _pod(namespace="prod-x")) is False
    assert match_object(sel, _pod(namespace="production")) is False
    assert match_object(sel, _pod(namespace="")) is False
    assert match_object(sel, {"kind": "Pod", "metadata": {"name": "p"}}) is False
    assert match_object({"namespaces": ["dev", "prod"]}, _pod(namespace="dev")) is True


def test_labels_require_key_and_value_to_match_together():
    sel = {"labels": {"team": "sre", "env": "prod"}}
    obj = _pod(labels={"team": "sre", "env": "prod", "extra": "x"})
    assert match_object(sel, obj) is True
    assert match_object(sel, _pod(labels={"team": "sre", "env": "dev"})) is False
    assert match_object(sel, _pod(labels={"team": "dev", "env": "prod"})) is False
    assert match_object(sel, _pod(labels={"team": "sre"})) is False
    assert match_object(sel, _pod(labels={})) is False
    assert match_object(sel, _pod(labels=None)) is False


def test_label_selectors_allow_dotted_keys_and_arbitrary_values():
    # The MIG-58 name rule is not imposed on label keys/values.
    sel = {"labels": {"app.kubernetes.io/name": "my app"}}
    obj = _pod(labels={"app.kubernetes.io/name": "my app"})
    assert match_object(sel, obj) is True
    raw = _constraint(match=sel)
    assert parse_constraint(raw, TEMPLATES) is not None


def test_combined_selector_is_a_conjunction():
    sel = {"kinds": ["Pod"], "namespaces": ["prod"], "labels": {"team": "sre"}}
    assert match_object(sel, _pod(labels={"team": "sre"})) is True
    assert match_object(sel, _pod(namespace="dev", labels={"team": "sre"})) is False
    assert match_object(sel, {**_pod(), "kind": "Job", "labels": {"team": "sre"}}) is False


def test_parse_accepts_resource_kinds_outside_the_old_workload_enum():
    raw = _constraint(match={"kinds": ["ConfigMap", "Service", "Secret"]})
    assert parse_constraint(raw, TEMPLATES) is not None


# ---------------------------------------------------------------------------
# Rule evaluation
# ---------------------------------------------------------------------------


def _eval(rule, params, obj):
    return evaluate_constraint({"rule": rule, "parameters": params}, obj)


def test_dotted_path_is_read_and_missing_path_is_a_violation():
    rule = {"field": "spec.repos", "op": "subset", "param": "allowed"}
    assert _eval(rule, {"allowed": ["a"]}, _pod(repos=["a"]))["violated"] is False
    missing_leaf = {"kind": "Pod", "metadata": {"name": "p"}, "spec": {}}
    out = _eval(rule, {"allowed": ["a"]}, missing_leaf)
    assert out["violated"] is True and out["reason"] == "missing-field"
    missing_mid = {"kind": "Pod", "metadata": {"name": "p"}}
    out = _eval(rule, {"allowed": ["a"]}, missing_mid)
    assert out["violated"] is True and out["reason"] == "missing-field"


def test_subset_requires_every_element_inside_the_allow_table():
    rule = {"field": "spec.repos", "op": "subset", "param": "allowed"}
    params = {"allowed": ["a", "b"]}
    assert _eval(rule, params, _pod(repos=[]))["violated"] is False  # vacuous
    assert _eval(rule, params, _pod(repos=["a"]))["violated"] is False
    assert _eval(rule, params, _pod(repos=["b", "a"]))["violated"] is False
    out = _eval(rule, params, _pod(repos=["a", "c"]))
    assert out["violated"] is True and out["reason"] == "not-allowed"
    assert _eval(rule, params, _pod(repos=["c"]))["violated"] is True


def test_forbidden_requires_no_hit_in_the_deny_table():
    rule = {"field": "spec.images", "op": "forbidden", "param": "denied"}
    params = {"denied": ["bad", "evil"]}

    def _img_obj(images):
        obj = _pod()
        obj["spec"]["images"] = list(images)
        return obj

    assert _eval(rule, params, _img_obj(["good", "other"]))["violated"] is False
    assert _eval(rule, params, _img_obj([]))["violated"] is False
    out = _eval(rule, params, _img_obj(["good", "evil"]))
    assert out["violated"] is True and out["reason"] == "forbidden-value"
    assert _eval(rule, params, _img_obj(["bad"]))["violated"] is True


def test_max_is_inclusive_at_the_boundary():
    rule = {"field": "spec.replicas", "op": "max", "param": "limit"}
    params = {"limit": 3}
    assert _eval(rule, params, _pod(replicas=3))["violated"] is False
    assert _eval(rule, params, _pod(replicas=0))["violated"] is False
    assert _eval(rule, params, _pod(replicas=2))["violated"] is False
    out = _eval(rule, params, _pod(replicas=4))
    assert out["violated"] is True and out["reason"] == "over-limit"
    # The old off-by-one allowed limit+1; MIG-58 draws the line at limit.
    assert _eval(rule, params, _pod(replicas=4))["violated"] is True
    assert _eval(rule, params, _pod(replicas=True))["violated"] is True


def test_required_needs_a_present_non_empty_value():
    rule = {"field": "metadata.labels.owner", "op": "required", "param": "owner"}
    params = {"owner": "x"}
    assert _eval(rule, params, _pod(labels={"owner": "team-a"}))["violated"] is False
    for empty_labels in [{}, {"owner": ""}]:
        out = _eval(rule, params, _pod(labels=empty_labels))
        assert out["violated"] is True, empty_labels
    out = _eval(rule, params, _pod(labels={"owner": None}))
    assert out["violated"] is True
    missing = _pod(labels={"other": "x"})
    assert _eval(rule, params, missing)["reason"] == "missing-field"
    # Explicit zero / false are real values, not empty.
    bool_rule = {"field": "spec.enabled", "op": "required", "param": "enabled"}
    assert _eval(bool_rule, {"enabled": True}, _pod())["violated"] is False


def test_evaluate_rejects_malformed_constraint():
    assert evaluate_constraint(None, _pod())["violated"] is True
    assert evaluate_constraint({"rule": {"op": "nope"}}, _pod())["violated"] is True
    assert evaluate_constraint({"rule": TEMPLATES["k8s-allowed-repo"]["rule"]}, _pod())["violated"] is True


# ---------------------------------------------------------------------------
# Audit conclusions
# ---------------------------------------------------------------------------


def test_deny_blocks_on_violations_but_warn_and_dryrun_only_record():
    raw = _constraint()
    deny = parse_constraint(raw, TEMPLATES)
    report = audit_objects(deny, [_pod(repos=("a", "c")), _pod(name="p2", repos=("b",))])
    assert report["action"] == "deny"
    assert report["count"] == 1
    assert report["blocked"] is True
    assert [v["name"] for v in report["violations"]] == ["p1"]

    for action in ("warn", "dryrun"):
        c = parse_constraint(_constraint(enforcementAction=action), TEMPLATES)
        r = audit_objects(c, [_pod(repos=("a", "c"))])
        assert r["count"] == 1
        assert r["blocked"] is False
        assert r["action"] == action


def test_deny_without_violations_does_not_block():
    c = parse_constraint(_constraint(), TEMPLATES)
    r = audit_objects(c, [_pod(repos=("a", "b")), _pod(name="p2", repos=("a",))])
    assert r["count"] == 0 and r["violations"] == [] and r["blocked"] is False


def test_audit_skips_objects_outside_the_selector():
    c = parse_constraint(_constraint(), TEMPLATES)
    r = audit_objects(c, [_pod(namespace="dev", repos=("c",)), _pod(namespace="prod", repos=("c",))])
    assert r["count"] == 1 and r["violations"][0]["name"] == "p1"


def test_audit_rejects_bad_batches():
    c = parse_constraint(_constraint(), TEMPLATES)
    assert audit_objects(None, [_pod()]) is None
    assert audit_objects(c, "nope") is None
    assert audit_objects(c, [_pod(), "not-an-object"]) is None
    assert audit_objects(c, [_pod(name=f"p{i}") for i in range(65)]) is None
    assert audit_objects(c, [_pod(name=f"p{i}") for i in range(64)])["count"] == 0


# ---------------------------------------------------------------------------
# Stage machine and rollback
# ---------------------------------------------------------------------------


def test_stages_advance_one_step_at_a_time_and_record_skip():
    ctx = new_context()
    assert ctx["stage"] == "received"
    # The first legal move is received -> parsed; every later stage is a skip.
    for target in ("matched", "evaluated", "reported"):
        assert advance(ctx, target, {}) is False
        assert ctx["stage"] == "received"
        assert ctx["audit"][-1] == f"out-of-order:{target}"

    constraint = parse_constraint(_constraint(), TEMPLATES)
    assert advance(ctx, "parsed", constraint) is True
    assert ctx["stage"] == "parsed"
    # Replay is out of order and leaves state untouched.
    before = copy.deepcopy(ctx)
    assert advance(ctx, "parsed", constraint) is False
    assert ctx["stage"] == "parsed"
    assert ctx["audit"][-1] == "out-of-order:parsed"
    assert ctx["constraint"] == before["constraint"]
    # Backward step is also out of order.
    assert advance(ctx, "received", {}) is False
    assert ctx["stage"] == "parsed"
    # A valid next step with a non-dict payload does not move.
    assert advance(ctx, "matched", None) is False
    assert ctx["stage"] == "parsed"
    assert advance(ctx, "matched", {"objects": [_pod()]}) is True
    assert advance(ctx, "evaluated", {"report": {"count": 0}}) is True
    assert advance(ctx, "reported", {"report": {"count": 0}}) is True
    assert ctx["stage"] == "reported"
    assert ctx["audit"] == [
        "out-of-order:matched",
        "out-of-order:evaluated",
        "out-of-order:reported",
        "stage:parsed",
        "out-of-order:parsed",
        "out-of-order:received",
        "stage:matched",
        "stage:evaluated",
        "stage:reported",
    ]


def test_rollback_restores_the_last_successful_checkpoint():
    ctx = new_context()
    constraint = parse_constraint(_constraint(), TEMPLATES)
    advance(ctx, "parsed", constraint)
    advance(ctx, "matched", {"objects": [_pod()]})
    advance(ctx, "evaluated", {"report": {"count": 1, "blocked": True}})
    rollback(ctx, "undo")
    assert ctx["stage"] == "evaluated"
    assert ctx["report"] == {"count": 1, "blocked": True}
    assert ctx["objects"] == [_pod()]
    assert ctx["constraint"] == constraint
    assert ctx["audit"][-1] == "rollback:undo"


def test_late_rollback_never_rewrites_a_generated_report():
    result = run_audit(_constraint(), TEMPLATES, [_pod(repos=("a", "c"))])
    assert result["stage"] == "reported" and result["fingerprint"]
    ctx = new_context()
    constraint = parse_constraint(_constraint(), TEMPLATES)
    objects = [_pod(repos=("a", "c"))]
    report = audit_objects(constraint, objects)
    advance(ctx, "parsed", constraint)
    advance(ctx, "matched", {"objects": objects})
    advance(ctx, "evaluated", {"report": report})
    advance(ctx, "reported", {"report": report})
    snapshot = copy.deepcopy(ctx["report"])
    rollback(ctx, "late-arrival")
    assert ctx["stage"] == "reported"
    assert ctx["report"] == snapshot
    assert ctx["audit"][-1] == "rollback:late-arrival"


def test_rollback_on_fresh_context_and_bad_context():
    ctx = new_context()
    rollback(ctx, "start")
    assert ctx["stage"] == "received" and ctx["constraint"] is None and ctx["report"] is None
    assert rollback(None) is None


# ---------------------------------------------------------------------------
# End-to-end run and fingerprint
# ---------------------------------------------------------------------------


def _oracle_fingerprint(constraint, objects, report):
    names = sorted(
        str((obj.get("metadata") or {}).get("name"))
        for obj in objects
        if isinstance(obj, dict)
    )
    violation_names = sorted(str(item.get("name")) for item in report.get("violations") or [])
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


def test_run_audit_happy_path_reports_all_stages_and_matches_oracle():
    objects = [_pod(name="p1", repos=("a", "c")), _pod(name="p2", repos=("a", "b"))]
    raw = _constraint()
    result = run_audit(raw, TEMPLATES, objects)
    assert result["stage"] == "reported"
    assert result["audit"] == ["stage:parsed", "stage:matched", "stage:evaluated", "stage:reported"]
    assert result["constraint"] == "allow-repos"
    assert result["action"] == "deny"
    assert result["count"] == 1
    assert result["blocked"] is True
    assert result["violations"][0] == {"name": "p1", "reason": "not-allowed"}
    assert isinstance(result["fingerprint"], str) and len(result["fingerprint"]) == 64
    parsed = parse_constraint(raw, TEMPLATES)
    admitted = [o for o in objects if match_object(parsed["match"], o)]
    report = audit_objects(parsed, admitted)
    assert result["fingerprint"] == _oracle_fingerprint(parsed, admitted, report)


def test_run_audit_warn_does_not_block_and_keeps_fingerprint():
    result = run_audit(_constraint(enforcementAction="warn"), TEMPLATES, [_pod(repos=("a", "c"))])
    assert result["stage"] == "reported"
    assert result["count"] == 1
    assert result["blocked"] is False
    assert result["fingerprint"]


def test_run_audit_invalid_constraint_parks_at_received_without_fingerprint():
    result = run_audit(_constraint(apiVersion="gkp/9"), TEMPLATES, [_pod()])
    assert result["stage"] == "received"
    assert result["fingerprint"] is None
    assert result["blocked"] is False and result["count"] == 0 and result["action"] is None
    assert "parse-failed" in result["audit"]


def test_fingerprint_is_independent_of_object_order():
    objects = [
        _pod(name="p1", repos=("a", "c")),
        _pod(name="p2", repos=("a", "b")),
        _pod(name="p3", namespace="prod", repos=("b",)),
    ]
    first = run_audit(_constraint(), TEMPLATES, objects)
    second = run_audit(_constraint(), TEMPLATES, list(reversed(objects)))
    third = run_audit(_constraint(), TEMPLATES, [objects[2], objects[0], objects[1]])
    assert first["fingerprint"] == second["fingerprint"] == third["fingerprint"]
    assert first["count"] == second["count"] == third["count"] == 1
    assert first["blocked"] == second["blocked"] == third["blocked"] is True


def test_repeated_identical_runs_are_fully_equal():
    raw = _constraint()
    objects = [_pod(name="p1", repos=("a", "c")), _pod(name="p2")]
    a = run_audit(copy.deepcopy(raw), TEMPLATES, copy.deepcopy(objects))
    b = run_audit(copy.deepcopy(raw), TEMPLATES, copy.deepcopy(objects))
    assert a == b


def test_fingerprint_changes_with_each_declared_determinant():
    base_objects = [_pod(name="p1", repos=("a", "c"))]
    base = run_audit(_constraint(), TEMPLATES, base_objects)["fingerprint"]

    assert run_audit(_constraint(constraint="allow-repos-2"), TEMPLATES, base_objects)["fingerprint"] != base
    assert run_audit(_constraint(enforcementAction="warn"), TEMPLATES, base_objects)["fingerprint"] != base
    assert run_audit(_constraint(parameters={"allowed": ["a", "c"]}), TEMPLATES, base_objects)["fingerprint"] != base
    renamed = [_pod(name="p1-renamed", repos=("a", "c"))]
    assert run_audit(_constraint(), TEMPLATES, renamed)["fingerprint"] != base
    extra_violation = [_pod(name="p1", repos=("a", "c")), _pod(name="p2", repos=("c",))]
    assert run_audit(_constraint(), TEMPLATES, extra_violation)["fingerprint"] != base

    max_raw = _constraint(template="k8s-max-replicas", parameters={"limit": 2})
    max_base = run_audit(max_raw, TEMPLATES, [_pod(replicas=5)])["fingerprint"]
    assert run_audit(_constraint(template="k8s-max-replicas", parameters={"limit": 3}), TEMPLATES, [_pod(replicas=5)])["fingerprint"] != max_base


def test_fingerprint_violation_names_are_sorted_and_object_names_sorted():
    # Two violating objects supplied in reverse name order; the fingerprint
    # must canonicalize both name lists.
    objects = [_pod(name="zzz", repos=("c",)), _pod(name="aaa", repos=("c",))]
    fp_rev = run_audit(_constraint(), TEMPLATES, objects)["fingerprint"]
    fp_fwd = run_audit(_constraint(), TEMPLATES, list(reversed(objects)))["fingerprint"]
    assert fp_rev == fp_fwd
    parsed = parse_constraint(_constraint(), TEMPLATES)
    report = audit_objects(parsed, objects)
    assert _oracle_fingerprint(parsed, objects, report) == fp_rev
