"""Public acceptance tests for the CI pipeline injection audit."""

from __future__ import annotations

import pytest

from ciguard import (
    STAGES,
    audit_pipeline,
    check_permission,
    check_quote,
    classify_trigger,
    compile_workflow,
    decide,
    profile,
    scan_taint,
)


def step(name="echo", run="echo hi", env=None, with_=None):
    return {"name": name, "run": run, "env": env or {}, "with": with_ or {}}


def workflow(name="ci", on=None, permissions=None, steps=None):
    return {
        "name": name,
        "on": on or ["pull_request", "pull_request_target", "push", "workflow_dispatch"],
        "permissions": permissions or {"contents": "read"},
        "jobs": [{"name": "build", "steps": steps or [step()]}],
    }


def doc(**over):
    raw = {"repository": "acme/web", "workflows": [workflow()]}
    raw.update(over)
    return raw


def req(**over):
    raw = {"workflow": "ci", "event": "pull_request_target", "fork": True}
    raw.update(over)
    return raw


def test_profile_and_inline_interpolation_is_refused():
    front = profile()
    assert front["stages"] == list(STAGES) and len(front["stages"]) == 6
    assert front["max_steps"] == 4 and "pull_request_target" in front["events"]
    assert compile_workflow(doc())["state"] == "configured"

    injected = doc(workflows=[workflow(steps=[step(run="echo ${{ github.event.pull_request.title }}")])])
    state = audit_pipeline(injected, req(), 100)
    assert state["state"] == "skipped" and state["reason"] == "injection"
    assert state["stages"] == list(STAGES[:4])


def test_env_indirection_is_the_safe_form():
    safe = doc(workflows=[workflow(steps=[
        step(env={"TITLE": "${{ github.event.pull_request.title }}"}, run='echo "$TITLE"'),
    ])])
    state = audit_pipeline(safe, req(), 100)
    assert state["state"] == "accepted" and state["stages"] == list(STAGES)
    assert state["handle"] == "ci_" + state["digest"] and state["stamp"] == 100


def test_write_all_token_is_refused_for_forked_targets():
    broad = doc(workflows=[workflow(permissions={"all": "write"})])
    state = audit_pipeline(broad, req(), 100)
    assert state["state"] == "skipped" and state["reason"] == "permission"
    assert state["stages"] == list(STAGES[:5])

    narrow = doc(workflows=[workflow(permissions={"contents": "read"})])
    assert audit_pipeline(narrow, req(), 100)["state"] == "accepted"


def test_secrets_from_a_forked_event_are_refused():
    leaky = doc(workflows=[workflow(steps=[
        step(env={"TOKEN": "${{ secrets.TOKEN }}"}, run='curl -H "token: $TOKEN"'),
    ])])
    state = audit_pipeline(leaky, req(), 100)
    assert state["state"] == "skipped" and state["reason"] == "secret"
    assert state["stages"] == list(STAGES[:5])


def test_decision_digest_separates_workflows_and_events():
    first = audit_pipeline(doc(), req(event="push", fork=False), 100)
    second = audit_pipeline(
        doc(workflows=[workflow(name="release")]),
        req(workflow="release", event="push", fork=False),
        100,
    )
    assert first["state"] == "accepted" and second["state"] == "accepted"
    assert first["digest"] != second["digest"]
    assert first["stages"] == list(STAGES) and second["stages"] == list(STAGES)
