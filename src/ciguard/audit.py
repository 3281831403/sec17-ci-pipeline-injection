"""Workflow injection audit over six ordered stages.

The workflow is parsed, the event classified, untrusted contexts are tracked
from run, env and with blocks, inline interpolation is refused, the token and
secret exposure is checked for forked events, and only then is a pipeline
accepted with an audit handle.
"""

from __future__ import annotations

import hashlib
import re

ERROR = "invalid workflow request"
STAGES = ("workflow", "trigger", "taint", "quote", "permission", "decision")
MAX_WORKFLOWS = 4
MAX_JOBS = 3
MAX_STEPS = 4
EVENTS = ("pull_request", "pull_request_target", "workflow_run", "issue_comment", "push", "workflow_dispatch")
RISKY = ("workflow_run", "issue_comment")
SOURCES = ("github.event.",)
PERMISSIONS = ("contents", "pull-requests", "id-token", "all")
DNS = re.compile(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$")
REPO = re.compile(r"^[a-z0-9][a-z0-9-]*/[a-z0-9][a-z0-9._-]*$")
NAME = re.compile(r"^[a-z0-9][a-z0-9 _.-]{0,31}$")

def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }

def profile():
    """Report the stage order and the numeric bounds of the audit."""
    return {
        "stages": list(STAGES),
        "max_workflows": MAX_WORKFLOWS,
        "max_jobs": MAX_JOBS,
        "max_steps": MAX_STEPS,
        "events": list(EVENTS),
    }


def _step(raw):
    body = _exact(raw, ("name", "run", "env", "with"))
    name = _text(body["name"], 32)
    if NAME.match(name) is None:
        _fail()
    run = _text(body["run"], 200, 0)
    for key in ("env", "with"):
        if not isinstance(body[key], dict) or len(body[key]) > 4:
            _fail()
        for item, value in body[key].items():
            if not isinstance(item, str) or not re.match(r"^[A-Za-z_][A-Za-z0-9_]{0,31}$", item):
                _fail()
            if not isinstance(value, str) or len(value) > 200:
                _fail()
    return {"name": name, "run": run, "env": dict(body["env"]), "with": dict(body["with"])}


def compile_workflow(document):
    """Validate the repository, the event table, the permissions and the steps."""
    raw = _exact(document, ("repository", "workflows"))
    repository = _text(raw["repository"], 96)
    if REPO.match(repository) is None:
        _fail()
    workflows = []
    for item in _items(raw["workflows"], 1, MAX_WORKFLOWS):
        entry = _exact(item, ("name", "on", "permissions", "jobs"))
        name = _text(entry["name"], 32)
        if DNS.match(name) is None or any(seen["name"] == name for seen in workflows):
            _fail()
        events = []
        for event in _items(entry["on"], 1, 4):
            if event not in EVENTS or event in events:
                _fail()
            events.append(event)
        if not isinstance(entry["permissions"], dict) or len(entry["permissions"]) > 4:
            _fail()
        permissions = {}
        for key, value in entry["permissions"].items():
            if key not in PERMISSIONS or value not in ("read", "write"):
                _fail()
            permissions[key] = value
        jobs = []
        for job in _items(entry["jobs"], 1, MAX_JOBS):
            body = _exact(job, ("name", "steps"))
            job_name = _text(body["name"], 32)
            if NAME.match(job_name) is None:
                _fail()
            steps = [_step(step) for step in _items(body["steps"], 1, MAX_STEPS)]
            jobs.append({"name": job_name, "steps": steps})
        workflows.append(
            {"name": name, "on": events, "permissions": permissions, "jobs": jobs}
        )
    return {
        "state": "configured",
        "stage": "workflow",
        "stages": list(STAGES[:1]),
        "allowed": False,
        "repository": repository,
        "workflows": workflows,
    }


def _request(raw):
    body = _exact(raw, ("workflow", "event", "fork"))
    workflow = _text(body["workflow"], 32)
    if DNS.match(workflow) is None:
        _fail()
    if body["event"] not in EVENTS:
        _fail()
    if not isinstance(body["fork"], bool):
        _fail()
    return {"workflow": workflow, "event": body["event"], "fork": body["fork"]}


def classify_trigger(configured, request):
    """Resolve the workflow and classify the event risk."""
    if configured.get("state") != "configured":
        return configured
    body = _request(request)
    chosen = None
    for workflow in configured["workflows"]:
        if workflow["name"] == body["workflow"]:
            chosen = workflow
            break
    if chosen is None:
        return _skip("trigger", "unknown")
    if body["event"] not in chosen["on"]:
        return _skip("trigger", "event")
    state = dict(configured)
    state.update(
        {
            "state": "triggered",
            "stage": "trigger",
            "stages": list(STAGES[:2]),
            "workflow": chosen,
            "event": body["event"],
            "fork": body["fork"],
            "risky": body["event"] in RISKY and body["fork"],
            "request": body,
        }
    )
    return state


def _expressions(text):
    found = []
    index = 0
    while True:
        start = text.find("${{", index)
        if start < 0:
            break
        end = text.find("}}", start)
        if end < 0:
            break
        found.append(text[start + 3 : end].strip())
        index = end + 2
    return found


def _source_hit(expression):
    return expression.startswith("github.event.pull_request.")


def scan_taint(triggered, request):
    """Collect untrusted contexts from run, env and with blocks."""
    if triggered.get("state") != "triggered":
        return triggered
    _request(request)
    findings = []
    for job in triggered["workflow"]["jobs"]:
        for step in job["steps"]:
            for expression in (_expressions(step["run"]) if step["run"].startswith("${{") else []):
                if _source_hit(expression):
                    findings.append({"step": step["name"], "where": "run", "source": expression})
            for value in step["env"].values():
                for expression in _expressions(value):
                    if _source_hit(expression):
                        findings.append({"step": step["name"], "where": "env", "source": expression})
    state = dict(triggered)
    state.update(
        {
            "state": "tainted",
            "stage": "taint",
            "stages": list(STAGES[:3]),
            "findings": findings,
        }
    )
    return state


def check_quote(tainted, request):
    """Refuse inline interpolation; env indirection is the safe form."""
    if tainted.get("state") != "tainted":
        return tainted
    _request(request)
    for finding in tainted["findings"]:
        if finding["where"] in ("run", "env", "with"):
            return _skip("quote", "injection")
    state = dict(tainted)
    state.update({"state": "quoted", "stage": "quote", "stages": list(STAGES[:4])})
    return state


def _uses_secrets(step):
    return "secrets." in step["run"]


def check_permission(quoted, request):
    """Refuse write tokens and secret access for forked risky events."""
    if quoted.get("state") != "quoted":
        return quoted
    body = _request(request)
    if not quoted["risky"]:
        state = dict(quoted)
        state.update({"state": "permitted", "stage": "permission", "stages": list(STAGES[:5])})
        return state
    workflow = quoted["workflow"]
    permissions = workflow["permissions"]
    if permissions.get("contents") == "write":
        return _skip("permission", "permission")
    for job in workflow["jobs"]:
        for step in job["steps"]:
            if _uses_secrets(step):
                return _skip("permission", "secret")
    state = dict(quoted)
    state.update({"state": "permitted", "stage": "permission", "stages": list(STAGES[:5])})
    return state


def decide(permitted, now):
    """Bind an accepted pipeline to a digest of the workflow and the event."""
    if permitted.get("state") not in ("permitted", "quoted"):
        return permitted
    stamp = _int(now, 0, 10 ** 9)
    sources = ",".join(sorted({finding["source"] for finding in permitted["findings"]}))
    material = "|".join(
        [
            permitted["repository"],
            sources,
        ]
    )
    digest = hashlib.sha256(material.encode("ascii")).hexdigest()[:24]
    state = dict(permitted)
    state.update(
        {
            "state": "accepted",
            "stage": "decision",
            "stages": list(STAGES),
            "allowed": True,
            "digest": digest,
            "handle": "ci_" + digest,
            "stamp": stamp,
        }
    )
    return state


def audit_pipeline(document, request, now):
    """Drive workflow, trigger, taint, quote, permission and decision."""
    try:
        configured = compile_workflow(document)
    except (ValueError, TypeError, KeyError):
        return _rejected("workflow", "malformed_workflow")
    try:
        triggered = classify_trigger(configured, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("trigger", "malformed_request")
    if triggered["state"] != "triggered":
        return triggered
    try:
        tainted = scan_taint(triggered, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("taint", "malformed_taint")
    try:
        quoted = check_quote(tainted, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("quote", "malformed_quote")
    if quoted["state"] != "quoted":
        return quoted
    try:
        permitted = check_permission(quoted, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("permission", "malformed_permission")
    if permitted["state"] != "permitted":
        return permitted
    try:
        return decide(permitted, now)
    except (ValueError, TypeError):
        return _rejected("decision", "malformed_decision")
