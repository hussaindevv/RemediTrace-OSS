"""Interpret machine-readable systemd SSH unit properties conservatively."""

import subprocess

PROPERTIES = "LoadState,ActiveState,SubState"
KNOWN_LOAD = {"loaded", "masked"}
KNOWN_ACTIVE = {"active", "inactive", "failed", "activating", "deactivating", "reloading"}


def observe_unit(unit, run, evidence):
    key = f"unit.{unit}"

    def refuse(reason):
        evidence[key] = "unknown"
        evidence[f"{key}.reason"] = reason
        return "unknown"

    try:
        result = run(["systemctl", "show", f"--property={PROPERTIES}", unit])
    except (OSError, UnicodeError, subprocess.TimeoutExpired) as exc:
        evidence[key] = f"query_error:{type(exc).__name__}"
        return "unknown"

    evidence[f"{key}.returncode"] = str(result.returncode)
    if result.returncode != 0:
        return refuse("systemctl_show_failed")

    props = {}
    for line in result.stdout.splitlines():
        if not line.strip():
            continue
        name, sep, value = line.partition("=")
        if (not sep or name not in PROPERTIES.split(",") or name in props
                or not value or len(value) > 80 or not value.isascii()
                or not all(c.isalnum() or c == "-" for c in value)):
            return refuse("invalid_unit_properties")
        props[name] = value

    if set(props) != set(PROPERTIES.split(",")):
        return refuse("incomplete_unit_properties")

    load = props["LoadState"]
    active = props["ActiveState"]
    sub = props["SubState"]
    evidence.update({f"{key}.load_state": load,
                     f"{key}.active_state": active,
                     f"{key}.sub_state": sub})

    if load == "not-found" and active == "inactive" and sub == "dead":
        state = "not-found"
    elif load in KNOWN_LOAD and active in KNOWN_ACTIVE:
        state = active
    else:
        return refuse("unsupported_or_inconsistent_unit_state")
    evidence[key] = state
    return state


def confirmed_inactive(states):
    """Require at least one observed inactive unit; missing alone is not enough."""
    states = tuple(states)
    return "inactive" in states and all(s in ("inactive", "not-found") for s in states)
