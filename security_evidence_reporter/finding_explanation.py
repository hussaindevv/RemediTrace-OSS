"""Presentation-only explanations of recorded scanner evidence.

No new observations, verdicts, authentication or policy evaluation.
Historical evidence is interpreted conservatively and never modified.
"""

_ERROR_MESSAGES = {
    "TimeoutExpired": "A collection command exceeded its time limit.",
    "OutputLimitExceeded": "A collection command exceeded its output limit; partial output was rejected.",
    "UnicodeDecodeError": "A collection command returned invalid text; its output was rejected.",
    "UnicodeError": "A collection command returned invalid text; its output was rejected.",
    "PermissionError": "A collection operation reported a permission error.",
    "FileNotFoundError": "A required command or evidence source was not found.",
    "OSError": "A collection operation reported an operating-system error.",
}
_UNITS = ("sshd.service", "ssh.service", "sshd.socket", "ssh.socket")
_ERROR_KEYS = (
    "error", "state_query_error", "zones_query_error", "command_error",
    "fallback_error", "sshd_T_status", "tcp_listener_query",
) + tuple("unit." + unit for unit in _UNITS)


def explain_finding(finding):
    """Return fixed, plain-text display guidance; do not alter the finding."""
    if not isinstance(finding, dict):
        return "No supported finding details are available."
    status = finding.get("status")
    check_id = finding.get("check_id")
    evidence = finding.get("evidence")
    if not isinstance(evidence, dict):
        evidence = {}
    if status == "not_applicable":
        return "This check was reported as not applicable; it is not a PASS."
    budget = evidence.get("scan_budget_status")
    if status == "unknown" and budget == "not_started":
        return "Collection skipped: the shared assessment time budget expired before this check started. No verdict was established."
    if status == "unknown" and budget == "expired_during_check":
        return "Collection unfinished: the shared assessment time budget expired during this check. Its observations were discarded."

    messages = []
    if status == "pass":
        messages.append("The specific checked condition passed; this is not an overall security certification.")
    elif status in ("warning", "fail"):
        messages.append("The reported condition requires review; the result applies only to this check.")
    elif status == "unknown":
        messages.append("No conclusive security verdict was established for this check.")
    else:
        return "No supported finding status is available."

    if check_id == "linux.firewalld.runtime_zones":
        if evidence.get("inspection") == "completed" and evidence.get("zone_count_query") == "completed":
            if evidence.get("active_zone_count") == "0":
                messages.append("Active-zone enumeration completed with no zones reported; traffic protection remains unverified.")
            elif isinstance(evidence.get("active_zone_count"), str) and evidence["active_zone_count"].isascii() and evidence["active_zone_count"].isdigit() and evidence["active_zone_count"].strip("0"):
                messages.append("Runtime zone evidence collected; security verdict not evaluated. Traffic reachability remains unverified.")
        elif evidence.get("inspection") == "incomplete":
            messages.append("Runtime zone inspection was incomplete; some zone details were unavailable.")
        elif "zone_limit" in evidence:
            messages.append("The number of zones exceeded the inspection limit; zone details were not evaluated.")
    if check_id == "linux.ssh.exposure_configuration":
        config = evidence.get("sshd_T_status")
        excerpt = evidence.get("sshd_T_error_excerpt")
        if isinstance(config, str) and config.startswith("nonzero_exit:"):
            if isinstance(excerpt, str) and "permission denied" in excerpt.casefold():
                messages.append("SSH baseline configuration could not be read: the command reported permission denied.")
            else:
                messages.append("The SSH baseline configuration command failed.")
        elif config == "sshd_not_found_in_PATH":
            messages.append("The SSH server executable was not found in the command search path.")
        elif config == "empty_or_unrecognized_output":
            messages.append("No recognized SSH baseline settings were returned.")
        elif config == "completed":
            messages.append("Selected baseline SSH settings were collected; per-connection rules remain unverified.")
        if evidence.get("tcp_listener_query") == "completed":
            messages.append("Local candidate TCP listeners were queried; SSH process ownership and external reachability are unverified.")
        elif evidence.get("tcp_listener_query") == "ss_unavailable":
            messages.append("The local TCP listener query tool was unavailable.")
        elif isinstance(evidence.get("tcp_listener_query"), str) and evidence["tcp_listener_query"].startswith("nonzero_exit:"):
            messages.append("The local TCP listener query failed.")
    if check_id == "linux.ssh.server_state":
        messages.append("Common systemd units alone do not establish SSH absence or external reachability.")

    errors = [evidence.get(key) for key in _ERROR_KEYS]
    errors.extend(value for key, value in evidence.items()
                  if isinstance(key, str) and key.startswith("zone_") and key.endswith(".error"))
    for value in errors:
        if not isinstance(value, str):
            continue
        name = value.removeprefix("query_error:")
        message = _ERROR_MESSAGES.get(name)
        if message and message not in messages:
            messages.append(message)
    return " ".join(messages)
