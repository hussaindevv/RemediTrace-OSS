"""Conservative comparison of typed observation snapshots.

Does not collect evidence or infer security improvements.
The caller must independently establish subject identity.
"""

from dataclasses import dataclass

from security_evidence_reporter.fact_policy import Observation


@dataclass(frozen=True)
class FactChange:
    check_id: str
    fact_id: str
    scope: str
    change_type: str
    before_state: str | None
    after_state: str | None
    before_value: bool | int | str | None
    after_value: bool | int | str | None


def _index_snapshot(snapshot):
    if not isinstance(snapshot, (list, tuple)):
        raise TypeError("Expected a list or tuple of observations")

    indexed = {}

    for observation in snapshot:
        if not isinstance(observation, Observation):
            raise TypeError("Invalid observation object")

        key = (
            observation.check_id,
            observation.fact_id,
            observation.scope,
        )

        if key in indexed:
            raise ValueError("Duplicate observation identity")

        indexed[key] = observation

    return indexed


def compare_fact_snapshots(
    before,
    after,
    *,
    same_subject_confirmed=False,
):
    """Return fact changes, never security improvement verdicts.

    Subject confirmation is supplied by the caller and does not
    independently authenticate either snapshot.
    """

    if same_subject_confirmed is not True:
        raise ValueError(
            "Explicit same-subject confirmation required"
        )

    old_facts = _index_snapshot(before)
    new_facts = _index_snapshot(after)

    changes = []

    for key in sorted(set(old_facts) | set(new_facts)):
        old = old_facts.get(key)
        new = new_facts.get(key)

        if old is None:
            change_type = "added"

        elif new is None:
            change_type = "removed"

        elif old.state != new.state:
            change_type = "state_changed"

        elif (
            type(old.value) is not type(new.value)
            or old.value != new.value
        ):
            change_type = "value_changed"

        elif (
            old.source,
            old.privilege,
            old.error_code,
        ) != (
            new.source,
            new.privilege,
            new.error_code,
        ):
            change_type = "provenance_changed"

        else:
            change_type = "unchanged"

        changes.append(
            FactChange(
                check_id=key[0],
                fact_id=key[1],
                scope=key[2],
                change_type=change_type,
                before_state=old.state.value if old else None,
                after_state=new.state.value if new else None,
                before_value=old.value if old else None,
                after_value=new.value if new else None,
            )
        )

    return tuple(changes)
