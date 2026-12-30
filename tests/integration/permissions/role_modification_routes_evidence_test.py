"""Check the recorded role-editing counterexample without connecting to the lab."""

import json
from pathlib import Path


EVIDENCE = Path(__file__).parent / "evidence"


def object_value(value: object) -> dict[str, object]:
    """Require an object at the saved JSON boundary."""
    assert isinstance(value, dict)
    assert all(isinstance(key, str) for key in value)
    return dict(value)


def list_value(value: object) -> list[object]:
    """Require a list before inspecting saved rows."""
    assert isinstance(value, list)
    return list(value)


def results() -> dict[str, object]:
    """Read the completed repeat with the unchanged-assignment refresh control."""
    return object_value(
        json.loads(
            (EVIDENCE / "role-modification-routes-results.json").read_text(
                encoding="utf-8-sig"
            )
        )
    )


def cases() -> dict[str, dict[str, object]]:
    """Index the two independently created accounts by their assigned boundary."""
    rows = [object_value(row) for row in list_value(results()["cases"])]
    assert len(rows) == 2
    indexed: dict[str, dict[str, object]] = {}
    for row in rows:
        boundary = row["boundary"]
        assert isinstance(boundary, str)
        indexed[boundary] = row
    assert set(indexed) == {"inside", "outside"}
    return indexed


def test_role_edit_gives_hijack_without_new_deployment_on_that_collection() -> None:
    """An actual SYSTEM marker and a provider collection denial prove the split."""
    row = cases()["outside"]
    assert row["beforeEditAccepted"] is False
    assert row["roleEditAccepted"] is True
    assert row["unchangedAssignmentSaveAccepted"] is True
    assert row["codeEditAccepted"] is True
    assert row["deploymentAccepted"] is False
    assert row["assignmentWidenAccepted"] is False
    assert row["verifiedSystemExecution"] is True
    marker = object_value(row["observedMarker"])
    assert marker["sid"] == "S-1-5-18"
    assert marker["nonce"] == row["markerNonce"]
    denial = object_value(row["deploymentError"])
    description = denial["providerDescription"]
    assert isinstance(description, str)
    assert "SMS_Collection" in description
    assert "permission" in description
    assert object_value(row["assignmentError"])["providerErrorCode"] == 1078462249


def test_same_native_deployment_request_has_a_working_inside_control() -> None:
    """The rejected outside request is not explained by an invalid advertisement."""
    rows = cases()
    inside = rows["inside"]
    assert inside["beforeEditAccepted"] is False
    assert inside["roleEditAccepted"] is True
    assert inside["unchangedAssignmentSaveAccepted"] is True
    assert inside["deploymentAccepted"] is True
    assert inside["codeEditAccepted"] is True
    assert inside["verifiedSystemExecution"] is True
    assert inside["actor"] != rows["outside"]["actor"]
    report = results()
    assert inside["assignedCollection"] == report["targetCollection"]
    assert rows["outside"]["assignedCollection"] == report["emptyCollection"]
    assert report["emptyCollection"] != report["targetCollection"]


def test_both_accounts_obtain_the_same_complete_operation_list() -> None:
    """Different results come from usable boundaries, not different editing rights."""
    rows = cases()
    assert rows["outside"]["initialOperations"] == rows["inside"]["initialOperations"]
    assert rows["outside"]["initialOperations"] == [
        {"ObjectTypeID": 27, "GrantedOperations": 3}
    ]
    assert rows["outside"]["savedOperations"] == rows["inside"]["savedOperations"]
    # The first run's enumeration omitted lazy permission arrays. The independent
    # audit retrieves complete instances and checks the pre-existing baseline.
    audit = object_value(
        json.loads(
            (EVIDENCE / "role-modification-routes-original-roles.json").read_text(
                encoding="utf-8-sig"
            )
        )
    )
    original_roles = [object_value(row) for row in list_value(audit["roles"])]
    full = next(row for row in original_roles if row["roleID"] == "SMS0001R")
    expected = {
        (operation["ObjectTypeID"], operation["GrantedOperations"])
        for operation in map(object_value, list_value(full["operations"]))
    }
    actual = {
        (operation["ObjectTypeID"], operation["GrantedOperations"])
        for operation in map(
            object_value, list_value(rows["outside"]["savedOperations"])
        )
    }
    assert actual == expected


def test_original_roles_and_temporary_resources_are_restored() -> None:
    """A completed experiment also requires unchanged original roles and cleanup."""
    report = results()
    assert report["cleanupComplete"] is True
    assert report["originalRolesUnchanged"] is True
    assert report["originalRolesBefore"] == report["originalRolesAfter"]
    assert all(row["cleanupComplete"] is True for row in cases().values())
    definitions = object_value(
        json.loads(
            (EVIDENCE / "role-modification-routes-original-roles.json").read_text(
                encoding="utf-8-sig"
            )
        )
    )
    assert definitions["roleCount"] == 15
    assert definitions["allOriginalDefinitionsMatch"] is True
    for raw_role in list_value(definitions["roles"]):
        role = object_value(raw_role)
        assert role["nameUnchanged"] is True
        assert role["operationsUnchanged"] is True
        assert list_value(role["operations"])
    cleanup = object_value(
        json.loads(
            (EVIDENCE / "role-modification-routes-cleanup.json").read_text(
                encoding="utf-8-sig"
            )
        )
    )
    assert cleanup["remainingServerObjects"] == 0
    assert cleanup["remainingADUsers"] == 0
    assert cleanup["remainingDiscoveredUsers"] == 0
    assert cleanup["remainingClientPolicies"] == 0
    assert cleanup["remainingMarkers"] == 0
