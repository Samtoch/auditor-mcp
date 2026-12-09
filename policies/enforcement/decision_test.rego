package moko.enforcement

import rego.v1

test_critical_delete if {
	result := decision with input as {
		"action": "delete",
		"resource": {"type": "confluence_space", "is_critical": true},
	}
	result.effect == "BLOCK"
	result.reason_codes == ["CRITICAL_RESOURCE_DELETE"]
	result.policy_version == 1
}

test_missing_context_defaults_to_block if {
	result := decision with input as {}
	result.effect == "BLOCK"
	result.reason_codes == ["DEFAULT_DENY"]
}

read_context := {
	"action": "read",
	"resource": {"type": "confluence_space"},
	"policy": {"id": "read-policy", "version": 2, "effect": "ALLOW"},
}

test_read_requires_an_explicit_policy_and_verified_permission if {
	authorized := object.union(read_context, {"underlying_authorized": true})
	allowed := decision with input as authorized
	allowed.effect == "ALLOW"
	allowed.policy_version == 2
	denied := decision with input as read_context
	denied.effect == "BLOCK"
}

test_read_with_explicit_block if {
	blocked := object.union(read_context, {
		"underlying_authorized": true,
		"policy": {"id": "read-policy", "version": 2, "effect": "BLOCK"},
	})
	result := decision with input as blocked
	result.effect == "BLOCK"
	result.matched_policy_ids == ["read-policy"]
}

test_critical_rename_requires_approval_and_underlying_access if {
	request := {
		"action": "rename",
		"resource": {"type": "confluence_space", "is_critical": true},
		"underlying_authorized": true,
	}
	pending := decision with input as request
	pending.effect == "REQUIRE_APPROVAL"
	approved_request := object.union(request, {"approval_verified": true})
	approved := decision with input as approved_request
	approved.effect == "ALLOW"
	unauthorized := object.union(approved_request, {"underlying_authorized": false})
	blocked := decision with input as unauthorized
	blocked.effect == "BLOCK"
}
