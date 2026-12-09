package moko.enforcement

import rego.v1

default decision := {
	"effect": "BLOCK",
	"reason_codes": ["DEFAULT_DENY"],
	"matched_policy_ids": [],
	"policy_version": null,
}

rename_effect := "ALLOW" if input.approval_verified == true

else := "REQUIRE_APPROVAL"

decision := {
	"effect": rename_effect,
	"reason_codes": ["CRITICAL_SPACE_RENAME_APPROVAL"],
	"matched_policy_ids": ["critical-confluence-rename"],
	"policy_version": 1,
} if {
	input.action == "rename"
	input.resource.type == "confluence_space"
	input.resource.is_critical == true
	input.underlying_authorized == true
}

decision := {
	"effect": "BLOCK",
	"reason_codes": ["CRITICAL_RESOURCE_DELETE"],
	"matched_policy_ids": ["critical-confluence-delete"],
	"policy_version": 1,
} if {
	input.action == "delete"
	input.resource.type == "confluence_space"
	input.resource.is_critical == true
}

decision := {
	"effect": input.policy.effect,
	"reason_codes": ["SPACE_READ_POLICY"],
	"matched_policy_ids": [input.policy.id],
	"policy_version": input.policy.version,
} if {
	input.action == "read"
	input.resource.type == "confluence_space"
	input.underlying_authorized == true
	input.policy.effect in {"ALLOW", "BLOCK"}
	is_string(input.policy.id)
	is_number(input.policy.version)
	input.policy.version > 0
}
