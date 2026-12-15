package moko.risk

import rego.v1

findings := [{"control_id": "confluence-anonymous-space-view", "version": 1, "severity": "medium"}] if {
	input.resource.type == "confluence_space"
	input.resource.is_critical == true
	input.evidence.complete == true
	input.evidence.fresh == true
	count(input.evidence.anonymous_view_permission_ids) > 0
}

else := [] if {
	input.resource.type == "confluence_space"
	input.resource.is_critical == true
	input.evidence.complete == true
	input.evidence.fresh == true
	input.evidence.anonymous_view_permission_ids == []
}
