package moko.risk

import rego.v1

critical := {"type": "confluence_space", "is_critical": true}

test_fresh_grant_is_a_finding if {
	result := findings with input as {
		"resource": critical,
		"evidence": {"complete": true, "fresh": true, "anonymous_view_permission_ids": ["grant-1"]},
	}
	result[0].control_id == "confluence-anonymous-space-view"
}

test_fresh_complete_absence_is_a_pass if {
	result := findings with input as {
		"resource": critical,
		"evidence": {"complete": true, "fresh": true, "anonymous_view_permission_ids": []},
	}
	result == []
}

test_stale_or_incomplete_evidence_is_undefined if {
	not findings with input as {
		"resource": critical,
		"evidence": {"complete": true, "fresh": false, "anonymous_view_permission_ids": []},
	}
	not findings with input as {
		"resource": critical,
		"evidence": {"complete": false, "fresh": true, "anonymous_view_permission_ids": []},
	}
}
