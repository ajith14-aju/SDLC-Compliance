package sdlc.gate_test

import rego.v1

import data.sdlc.gate

base_finding := {
	"control_id": "CTRL-TEST-001",
	"category": "other",
	"severity": "low",
}

base_control := {
	"control_id": "CTRL-TEST-001",
	"enforcement": "warn",
}

base_context := {
	"evaluation_date": "2026-12-01",
	"author_id": "principal-author",
	"exception": null,
}

input_for(finding, stage, context) := {
	"finding": finding,
	"control": base_control,
	"stage": stage,
	"context": context,
}

test_control_enforcement_fallback if {
	result := gate.result with input as input_for(base_finding, "security", base_context)
	result.decision == "warn"
}

test_control_enforcement_block if {
	control := object.union(base_control, {"enforcement": "block"})
	policy_input := object.union(
		input_for(base_finding, "security", base_context),
		{"control": control},
	)
	result := gate.result with input as policy_input
	result.decision == "block"
}

test_control_enforcement_info if {
	control := object.union(base_control, {"enforcement": "info"})
	policy_input := object.union(
		input_for(base_finding, "security", base_context),
		{"control": control},
	)
	result := gate.result with input as policy_input
	result.decision == "info"
}

test_unknown_enforcement_fails_closed if {
	control := object.union(base_control, {"enforcement": "invalid"})
	policy_input := object.union(
		input_for(base_finding, "security", base_context),
		{"control": control},
	)
	result := gate.result with input as policy_input
	result.decision == "block"
}

test_critical_secret_blocks_even_when_control_is_unmatched if {
	finding := object.union(base_finding, {
		"control_id": "CTRL-OTHER-001",
		"category": "secret",
		"severity": "critical",
	})
	result := gate.result with input as input_for(finding, "security", base_context)
	result.decision == "block"
}

test_unmapped_finding_blocks_closed if {
	finding := object.union(base_finding, {"control_id": "CTRL-OTHER-001"})
	result := gate.result with input as input_for(finding, "security", base_context)
	result.decision == "block"
}

test_medium_sca_warns_before_release if {
	finding := object.union(base_finding, {"category": "sca", "severity": "medium"})
	result := gate.result with input as input_for(finding, "development", base_context)
	result.decision == "warn"
}

test_medium_sca_blocks_release_without_exception if {
	finding := object.union(base_finding, {"category": "sca", "severity": "medium"})
	result := gate.result with input as input_for(finding, "release", base_context)
	result.decision == "block"
}

test_medium_sca_release_accepts_valid_exception_as_warning if {
	finding := object.union(base_finding, {"category": "sca", "severity": "medium"})
	exception := {
		"reason": "Mitigation is scheduled",
		"expiry": "2026-12-31",
		"requested_by": "principal-author",
		"approver_id": "principal-approver",
	}
	context := object.union(base_context, {"exception": exception})
	result := gate.result with input as input_for(finding, "release", context)
	result.decision == "warn"
}

test_exception_is_valid_through_its_expiry_date if {
	finding := object.union(base_finding, {"category": "sca", "severity": "medium"})
	exception := {
		"reason": "Valid on the stated expiry date",
		"expiry": "2026-12-01",
		"requested_by": "principal-author",
		"approver_id": "principal-approver",
	}
	context := object.union(base_context, {"exception": exception})
	result := gate.result with input as input_for(finding, "release", context)
	result.decision == "warn"
}

test_expired_exception_blocks_release if {
	finding := object.union(base_finding, {"category": "sca", "severity": "medium"})
	exception := {
		"reason": "Expired exception",
		"expiry": "2026-11-30",
		"requested_by": "principal-author",
		"approver_id": "principal-approver",
	}
	context := object.union(base_context, {"exception": exception})
	result := gate.result with input as input_for(finding, "release", context)
	result.decision == "block"
}

test_author_cannot_approve_own_exception if {
	finding := object.union(base_finding, {"category": "sca", "severity": "medium"})
	exception := {
		"reason": "Self-approved",
		"expiry": "2026-12-31",
		"requested_by": "principal-author",
		"approver_id": "principal-author",
	}
	context := object.union(base_context, {"exception": exception})
	result := gate.result with input as input_for(finding, "release", context)
	result.decision == "block"
}

test_exception_requires_author_identity if {
	finding := object.union(base_finding, {"category": "sca", "severity": "medium"})
	exception := {
		"reason": "Missing author",
		"expiry": "2026-12-31",
		"requested_by": "principal-author",
		"approver_id": "principal-approver",
	}
	context := object.union(base_context, {
		"author_id": null,
		"exception": exception,
	})
	result := gate.result with input as input_for(finding, "release", context)
	result.decision == "block"
}

test_email_is_not_accepted_as_principal_id if {
	finding := object.union(base_finding, {"category": "sca", "severity": "medium"})
	exception := {
		"reason": "Email is not an identity key",
		"expiry": "2026-12-31",
		"requested_by": "principal-author",
		"approver_id": "approver@example.test",
	}
	context := object.union(base_context, {"exception": exception})
	result := gate.result with input as input_for(finding, "release", context)
	result.decision == "block"
}
