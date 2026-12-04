package sdlc.gate

import rego.v1

default result := {"decision": "block", "reason": "No applicable policy rule"}

result := {"decision": "block", "reason": "Critical secrets always block"} if {
	input.finding.category == "secret"
	input.finding.severity == "critical"
} else := {"decision": "block", "reason": "Finding does not map to the supplied control"} if {
	input.finding.control_id != input.control.control_id
} else := {"decision": "block", "reason": "Exception is expired, malformed, or violates separation of duties"} if {
	input.context.exception != null
	not valid_exception
} else := {"decision": "block", "reason": "Medium SCA findings block the release gate without a valid exception"} if {
	input.finding.category == "sca"
	input.finding.severity == "medium"
	input.stage == "release"
	input.context.exception == null
} else := {"decision": "warn", "reason": "Valid exception applies to a medium SCA finding at the release gate"} if {
	input.finding.category == "sca"
	input.finding.severity == "medium"
	input.stage == "release"
	valid_exception
} else := {"decision": "warn", "reason": "Medium SCA finding is advisory outside the release gate"} if {
	input.finding.category == "sca"
	input.finding.severity == "medium"
	input.stage != "release"
} else := {"decision": input.control.enforcement, "reason": "Applied the control's configured enforcement"} if {
	input.finding.control_id == input.control.control_id
	input.control.enforcement in {"block", "warn", "info"}
}

valid_exception if {
	exception := input.context.exception
	is_object(exception)
	is_string(exception.reason)
	count(trim_space(exception.reason)) > 0
	is_string(exception.expiry)
	regex.match(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`, exception.expiry)
	is_string(exception.requested_by)
	count(trim_space(exception.requested_by)) > 0
	not contains(exception.requested_by, "@")
	is_string(exception.approver_id)
	count(trim_space(exception.approver_id)) > 0
	not contains(exception.approver_id, "@")
	is_string(input.context.author_id)
	count(trim_space(input.context.author_id)) > 0
	not contains(input.context.author_id, "@")
	exception.approver_id != input.context.author_id
	is_string(input.context.evaluation_date)
	regex.match(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`, input.context.evaluation_date)
	valid_exception_expiry(exception)
	valid_exception_target(exception)
}

valid_exception_expiry(exception) if {
	object.get(exception, "expires_at", null) == null
	exception.expiry >= input.context.evaluation_date
}

valid_exception_expiry(exception) if {
        object.get(exception, "expires_at", null) == null
        exception.expiry >= input.context.evaluation_date
}

valid_exception_expiry(exception) if {
	is_string(exception.expires_at)
	is_string(input.context.evaluation_time)
	time.parse_rfc3339_ns(exception.expires_at) > time.parse_rfc3339_ns(input.context.evaluation_time)
}

valid_exception_target(exception) if {
        object.get(exception, "control_id", null) == null
        object.get(exception, "finding_id", null) == null
}

valid_exception_target(exception) if {
	object.get(exception, "control_id", null) == null
	object.get(exception, "finding_id", null) == null
}

valid_exception_target(exception) if {
	exception.control_id == input.finding.control_id
}

valid_exception_target(exception) if {
	exception.finding_id == input.finding.fingerprint
}
