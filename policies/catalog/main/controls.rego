package main

import rego.v1

deny contains "promoted controls require a named human verifier" if {
	not is_string(input.verified_by)
}

deny contains "promoted controls require a named human verifier" if {
	is_string(input.verified_by)
	count(trim_space(input.verified_by)) == 0
}

deny contains "verified_by must be a principal ID, not an email address" if {
	is_string(input.verified_by)
	contains(input.verified_by, "@")
}

deny contains "promoted controls require a verification date" if {
	input.verified_on == null
}
