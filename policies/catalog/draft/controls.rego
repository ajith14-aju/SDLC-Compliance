package main

import rego.v1

deny contains "draft controls must be marked ai_generated: true" if {
	input.ai_generated != true
}

deny contains "draft controls must have null verification fields" if {
	input.verified_by != null
}

deny contains "draft controls must have null verification fields" if {
	input.verified_on != null
}
