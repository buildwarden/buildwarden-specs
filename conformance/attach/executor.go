package attach

import "github.com/buildwarden/buildwarden-specs/conformance/executor"

// Executor is the attachment of an executor (the role "executor"). It is not
// started as an instance: a case starts guests with it, through runner.T's
// Guest, and runs it in them.
type Executor interface {
	Attachment
	Lab() *executor.Lab
}
