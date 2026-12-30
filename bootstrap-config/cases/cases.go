// Package cases is the bootstrap-config suite: the cases that check an implementation
// against the requirements of bootstrap-config/v1.md, each citing the ones it checks.
//
// Against a relay it checks the carrier (BOOTCFG-1 to BOOTCFG-3), against a
// collector the document the producer supplied it (BOOTCFG-4 to BOOTCFG-6),
// and against an executor how it reads the config and what it then trusts
// (BOOTCFG-7, and BOOTCFG-9 to BOOTCFG-13).
package cases

import "github.com/buildwarden/buildwarden-specs/conformance/runner"

const roleExecutor = "executor"

// Cases are the suite's cases.
var Cases = []runner.Case{
	carriesAccepted,
	carriesEmpty,
	carriesBlank,
	carriesRejected,
	collectorHasNone,
	collectorFails,
	collectorUnreachable,
	producedValid,
	producedSame,
	producedNone,
	appliesMode,
	readsOnce,
	emptyConfig,
	refusedConfig,
	rejects,
	defaults,
}
