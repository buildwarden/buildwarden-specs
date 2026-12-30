// Package cases is the executor-initialize suite: the cases that check an
// executor against the requirements of executor-initialize/v1.md, each citing
// the ones it checks.
//
// An executor changes the system it runs in, so each case runs it in a guest
// of its own, a container of a Linux system, beside a stand-in relay that
// records what it is asked (package executor of the harness). What a launcher
// must do, and the requirements of macOS and Windows guests, are in
// not-machine-checked.txt.
package cases

import "github.com/buildwarden/buildwarden-specs/conformance/runner"

const roleExecutor = "executor"

// Cases are the suite's cases.
var Cases = []runner.Case{
	buildInOrder,
	exitCodes,
	initAlias,
	flagForms,
	flagDefaults,
	gatewayVariable,
	noGateway,
	unknownArguments,
	buildAddress,
	resolver,
	resolverUnwritable,
	resolverNoRelay,
	relayWait,
	relayNeverAnswers,
	setupRefused,
	setupInGuestFails,
	reportFails,
	exclusiveDebian,
	exclusiveAlpine,
	exclusiveEL9,
	exclusiveEL10,
	exclusiveFedora,
	exclusiveOwnEL9,
	exclusiveOwnEL10,
	exclusiveOwnFedora,
	exclusiveBare,
	exclusiveUnwritable,
	exclusiveLinks,
	exclusiveHook,
	exclusiveHookLinks,
	appendTool,
	appendNoTool,
	appendFails,
	baseline,
	baselineBundle,
	scriptRun,
	outputStream,
	outputRefused,
	heartbeats,
	hold,
	holdFails,
	fetch,
	post,
	trust,
	usage,
}
