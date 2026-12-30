package cases

import (
	"testing"

	"github.com/buildwarden/buildwarden-specs/conformance/inprocess"
	"github.com/buildwarden/buildwarden-specs/conformance/runner"
	executorinitialize "github.com/buildwarden/buildwarden-specs/executor-initialize"
)

// TestAgainstTheHarness runs the suite against the harness's model executor.
func TestAgainstTheHarness(t *testing.T) {
	t.Parallel()
	inprocess.NeedsGuests(t)
	inprocess.Suite(t, executorinitialize.Spec, Cases)
}

// faults are the model's faults, each with the cases that must fail for it.
var faults = map[string][]runner.Case{
	"alias-unknown":       {initAlias},
	"no-gateway-goes-on":  {noGateway},
	"any-gateway":         {noGateway},
	"unknown-ignored":     {unknownArguments},
	"no-value-ignored":    {unknownArguments},
	"takes-ip":            {buildAddress},
	"no-env-gateway":      {gatewayVariable},
	"first-value":         {flagForms},
	"no-script-name":      {flagForms},
	"no-workdir":          {flagForms},
	"own-directory":       {flagDefaults},
	"script-not-saved-as": {flagForms, flagDefaults},
	"resolver-added":      {resolver},
	"resolver-goes-on":    {resolverUnwritable},
	"resolver-quiet":      {resolverUnwritable},
	"resolver-early":      {resolverUnwritable},
	"resolver-anyway":     {resolverNoRelay},
	"resolver-endless":    {resolverNoRelay},
	"resolver-held":       {holdFails},
	"no-wait":             {buildInOrder, relayWait},
	"short-wait":          {relayNeverAnswers},
	"fast-wait":           {relayWait},
	"any-ca":              {setupRefused},
	"ca-status-ignored":   {setupRefused},
	"config-first":        {buildInOrder},
	"config-status":       {setupRefused},
	"config-twice":        {buildInOrder},
	"config-version":      {setupRefused},
	"always-append":       {exclusiveDebian, exclusiveAlpine, exclusiveEL9, exclusiveEL10, exclusiveFedora, exclusiveBare},
	"always-exclusive":    {appendTool, appendNoTool},
	"bundles-only":        {exclusiveDebian},
	// Of the guests, only Enterprise Linux 10 and Fedora have such links.
	"hash-links-kept":    {exclusiveEL10},
	"links-replaced":     {exclusiveEL9, exclusiveEL10},
	"no-trust-module":    {exclusiveEL9, exclusiveEL10, exclusiveFedora},
	"own-roots-refused":  {exclusiveOwnEL9, exclusiveOwnEL10, exclusiveOwnFedora},
	"distribution-kept":  {exclusiveEL9, exclusiveOwnEL9, exclusiveOwnEL10, exclusiveOwnFedora},
	"links-followed":     {exclusiveLinks},
	"no-hook":            {exclusiveDebian, exclusiveAlpine, exclusiveHook},
	"hook-one-directory": {exclusiveHook},
	"exclusive-goes-on":  {exclusiveUnwritable},
	"tool-failure-kept":  {appendFails},
	"append-unchecked":   {appendFails},
	"append-goes-on":     {appendFails},
	"append-replaces":    {appendNoTool, appendTool},
	"variable-missing":   {baseline, baselineBundle},
	"truststore-made":    {baseline},
	"truststore-goes-on": {setupRefused},
	"no-bazel":           {baseline},
	"path-last":          {baseline, hold},
	"no-input":           {scriptRun},
	"errors-apart":       {scriptRun},
	"no-console":         {scriptRun, outputStream},
	"large-chunks":       {outputStream},
	"output-at-once":     {outputStream},
	"chunk-type":         {outputStream},
	"output-goes-on":     {outputRefused},
	"output-fails":       {outputRefused},
	"no-heartbeat":       {heartbeats},
	"heartbeat-fails":    {heartbeats},
	"no-exit":            {buildInOrder, exitCodes},
	"exit-first":         {scriptRun},
	"exit-zero":          {exitCodes},
	"exit-fails":         {heartbeats},
	"signal-zero":        {exitCodes},
	"no-report":          {setupRefused, setupInGuestFails, exclusiveUnwritable, appendFails},
	"report-by-name":     {setupRefused},
	"report-endless":     {reportFails},
	"report-from-hold":   {holdFails},
	"quiet-failure":      {setupRefused},
	"hold-runs":          {hold},
	"hold-no-file":       {hold},
	"fetch-stops":        {fetch},
	"fetch-no-directory": {fetch},
	"fetch-succeeds":     {fetch},
	"post-name":          {post},
	"post-succeeds":      {post},
	"trust-exclusive":    {trust},
	"usage-succeeds":     {usage},
}

// TestFaults holds each fault's cases to failing for it, and each case to
// having a fault it fails for.
func TestFaults(t *testing.T) {
	t.Parallel()
	inprocess.ExecutorFaults(t, executorinitialize.Spec, Cases, faults)
}
