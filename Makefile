.PHONY: check check-ledger check-docs check-suite check-coverage check-modules check-tidy check-release tidy vet test

# The eleven specifications, each a Go module in its own directory, and the
# harness they share. Every target that works on modules goes through these,
# and the release and implementations workflows read SPECS from here, so a new
# specification is added to this line alone.
SPECS := bootstrap-config collector-inputs collector-outputs driver-registry executor-initialize relay-claim relay-guest-api relay-release-forms relay-shape-hyperv-vm relay-shape-linux-vm relay-shape-oci-image
MODULES := conformance $(SPECS)

# The ledger format's directories, each a Go module that requires nothing.
# They are not in SPECS or in go.work: they have no suite, no command and no
# numbered requirements, which is what the targets over SPECS check.
# check-ledger holds them to RELAY-05 (build-ledger/README.md), and the release
# workflow reads LEDGER from here.
LEDGER := build-ledger metadata-artifact metadata-environment metadata-environment-container metadata-http-body metadata-http-headers metadata-http-open metadata-redacted environment-oci-image environment-vm-disk-chain
HARNESS := github.com/buildwarden/buildwarden-specs/conformance

# The repository's own checks, run from the root through the workspace.
SPECCHECK := go run ./conformance/internal/speccheck

# The ref a change is measured from by the release checks.
BASE ?= origin/main

# Set (to anything) when the change goes to a pre-release branch, one whose
# changes are tagged as pre-releases until they are released: check-release and
# check-ledger then hold it to that branch's rules (release -program). main is
# one until BuildWarden 1.0.0, so it is set here, for ci and a checkout alike;
# the change that releases 1.0.0 empties it. PROGRAM= on the command line
# checks by the rules main has from then on.
PROGRAM ?= 1

# The branch the change goes to, when it is known: ci sets it, and the
# development loop names it in WF_TRUNK. check-ledger measures a schema and its
# document from it, and from BASE without it, and refuses a working draft of
# the ledger format that goes to main.
INTO ?= $(WF_TRUNK)

# How long one package's tests may take. The executor's cases run in containers,
# whose images the first run on a host makes from package mirrors, and that
# passes go's own limit of 10 minutes on a slow one.
TEST_TIMEOUT := 30m

# Everything ci runs. Each module is built from the working tree, through
# go.work, so a change to the harness is tested against every specification's
# cases.
check: check-docs vet test check-coverage check-modules check-tidy check-release check-ledger

# The checks that read documents only, over the eleven directories: layout,
# headers and sections, requirement identifiers and lists, schemas and
# examples, the OpenAPI files, and the collector documents' common part.
check-docs:
	@echo "speccheck docs: $(SPECS)"; $(SPECCHECK) docs $(SPECS)

# The green of a suite stage and of its merge: check-docs, then go vet, go
# test and the coverage check for the directories DIRS names.
check-suite:
	@set -e; [ -n "$(DIRS)" ] || { echo 'check-suite: name the directories, DIRS="<directory>..."' >&2; exit 2; }; \
	for d in $(DIRS); do \
		case " $(MODULES) " in *" $$d "*) ;; *) echo "check-suite: $$d is not one of: $(MODULES)" >&2; exit 2;; esac; \
	done
	@$(MAKE) --no-print-directory check-docs
	@set -e; for m in $(DIRS); do echo "go vet: $$m"; (cd $$m && go vet ./...); done
	@set -e; for m in $(DIRS); do echo "go test: $$m"; (cd $$m && go test -timeout $(TEST_TIMEOUT) ./...); done
	@$(MAKE) --no-print-directory check-coverage SPECS="$(filter $(SPECS),$(DIRS))"

# Each requirement of each specification is cited by a case of its own suite
# or listed as not machine-checked; each command runs the check on its own
# suite.
check-coverage:
	@set -e; for m in $(SPECS); do (cd $$m && go run ./cmd/bw-conformance-$$m requirements -check); done

# No go.mod requires the kit or carries a replace line, and go.work's replace
# line names the version at the head of conformance/CHANGELOG.md.
check-modules:
	@echo "speccheck modules"; $(SPECCHECK) modules $(SPECS)

# Each module's go.mod and go.sum are what make tidy writes: their digests
# are the same after make tidy as before. The files are left as make tidy
# wrote them, so that a failure is fixed by committing them.
TIDY_FILES = for m in $(MODULES); do for f in go.mod go.sum; do \
		if [ -f $$m/$$f ]; then cksum $$m/$$f; else echo "absent $$m/$$f"; fi; done; done
check-tidy:
	@set -e; before=$$($(TIDY_FILES)); \
	$(MAKE) --no-print-directory tidy >/dev/null; \
	after=$$($(TIDY_FILES)); \
	if [ "$$before" != "$$after" ]; then \
		echo "check-tidy: make tidy changes these files; commit what it wrote:" >&2; \
		printf '%s\n' "$$after" | grep -vxF -e "$$before" | awk '{ print "  " $$NF }' >&2; exit 1; \
	fi; \
	echo "check-tidy: make tidy changes nothing"

# A change to a directory adds a version to its CHANGELOG.md higher than its
# newest tag, and a changed specification's go.mod names the harness version
# at the head of conformance/CHANGELOG.md. With PROGRAM, a changed directory
# is headed by the next minor after its newest release, the version its
# pre-release tags are of, and a changed specification names, unless the
# harness's head is released, the pre-release of it the tree's harness is:
# its newest tag, or, when the change touches the harness, the next -dev tag.
# The newest-tag rule counts releases only, so a patch may stay below the
# version a pre-release is of. The change is measured from the merge base of
# BASE and HEAD, so the history and the tags must be there. With PROGRAM the
# harness alone is measured from its newest pre-release tag of its head, once
# it has one: the merge base does not say whether the tree's harness is the
# one tagged.
check-release:
	@echo "speccheck release: from $(BASE)$(if $(PROGRAM), (a pre-release branch's change))"; \
	$(SPECCHECK) release -base $(BASE) $(if $(PROGRAM),-program) $(SPECS)

# The ledger format's documents, in LEDGER: each module builds, and
# ledgercheck, whose own tests run first, checks the documents, the schemas,
# that the two change together, and the versions (the package comment of
# ledgercheck/ lists what). It is built outside the workspace, as the modules
# are: go.work may use no module but the harness and SPECS.
check-ledger: export GOWORK = off
check-ledger:
	@set -e; for m in $(LEDGER); do echo "go vet: $$m"; (cd $$m && go vet ./... && go mod tidy -diff); done
	@echo "go vet, go test: ledgercheck"; cd ledgercheck && go vet ./... && go mod tidy -diff && go test ./...
	@set -e; cd ledgercheck; \
	go run . docs $(if $(INTO),-into $(INTO)) $(LEDGER); \
	go run . pairs -base $(if $(INTO),origin/$(INTO),$(BASE)) $(LEDGER); \
	go run . release -base $(BASE) $(if $(PROGRAM),-program) $(LEDGER)

vet:
	@set -e; for m in $(MODULES); do echo "go vet: $$m"; (cd $$m && go vet ./...); done

test:
	@set -e; for m in $(MODULES); do echo "go test: $$m"; (cd $$m && go test -timeout $(TEST_TIMEOUT) ./...); done

# Tidies every module's go.mod and go.sum outside the workspace. A
# specification names a harness version that has no tag until it is released,
# which go mod tidy cannot resolve, so each specification is tidied with a
# temporary replace of the harness by ../conformance, which is dropped again
# whether or not the tidy succeeded. The go.mod is then left listing the
# harness's own dependencies at the versions the harness names, and go.sum
# has no line for the harness itself.
tidy:
	@set -e; echo "go mod tidy: conformance"; cd conformance && GOWORK=off go mod tidy
	@set -e; for m in $(SPECS); do \
		echo "go mod tidy: $$m"; \
		( cd $$m; \
		  go mod edit -replace=$(HARNESS)=../conformance; \
		  status=0; GOWORK=off go mod tidy || status=$$?; \
		  go mod edit -dropreplace=$(HARNESS); \
		  exit $$status ); \
	done
