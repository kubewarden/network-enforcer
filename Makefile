# Image URL to use all building/pushing image targets
IMG ?= controller:latest

# Get the currently used golang install path (in GOPATH/bin, unless GOBIN is set)
ifeq (,$(shell go env GOBIN))
GOBIN=$(shell go env GOPATH)/bin
else
GOBIN=$(shell go env GOBIN)
endif

# CONTAINER_TOOL defines the container tool to be used for building images.
# Docker is the default. Podman (`CONTAINER_TOOL=podman`) is supported for the
# image builds and the e2e tests, e.g. on RHEL, Oracle Linux and SUSE hosts.
CONTAINER_TOOL ?= docker

# kind selects its node provider from this variable. Keep it in sync with
# CONTAINER_TOOL so the e2e cluster is created with the same tool.
ifeq ($(CONTAINER_TOOL),podman)
export KIND_EXPERIMENTAL_PROVIDER ?= podman
endif

# Setting SHELL to bash allows bash commands to be executed by recipes.
# Options are set to exit when a recipe line exits non-zero or a piped command fails.
SHELL = /usr/bin/env bash -o pipefail
.SHELLFLAGS = -ec

.PHONY: all
all: controller

##@ General

# The help target prints out all targets with their descriptions organized
# beneath their categories. The categories are represented by '##@' and the
# target descriptions by '##'. The awk command is responsible for reading the
# entire set of makefiles included in this invocation, looking for lines of the
# file as xyz: ## something, and then pretty-format the target and help. Then,
# if there's a line with ##@ something, that gets pretty-printed as a category.
# More info on the usage of ANSI control characters for terminal formatting:
# https://en.wikipedia.org/wiki/ANSI_escape_code#SGR_parameters
# More info on the awk command:
# http://linuxcommand.org/lc3_adv_awk.php

.PHONY: help
help: ## Display this help.
	@awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make \033[36m<target>\033[0m\n"} /^[a-zA-Z_0-9-]+:.*?##/ { printf "  \033[36m%-15s\033[0m %s\n", $$1, $$2 } /^##@/ { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) } ' $(MAKEFILE_LIST)

##@ Development

REPO ?= ghcr.io/kubewarden/network-enforcer
TAG ?= latest

define BUILD_template =
.PHONY: build-$(1)-image
build-$(1)-image:
ifeq ($(CONTAINER_TOOL),docker)
	docker buildx build -f package/Dockerfile.$(1) \
	-t "$(REPO)/$(1):$(TAG)" --load .
else
	$(CONTAINER_TOOL) build -f package/Dockerfile.$(1) \
	-t "$(REPO)/$(1):$(TAG)" .
endif
	@echo "Built $(REPO)/$(1):$(TAG)"

E2E_DEPS += build-$(1)-image
endef

TARGET=controller agent
$(foreach T,$(TARGET),$(eval $(call BUILD_template,$(T))))

.PHONY: manifests
manifests: ## Generate webhook configuration, CRDs and RBAC.
	$(CONTROLLER_GEN) crd rbac:roleName=controller-role webhook \
		paths="./api/v1alpha1" paths="./internal/controller" \
		output:crd:artifacts:config=charts/network-enforcer/templates/crd \
		output:rbac:artifacts:config=charts/network-enforcer/templates/controller \
		output:webhook:none
	sed -i 's/controller-role/{{ include "network-enforcer.fullname" . }}-controller/' \
		charts/network-enforcer/templates/controller/role.yaml
	# Inject Helm labels after the name line
	sed -i '/^  name:/a\  labels:\n  {{- include "network-enforcer.labels" . | nindent 4 }}' \
		charts/network-enforcer/templates/controller/role.yaml

.PHONY: generate
generate: manifests generate-chart-values generate-crd-docs generate-agent-proto ## Generate code containing DeepCopy, DeepCopyInto, and DeepCopyObject method implementations.
	$(CONTROLLER_GEN) object:headerFile="hack/boilerplate.go.txt" paths="./..."

.PHONY: generate-crd-docs
generate-crd-docs: ## Generate CRD documentation.
	$(MAKE) -C docs/crds asciidoc

.PHONY: fmt
fmt: ## Run go fmt against code.
	go fmt ./...

.PHONY: vet
vet: ## Run go vet against code.
	go vet ./...

.PHONY: test
test: fmt vet setup-envtest ## Run tests.
	KUBEBUILDER_ASSETS="$(shell $(ENVTEST) use $(ENVTEST_K8S_VERSION) --bin-dir $(LOCALBIN) -p path)"    go test $$(go list ./... | grep -v /e2e) -race -test.v -coverprofile coverage/cover.out -covermode=atomic

.PHONY: lint
lint: golangci-lint ## Run golangci-lint linter
	"$(GOLANGCI_LINT)" run

.PHONY: lint-fix
lint-fix: golangci-lint ## Run golangci-lint linter and perform fixes
	"$(GOLANGCI_LINT)" run --fix

.PHONY: lint-config
lint-config: golangci-lint ## Verify golangci-lint linter configuration
	"$(GOLANGCI_LINT)" config verify

##@ Build

.PHONY: controller
controller: fmt ## Build controller binary.
	CGO_ENABLED=0 GOOS=linux go build -ldflags "-X main.buildVersion=$${VERSION}" -o bin/controller ./cmd/controller

.PHONY: agent
agent: fmt ## Build agent binary.
	CGO_ENABLED=0 GOOS=linux go build -ldflags "-X main.buildVersion=$${VERSION}" -o bin/agent ./cmd/agent

# If you wish to build the manager image targeting other platforms you can use the --platform flag.
# (i.e. docker build --platform linux/arm64). However, you must enable docker buildKit for it.
# More info: https://docs.docker.com/develop/develop-images/build_enhancements/
.PHONY: docker-build
docker-build: ## Build docker image with the manager.
	$(CONTAINER_TOOL) build -t ${IMG} .

.PHONY: docker-push
docker-push: ## Push docker image with the manager.
	$(CONTAINER_TOOL) push ${IMG}

# PLATFORMS defines the target platforms for the manager image be built to provide support to multiple
# architectures. (i.e. make docker-buildx IMG=myregistry/mypoperator:0.0.1). To use this option you need to:
# - be able to use docker buildx. More info: https://docs.docker.com/build/buildx/
# - have enabled BuildKit. More info: https://docs.docker.com/develop/develop-images/build_enhancements/
# - be able to push the image to your registry (i.e. if you do not set a valid value via IMG=<myregistry/image:<tag>> then the export will fail)
# To adequately provide solutions that are compatible with multiple platforms, you should consider using this option.
PLATFORMS ?= linux/arm64,linux/amd64,linux/s390x,linux/ppc64le
.PHONY: docker-buildx
docker-buildx: ## Build and push docker image for the manager for cross-platform support
	# copy existing Dockerfile and insert --platform=${BUILDPLATFORM} into Dockerfile.cross, and preserve the original Dockerfile
	sed -e '1 s/\(^FROM\)/FROM --platform=\$$\{BUILDPLATFORM\}/; t' -e ' 1,// s//FROM --platform=\$$\{BUILDPLATFORM\}/' Dockerfile > Dockerfile.cross
	- $(CONTAINER_TOOL) buildx create --name network-enforcer-builder
	$(CONTAINER_TOOL) buildx use network-enforcer-builder
	- $(CONTAINER_TOOL) buildx build --push --platform=$(PLATFORMS) --tag ${IMG} -f Dockerfile.cross .
	- $(CONTAINER_TOOL) buildx rm network-enforcer-builder
	rm Dockerfile.cross

##@ Deployment

##@ Dependencies

## Location to install dependencies to
LOCALBIN ?= $(shell pwd)/bin
$(LOCALBIN):
	mkdir -p "$(LOCALBIN)"

## Tool Versions
# renovate: datasource=go depName=sigs.k8s.io/controller-tools
CONTROLLER_TOOLS_VERSION ?= v0.23.0
# renovate: datasource=go depName=github.com/losisin/helm-values-schema-json/v2
HELM_VALUES_SCHEMA_JSON_VERSION ?= v3.0.1
# renovate: datasource=go depName=github.com/bufbuild/buf
BUF_VERSION ?= v1.76.0

#ENVTEST_VERSION is the version of controller-runtime. setup-envtest uses the same version tags (i.e. v0.20.4)
ENVTEST_VERSION ?= $(shell v='$(call gomodver,sigs.k8s.io/controller-runtime)'; \
  [ -n "$$v" ] || { echo "Set ENVTEST_VERSION manually (controller-runtime replace has no tag)" >&2; exit 1; }; \
  printf '%s\n' "$$v")

#ENVTEST_K8S_VERSION is the version of Kubernetes to use for setting up ENVTEST binaries (i.e. 1.31)
ENVTEST_K8S_VERSION ?= $(shell v='$(call gomodver,k8s.io/api)'; \
  [ -n "$$v" ] || { echo "Set ENVTEST_K8S_VERSION manually (k8s.io/api replace has no tag)" >&2; exit 1; }; \
  printf '%s\n' "$$v" | sed -E 's/^v?[0-9]+\.([0-9]+).*/1.\1/')

GOLANGCI_LINT_VERSION ?= v2.16.0

## Tool Binaries
# go run builds the pinned version when needed and caches it. As a result, a
# version change always takes effect.
CONTROLLER_GEN ?= go run sigs.k8s.io/controller-tools/cmd/controller-gen@$(CONTROLLER_TOOLS_VERSION)
ENVTEST ?= go run sigs.k8s.io/controller-runtime/tools/setup-envtest@$(ENVTEST_VERSION)
HELM_VALUES_SCHEMA_JSON ?= go run github.com/losisin/helm-values-schema-json/v2@$(HELM_VALUES_SCHEMA_JSON_VERSION)
# The version is part of the file name, so make installs the tool again after
# a version change.
BUF ?= $(LOCALBIN)/buf-$(BUF_VERSION)
GOLANGCI_LINT = $(LOCALBIN)/golangci-lint-$(GOLANGCI_LINT_VERSION)

.PHONY: setup-envtest
setup-envtest: $(LOCALBIN) ## Download the binaries required for ENVTEST in the local bin directory.
	@echo "Setting up envtest binaries for Kubernetes version $(ENVTEST_K8S_VERSION)..."
	@$(ENVTEST) use $(ENVTEST_K8S_VERSION) --bin-dir "$(LOCALBIN)" -p path || { \
		echo "Error: Failed to set up envtest binaries for version $(ENVTEST_K8S_VERSION)."; \
		exit 1; \
	}

.PHONY: buf
buf: $(BUF) ## Download buf locally if necessary.
$(BUF): | $(LOCALBIN)
	$(call go-install-tool,$(BUF),github.com/bufbuild/buf/cmd/buf,$(BUF_VERSION))

# buf runs the protoc-gen-go and protoc-gen-go-grpc plugins with "go tool", so
# their versions come from go.mod.
.PHONY: generate-agent-proto
generate-agent-proto: $(BUF) ## Generate the node-agent protobuf and gRPC bindings.
	$(BUF) generate --path proto

.PHONY: proto-breaking
proto-breaking: $(BUF) ## Check the gRPC API for breaking changes against main. Needs the full git history.
	$(BUF) breaking --path proto --against '.git#branch=main'

.PHONY: generate-chart-values
generate-chart-values: ## Generate Helm chart values schema.
	$(HELM_VALUES_SCHEMA_JSON) \
		--k8s-schema-version v1.31.0 \
		--bundle --bundle-without-id --bundle-cache-min 24h \
		--values charts/network-enforcer/values.yaml \
		--output charts/network-enforcer/values.schema.json

.PHONY: golangci-lint
golangci-lint: $(GOLANGCI_LINT) ## Download golangci-lint locally if necessary.
$(GOLANGCI_LINT): | $(LOCALBIN)
	$(call go-install-tool,$(GOLANGCI_LINT),github.com/golangci/golangci-lint/v2/cmd/golangci-lint,$(GOLANGCI_LINT_VERSION))
	@test -f .custom-gcl.yml && { \
		echo "Building custom golangci-lint with plugins..." && \
		$(GOLANGCI_LINT) custom --destination $(LOCALBIN) --name golangci-lint-custom && \
		mv -f $(LOCALBIN)/golangci-lint-custom $(GOLANGCI_LINT); \
	} || true

# go-install-tool will 'go install' any package with custom target and name of binary, if it doesn't exist
# $1 - target path with name of binary, including the version
# $2 - package url which can be installed
# $3 - specific version of package
define go-install-tool
@[ -f "$(1)" ] || { \
set -e; \
package=$(2)@$(3) ;\
echo "Downloading $${package}" ;\
GOBIN="$(LOCALBIN)" go install $${package} ;\
mv "$$(echo "$(1)" | sed "s/-$(3)$$//")" "$(1)" ;\
}
endef

define gomodver
$(shell go list -m -f '{{if .Replace}}{{.Replace.Version}}{{else}}{{.Version}}{{end}}' $(1) 2>/dev/null)
endef

GOLDMANE_VERSION ?= v3.32.1
GOLDMANE_PROTO_DIR = internal/scraper/goldmane
.PHONY: download-calico-goldmane-proto
download-calico-goldmane-proto: ## Download Calico Goldmane proto file.
	@echo "Downloading Goldmane proto file..."
	mkdir -p $(GOLDMANE_PROTO_DIR)
	curl -fsSL https://raw.githubusercontent.com/projectcalico/calico/$(GOLDMANE_VERSION)/goldmane/proto/api.proto -o $(GOLDMANE_PROTO_DIR)/api.proto

.PHONY: generate-calico-goldmane-proto
generate-calico-goldmane-proto: download-calico-goldmane-proto $(BUF) ## Generate Go code from Goldmane proto definitions.
	@echo "Generating Go code from Goldmane proto definitions..."
	$(BUF) generate --path $(GOLDMANE_PROTO_DIR)

# The e2e suite installs the selected data-plane provider (default: istio) and
# the network-enforcer chart on a dedicated kind cluster.
#
# Use `E2E_PROVIDER` env variable to select the provider (`istio`, `cilium`, or `calico`).
# Example: `make test-e2e E2E_PROVIDER=istio`
#
# Set E2E_USE_EXISTING_CLUSTER=true to reuse an existing cluster.
# You must then also set E2E_PROVIDER to the provider of that cluster.
# Set E2E_DEPENDENCIES=none to skip dependency installation (useful with existing clusters).
# cert-manager must still be available because the chart always enables its validating webhook.
# Example: `make test-e2e E2E_USE_EXISTING_CLUSTER=true E2E_PROVIDER=istio E2E_DEPENDENCIES=none`
# Set E2E_NO_REBUILD=true to skip image building. This reuses the locally available controller and agent images.
# An existing cluster gets no default provider, so that the e2e suite can report the missing value.
ifneq ($(E2E_USE_EXISTING_CLUSTER),true)
E2E_PROVIDER ?= istio
endif

.PHONY: e2e-preflight
e2e-preflight: ## Check the host can run the kind-based e2e tests (container tool, cgroups, SELinux, inotify...).
	CONTAINER_TOOL=$(CONTAINER_TOOL) ./hack/e2e-preflight.sh

.PHONY: test-e2e
ifneq ($(E2E_USE_EXISTING_CLUSTER),true)
test-e2e: e2e-preflight
endif

test-e2e:
ifneq ($(E2E_USE_EXISTING_CLUSTER),true)
ifeq ($(E2E_NO_REBUILD),)
	$(MAKE) build-controller-image
ifeq ($(E2E_PROVIDER),istio)
	$(MAKE) build-agent-image
endif
endif
endif
	@echo "🧪 Running e2e tests with '$(E2E_PROVIDER)' provider..."
	E2E_PROVIDER=$(E2E_PROVIDER) E2E_USE_EXISTING_CLUSTER=$(E2E_USE_EXISTING_CLUSTER) E2E_DEPENDENCIES=$(E2E_DEPENDENCIES) go test -v ./test/e2e/... -count=1 -timeout 40m

# Create kind cluster and install selected provider with dependencies.
#
# Set CLUSTER_NAME to keep separate persistent kind clusters around per
# provider (defaults to `kind` for backward compatibility). The kind cluster
# name maps to the kubeconfig context `kind-<CLUSTER_NAME>`, which is what
# `tilt up --context` targets below.
#
# Example: `make setup-dev-cluster E2E_PROVIDER=istio`
# Example (separate clusters per provider):
#   make setup-dev-cluster E2E_PROVIDER=istio CLUSTER_NAME=istio
#   make setup-dev-cluster E2E_PROVIDER=calico CLUSTER_NAME=calico
#   make setup-dev-cluster E2E_PROVIDER=cilium CLUSTER_NAME=cilium
CLUSTER_NAME ?= kind
.PHONY: setup-dev-cluster
setup-dev-cluster:
	@echo "🛠️ Setting up dev cluster '$(CLUSTER_NAME)' with '$(E2E_PROVIDER)' provider..."
	make test-e2e E2E_INSTALL_CLUSTER_ONLY=$(CLUSTER_NAME)
	@echo "🛠️ Calling tilt with '$(E2E_PROVIDER)' provider..."
	tilt up --context=kind-$(CLUSTER_NAME) -- --provider=$(E2E_PROVIDER)

# Delete the named dev cluster (defaults to `kind`).
# Example: `make delete-dev-cluster CLUSTER_NAME=istio`
.PHONY: delete-dev-cluster
delete-dev-cluster:
	@echo "🛠️ Delete dev cluster '$(CLUSTER_NAME)'..."
	kind delete cluster --name $(CLUSTER_NAME)

.PHONY: helm-unit-test
helm-unit-test:
	helm unittest charts/network-enforcer/ --file "tests/**/*_test.yaml"
