VERSION   ?= 0.1.0
OS_ARCH   := $(shell go env GOOS)_$(shell go env GOARCH)
PLUGINDIR := $(HOME)/.terraform.d/plugins/registry.terraform.io/samchinellato/verify/$(VERSION)/$(OS_ARCH)

default: build

build:
	go build -ldflags "-X main.version=$(VERSION)" -o terraform-provider-verify

# Installs into the implicit local mirror so `terraform init` finds
# source = "samchinellato/verify" without a registry.
install: build
	mkdir -p $(PLUGINDIR)
	cp terraform-provider-verify $(PLUGINDIR)/terraform-provider-verify_v$(VERSION)

# Unit, client and provider tests against the in-process mock Verify.
test:
	go test ./... -count=1

# Coverage report for the mock-backed suite.
cover:
	go test ./... -count=1 -coverpkg=./internal/... -coverprofile=coverage.out
	go tool cover -func=coverage.out | tail -1

# The provider tests that support it, against the real tenant in .env.
# Creates and deletes tfacc-* users, groups and applications.
testacc:
	set -a; . ./.env; set +a; TF_ACC=1 go test ./internal/provider -count=1 -v -timeout 30m

# Deletes tfacc-* objects left in the real tenant by interrupted runs.
sweep:
	set -a; . ./.env; set +a; go test ./internal/provider -count=1 -v -sweep=all

# Regenerates the Terraform Registry docs in docs/ from the schemas and examples/.
docs:
	go run github.com/hashicorp/terraform-plugin-docs/cmd/tfplugindocs@v0.20.1 generate --provider-name verify

fmt:
	gofmt -w .
	terraform fmt -recursive examples modules

.PHONY: default build install test cover testacc sweep docs fmt
