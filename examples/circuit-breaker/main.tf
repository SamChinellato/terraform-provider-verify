# Reproduces the circuit-breaker runbook: two users, two groups, a sign-in
# application for the agent console and an executor application for
# on-behalf-of tokens. Client credentials are written to Vault.
#
#   set -a; source ../../.env; set +a
#   export VAULT_ADDR=... VAULT_TOKEN=...
#   terraform init && terraform apply -var prefix=... -var apps_domain=... -var claire_email=... -var dave_email=...

terraform {
  required_version = ">= 1.5"
  required_providers {
    verify = {
      source = "samchinellato/verify"
    }
    vault = {
      source  = "hashicorp/vault"
      version = ">= 4.0"
    }
  }
}

# Reads VERIFY_TENANT, VERIFY_CLIENT_ID and VERIFY_CLIENT_SECRET.
provider "verify" {}

# Reads VAULT_ADDR and VAULT_TOKEN.
provider "vault" {}

variable "prefix" {
  description = "Deployment prefix used in the agent hostname."
  type        = string
}

variable "apps_domain" {
  description = "Apps domain, e.g. apps.cluster.example.com."
  type        = string
}

variable "claire_email" {
  type = string
}

variable "dave_email" {
  type = string
}

locals {
  tenant     = trimsuffix(replace(var.tenant, "https://", ""), "/")
  agent_base = "https://agent-${var.prefix}-agent.${var.apps_domain}"

  groups_claim = [{
    name              = "groups"
    source            = "groupIds"
    update_on_refresh = true
  }]
}

variable "tenant" {
  description = "Verify tenant hostname. Must match VERIFY_TENANT."
  type        = string
}

# 1. Users. Verify emails each user a one-time password; they set their own
#    password on first sign-in.

resource "verify_user" "claire" {
  user_name   = "claire"
  given_name  = "Claire"
  family_name = "Analyst"
  email       = var.claire_email
}

resource "verify_user" "dave" {
  user_name   = "dave"
  given_name  = "Dave"
  family_name = "Analyst"
  email       = var.dave_email
}

# 2. Groups. The gateway's policies and Vault's configuration match on these
#    exact names.

resource "verify_group" "analyst_readonly" {
  name    = "analyst-readonly"
  members = [verify_user.claire.id]
}

resource "verify_group" "analyst_actions" {
  name    = "analyst-actions"
  members = [verify_user.dave.id]
}

# 3. Sign-in application.

module "console" {
  source = "../../modules/oidc-app-vault"

  tenant                    = local.tenant
  name                      = "circuit-breaker-console"
  application_url           = "${local.agent_base}/console/"
  redirect_uris             = ["${local.agent_base}/callback"]
  post_logout_redirect_uris = ["${local.agent_base}/console/"]
  grant_types               = ["authorization_code"]
  require_pkce              = true
  client_auth_method        = "client_secret_basic"
  access_token_format       = "jwt"
  audiences                 = ["https://${local.tenant}/oauth2/token"]
  id_token_claims           = local.groups_claim
  access_token_claims       = local.groups_claim
}

# 4. Executor application. The agent's OBO tokens are issued to it, with its
#    own client ID as the audience. It has no sign-in page.

module "executor" {
  source = "../../modules/oidc-app-vault"

  tenant                         = local.tenant
  name                           = "circuit-breaker-executor"
  grant_types                    = ["token_exchange"]
  access_token_format            = "jwt"
  include_client_id_in_audiences = true
  id_token_claims                = local.groups_claim
  access_token_claims            = local.groups_claim
}

output "group_ids" {
  description = "Group IDs as they appear in the groups claim."
  value = {
    analyst-readonly = verify_group.analyst_readonly.id
    analyst-actions  = verify_group.analyst_actions.id
  }
}

output "console_client_id" {
  value = module.console.client_id
}

output "executor_client_id" {
  value = module.executor.client_id
}

output "vault_paths" {
  value = {
    console  = "${module.console.vault_mount}/${module.console.vault_path}"
    executor = "${module.executor.vault_mount}/${module.executor.vault_path}"
  }
}
