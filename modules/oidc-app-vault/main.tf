# An IBM Verify OIDC application whose client credentials are written to
# Vault KV v2. Consumers read the credentials from Vault rather than from
# Terraform outputs.
#
# Note: the client secret is still stored in Terraform state. Use an
# encrypted, access-controlled state backend.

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

locals {
  tenant     = trimsuffix(replace(var.tenant, "https://", ""), "/")
  vault_path = coalesce(var.vault_path, "verify/apps/${var.name}")
}

resource "verify_oidc_application" "this" {
  name                           = var.name
  description                    = var.description
  application_url                = var.application_url
  redirect_uris                  = var.redirect_uris
  post_logout_redirect_uris      = var.post_logout_redirect_uris
  grant_types                    = var.grant_types
  require_pkce                   = var.require_pkce
  client_auth_method             = var.client_auth_method
  consent_action                 = var.consent_action
  access_token_format            = var.access_token_format
  audiences                      = var.audiences
  include_client_id_in_audiences = var.include_client_id_in_audiences
  access_token_lifetime          = var.access_token_lifetime
  refresh_token                  = var.refresh_token
  id_token_claims                = var.id_token_claims
  access_token_claims            = var.access_token_claims
}

resource "verify_application_access" "this" {
  application_id = verify_oidc_application.this.id
  all_users      = var.all_users
}

resource "vault_kv_secret_v2" "credentials" {
  mount = var.vault_mount
  name  = local.vault_path
  data_json = jsonencode({
    client_id     = verify_oidc_application.this.client_id
    client_secret = verify_oidc_application.this.client_secret
    issuer        = "https://${local.tenant}/oauth2"
    discovery_url = "https://${local.tenant}/oauth2/.well-known/openid-configuration"
  })
}
