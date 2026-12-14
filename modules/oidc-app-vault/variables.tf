variable "tenant" {
  description = "Verify tenant hostname, e.g. mytenant.verify.ibm.com. Used for the issuer URL stored in Vault."
  type        = string
}

variable "name" {
  description = "Application name."
  type        = string
}

variable "description" {
  type    = string
  default = ""
}

variable "application_url" {
  description = "Application URL. Not needed for applications with no sign-in page."
  type        = string
  default     = ""
}

variable "redirect_uris" {
  type    = list(string)
  default = []
}

variable "post_logout_redirect_uris" {
  type    = list(string)
  default = []
}

variable "grant_types" {
  description = "Enabled grant types, e.g. [\"authorization_code\"] or [\"token_exchange\"]."
  type        = set(string)
}

variable "require_pkce" {
  type    = bool
  default = true
}

variable "client_auth_method" {
  type    = string
  default = "default"
}

variable "consent_action" {
  type    = string
  default = "always_prompt"
}

variable "access_token_format" {
  description = "default (opaque) or jwt."
  type        = string
  default     = "default"
}

variable "audiences" {
  type    = list(string)
  default = []
}

variable "include_client_id_in_audiences" {
  description = "Also add the application's own client ID to the audiences."
  type        = bool
  default     = false
}

variable "access_token_lifetime" {
  type    = number
  default = 3600
}

variable "refresh_token" {
  type    = bool
  default = false
}

variable "id_token_claims" {
  description = "Claims for the ID token and userinfo response."
  type = list(object({
    name              = string
    source            = string
    update_on_refresh = optional(bool, false)
  }))
  default = []
}

variable "access_token_claims" {
  description = "Claims for JWT access tokens and the introspection response."
  type = list(object({
    name              = string
    source            = string
    update_on_refresh = optional(bool, false)
  }))
  default = []
}

variable "all_users" {
  description = "Automatic access for all users and groups."
  type        = bool
  default     = true
}

variable "vault_mount" {
  description = "Vault KV v2 mount."
  type        = string
  default     = "secret"
}

variable "vault_path" {
  description = "Secret path within the mount. Defaults to verify/apps/<name>."
  type        = string
  default     = null
}
