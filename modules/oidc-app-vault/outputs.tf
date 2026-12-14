output "application_id" {
  value = verify_oidc_application.this.id
}

output "client_id" {
  value = verify_oidc_application.this.client_id
}

output "client_secret" {
  value     = verify_oidc_application.this.client_secret
  sensitive = true
}

output "vault_mount" {
  value = var.vault_mount
}

output "vault_path" {
  description = "Path of the credentials secret within vault_mount."
  value       = local.vault_path
}
