# Verify accepts an AWS account's outbound identity tokens (sts:GetWebIdentityToken) as agent
# actor tokens. The token's sub (the role ARN) is matched against the agents' external IDs.
resource "verify_token_type" "aws" {
  name     = "acp-aws-sts"
  issuer   = "https://<id>.tokens.sts.global.api.aws"
  jwks_uri = "https://<id>.tokens.sts.global.api.aws/.well-known/jwks.json"
}

# Google service account ID tokens (sub = the SA's unique ID).
resource "verify_token_type" "google_sa" {
  name     = "acp-google-sa"
  issuer   = "https://accounts.google.com"
  jwks_uri = "https://www.googleapis.com/oauth2/v3/certs"
}
