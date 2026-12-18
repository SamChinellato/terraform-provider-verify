terraform {
  required_providers {
    verify = {
      source = "samchinellato/verify"
    }
  }
}

# Credentials can also come from VERIFY_TENANT, VERIFY_CLIENT_ID and
# VERIFY_CLIENT_SECRET.
provider "verify" {}
