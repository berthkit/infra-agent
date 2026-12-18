# Written by infra. The key is the one of this environment. Never change
# encrypted_metadata_alias: the state could not be read any more.
terraform {
  encryption {
    key_provider "aws_kms" "state_environment" {
      kms_key_id               = "arn:aws:kms:eu-central-1:012345678901:alias/acme-shop-dev-state"
      key_spec                 = "AES_256"
      region                   = "eu-central-1"
      allowed_account_ids      = ["123456789012"]
      encrypted_metadata_alias = "infra-state-environment"
    }

    method "aes_gcm" "state_environment" {
      keys = key_provider.aws_kms.state_environment
    }

    state {
      method   = method.aes_gcm.state_environment
      enforced = true
    }

    plan {
      method   = method.aes_gcm.state_environment
      enforced = true
    }
  }
}
