# Written by infra. The key is the one of the project. Never change
# encrypted_metadata_alias: the state could not be read any more.
terraform {
  encryption {
    key_provider "aws_kms" "state_project" {
      kms_key_id               = "arn:aws:kms:eu-central-1:012345678901:alias/acme-shop-project-state"
      key_spec                 = "AES_256"
      region                   = "eu-central-1"
      allowed_account_ids      = ["012345678901"]
      encrypted_metadata_alias = "infra-state-project"
    }

    method "aes_gcm" "state_project" {
      keys = key_provider.aws_kms.state_project
    }

    state {
      method   = method.aes_gcm.state_project
      enforced = true
    }

    plan {
      method   = method.aes_gcm.state_project
      enforced = true
    }
  }
}
