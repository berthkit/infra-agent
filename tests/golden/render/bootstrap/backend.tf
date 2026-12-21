# Written by infra. The state goes to the bucket of the project, encrypted by the bucket's
# default key: 'encrypt' or 'kms_key_id' here would replace that key.
terraform {
  backend "s3" {
    bucket              = "acme-shop-project-state-012345678901-eu-central-1-an"
    key                 = "shop/_bootstrap.tfstate"
    region              = "eu-central-1"
    use_lockfile        = true
    allowed_account_ids = ["012345678901"]
  }
}
