# Written by infra. Every value is in inputs.auto.tfvars.json. The credentials come from the
# environment of the run only: no profile, file of credentials, role or endpoint here.
provider "aws" {
  region              = var.region
  allowed_account_ids = var.allowed_account_ids

  default_tags {
    tags = var.default_tags
  }
}
