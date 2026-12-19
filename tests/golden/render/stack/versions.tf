# Written by infra. One version of the provider for each release of infra.
terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "6.74.0"
    }
  }
}
