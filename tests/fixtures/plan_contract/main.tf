# The contract of the reader of plan.json: every list of actions of OpenTofu 1.13.12 with
# the built-in terraform_data alone, against the state in state.json, without apply.
variable "secret" {
  type      = string
  default   = "s3cr3t-value" # an invented mark; the reader must never show it
  sensitive = true
}

resource "terraform_data" "same" {}

resource "terraform_data" "created" {
  input = var.secret
}

resource "terraform_data" "updated" {
  input = "b"
}

resource "terraform_data" "counted" {
  count = 1
}

resource "terraform_data" "each" {
  for_each = toset(["a.b"])
}

resource "terraform_data" "moved" {}

moved {
  from = terraform_data.old_name
  to   = terraform_data.moved
}

removed {
  from = terraform_data.forgotten
  lifecycle {
    destroy = false
  }
}

resource "terraform_data" "replaced" {
  triggers_replace = "x"
}

resource "terraform_data" "replaced_first_created" {
  triggers_replace = "x"
  lifecycle {
    create_before_destroy = true
  }
}

resource "terraform_data" "kept" {
  triggers_replace = "x"
  lifecycle {
    destroy = false
  }
}

resource "terraform_data" "tainted" {}

resource "terraform_data" "with_deposed" {}

import {
  to = terraform_data.imported
  id = "imported-id"
}

resource "terraform_data" "imported" {}

data "terraform_remote_state" "pending" {
  backend    = "local"
  config     = { path = "terraform.tfstate" }
  depends_on = [terraform_data.created]
}

data "terraform_remote_state" "known" {
  backend = "local"
  config  = { path = "terraform.tfstate" }
}
