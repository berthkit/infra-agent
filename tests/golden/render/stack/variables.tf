# Written by infra. Every value is in inputs.auto.tfvars.json; infra checks that no input of
# a component is null unless its module takes null.
variable "allowed_account_ids" {
  type     = tuple([string])
  nullable = false
}

variable "default_tags" {
  type     = map(string)
  nullable = false
}

variable "region" {
  type     = string
  nullable = false
}

variable "component_assets" {
  type = object({
    alarm_actions                = list(string)
    base_name                    = string
    bucket_name                  = string
    bucket_namespace             = string
    expire_after_days            = number
    noncurrent_expire_after_days = number
    versioning                   = bool
  })
  nullable = false
}

variable "component_logs-archive" {
  type = object({
    alarm_actions                = list(string)
    base_name                    = string
    bucket_name                  = string
    bucket_namespace             = string
    expire_after_days            = number
    noncurrent_expire_after_days = number
    versioning                   = bool
  })
  nullable = false
}
