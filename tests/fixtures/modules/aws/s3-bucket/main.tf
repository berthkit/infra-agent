# The module aws/s3-bucket as a stage sees it: the seven inputs and the two outputs of the
# contract A-B, without resources, so without a provider (plan Z1.5.3a, D12). The real module
# takes its place when INFRA_MODULES_PATH is set (tests/tools/test_real_tools.py).
variable "alarm_actions" { type = list(string) }
variable "base_name" { type = string }
variable "bucket_name" { type = string }
variable "bucket_namespace" { type = string }
variable "expire_after_days" { type = number }
variable "noncurrent_expire_after_days" { type = number }
variable "versioning" { type = bool }

output "bucket_name" { value = var.bucket_name }
output "bucket_arn" { value = "arn:aws:s3:::${var.bucket_name}" }
