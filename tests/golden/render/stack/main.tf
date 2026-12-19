# Written by infra. One module per component, labelled with its identifier; every input
# comes from the variable of the component.

module "assets" {
  source = "oci://ghcr.io/example/infra-modules//aws/s3-bucket?digest=sha256:abababababababababababababababababababababababababababababababab"

  alarm_actions                = var.component_assets.alarm_actions
  base_name                    = var.component_assets.base_name
  bucket_name                  = var.component_assets.bucket_name
  bucket_namespace             = var.component_assets.bucket_namespace
  expire_after_days            = var.component_assets.expire_after_days
  noncurrent_expire_after_days = var.component_assets.noncurrent_expire_after_days
  versioning                   = var.component_assets.versioning
}

module "logs-archive" {
  source = "oci://ghcr.io/example/infra-modules//aws/s3-bucket?digest=sha256:abababababababababababababababababababababababababababababababab"

  alarm_actions                = var.component_logs-archive.alarm_actions
  base_name                    = var.component_logs-archive.base_name
  bucket_name                  = var.component_logs-archive.bucket_name
  bucket_namespace             = var.component_logs-archive.bucket_namespace
  expire_after_days            = var.component_logs-archive.expire_after_days
  noncurrent_expire_after_days = var.component_logs-archive.noncurrent_expire_after_days
  versioning                   = var.component_logs-archive.versioning
}
