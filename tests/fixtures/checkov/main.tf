# A Checkov fixture with the expressions Checkov evaluates through asteval: variables,
# locals, functions, conditionals, interpolation, for, merge, lookup, format and a
# dynamic block. Comparing results across asteval versions (plan Z1.1.9, P5); never applied.

variable "environment" {
  type    = string
  default = "Prod"
}

variable "public" {
  type    = bool
  default = false
}

variable "ports" {
  type    = list(number)
  default = [443, 22]
}

variable "extra_tags" {
  type    = map(string)
  default = { team = "platform" }
}

locals {
  env       = lower(var.environment)
  is_prod   = local.env == "prod"
  name      = format("%s-%s", "infra-fixture", local.env)
  tags      = merge({ environment = local.env, managed_by = "infra" }, var.extra_tags)
  retention = local.is_prod ? 30 : 7
  sizes     = { prod = "db.t4g.medium", dev = "db.t4g.micro" }
  cidrs     = [for port in var.ports : port == 22 ? "10.0.0.0/8" : "0.0.0.0/0"]
}

resource "aws_s3_bucket" "data" {
  bucket = "${local.name}-data"
  tags   = local.tags
}

resource "aws_s3_bucket_public_access_block" "data" {
  bucket                  = aws_s3_bucket.data.id
  block_public_acls       = !var.public
  block_public_policy     = !var.public
  ignore_public_acls      = length(var.ports) > 0
  restrict_public_buckets = var.public ? false : true
}

resource "aws_security_group" "web" {
  name        = "${local.name}-web"
  description = "Fixture security group"

  dynamic "ingress" {
    for_each = { for index, port in var.ports : port => local.cidrs[index] }
    content {
      description = format("port %d", ingress.key)
      from_port   = ingress.key
      to_port     = ingress.key
      protocol    = "tcp"
      cidr_blocks = [ingress.value]
    }
  }

  tags = local.tags
}

resource "aws_db_instance" "main" {
  identifier              = "${local.name}-db"
  engine                  = "postgres"
  instance_class          = lookup(local.sizes, local.env, "db.t4g.micro")
  allocated_storage       = local.is_prod ? 100 : 20
  backup_retention_period = local.retention
  storage_encrypted       = local.is_prod
  deletion_protection     = local.is_prod && !var.public
  publicly_accessible     = var.public
  skip_final_snapshot     = !local.is_prod
  username                = "app"
  manage_master_user_password = true
  tags                    = local.tags
}

resource "aws_iam_policy" "read" {
  name = "${local.name}-read"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = local.is_prod ? ["s3:GetObject"] : ["s3:*"]
      Resource = format("arn:aws:s3:::%s/*", aws_s3_bucket.data.bucket)
    }]
  })
}

resource "aws_cloudwatch_log_group" "app" {
  name              = "/infra/${local.env}/app"
  retention_in_days = local.retention * 12
  tags              = local.tags
}
