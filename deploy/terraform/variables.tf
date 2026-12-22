variable "name" {
  description = "Prefix for every resource."
  type        = string
  default     = "tollgate"
}

variable "image" {
  description = "Image with your config baked into /config, pinned by digest."
  type        = string

  validation {
    condition     = can(regex("@sha256:[a-f0-9]{64}$", var.image))
    error_message = "Pin the image by digest: repository@sha256:..."
  }
}

variable "vpc_id" {
  description = "Existing VPC."
  type        = string
}

variable "private_subnet_ids" {
  description = "Private subnets in at least two zones, with a route to ECR, DynamoDB, CloudWatch and your identity provider."
  type        = list(string)

  validation {
    condition     = length(var.private_subnet_ids) >= 2
    error_message = "Use at least two subnets."
  }
}

variable "client_cidrs" {
  description = "Networks where agents and approvers run."
  type        = list(string)

  validation {
    condition     = !contains(var.client_cidrs, "0.0.0.0/0")
    error_message = "The gateway must not be open to the internet."
  }
}

variable "certificate_arn" {
  description = "ACM certificate for the gateway's hostname."
  type        = string
}

variable "signing_key_secret_arn" {
  description = "Secrets Manager secret with the Ed25519 signing key (PEM). Created outside Terraform, so the key never enters state."
  type        = string
}

variable "audit_key_secret_arn" {
  description = "Secrets Manager secret with the audit HMAC key, at least 32 characters."
  type        = string
}

variable "desired_count" {
  description = "Number of gateway tasks."
  type        = number
  default     = 2
}

variable "log_retention_days" {
  description = "How long audit records are kept."
  type        = number
  default     = 365
}
