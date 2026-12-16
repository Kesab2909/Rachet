variable "aws_region" {
  description = "AWS region for the Ratchet OIDC and S3 evidence foundation."
  type        = string
  default     = "ap-southeast-2"
}

variable "aws_profile" {
  description = "Optional AWS CLI profile used to provision resources (empty uses environment-variable credentials)."
  type        = string
  default     = ""
}

variable "bucket_name" {
  description = "Globally unique S3 bucket name for Ratchet evidence bundles."
  type        = string
  default     = "ratchet-evidence-123456789012-ap-southeast-2"
}

variable "github_repo_subs" {
  description = "Exact GitHub OIDC subject claims allowed to assume the verifier role."
  type        = list(string)
  default = [
    "repo:Kesab2909@184584927/ratchet@1498970206:ref:refs/heads/main",
  ]
}

variable "github_repository_id" {
  description = "Immutable numeric GitHub repository ID for Kesab2909/ratchet."
  type        = string
  default     = "1498970206"
}

variable "github_repository_owner_id" {
  description = "Immutable numeric GitHub owner ID for Kesab2909."
  type        = string
  default     = "184584927"
}

variable "role_name" {
  description = "IAM role name for GitHub Actions OIDC verification."
  type        = string
  default     = "ratchet-ci-verifier"
}
