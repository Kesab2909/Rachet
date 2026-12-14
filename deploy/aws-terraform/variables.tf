variable "aws_region" {
  description = "AWS region for the Ratchet OIDC and S3 evidence foundation."
  type        = string
  default     = "ap-southeast-2"
}

variable "aws_profile" {
  description = "AWS CLI profile used to provision resources."
  type        = string
  default     = "rachet"
}

variable "bucket_name" {
  description = "Globally unique S3 bucket name for Ratchet evidence bundles."
  type        = string
  default     = "ratchet-evidence-525019605515-ap-southeast-2"
}

variable "github_repo_sub" {
  description = "GitHub OIDC subject claim pattern allowed to assume the verifier role."
  type        = string
  default     = "repo:Kesab2909/Rachet:*"
}

variable "role_name" {
  description = "IAM role name for GitHub Actions OIDC verification."
  type        = string
  default     = "ratchet-ci-verifier"
}
