output "role_arn" {
  description = "ARN of the least-privilege GitHub Actions verifier IAM role."
  value       = aws_iam_role.ratchet_ci_verifier.arn
}

output "evidence_bucket" {
  description = "Name of the S3 evidence bucket."
  value       = aws_s3_bucket.evidence.bucket
}

output "oidc_provider_arn" {
  description = "ARN of the GitHub Actions OIDC identity provider."
  value       = aws_iam_openid_connect_provider.github.arn
}

output "aws_region" {
  description = "AWS region where the foundation is provisioned."
  value       = var.aws_region
}
