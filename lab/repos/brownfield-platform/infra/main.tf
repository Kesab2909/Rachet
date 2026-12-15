resource "aws_s3_bucket" "legacy_artifacts" {
  bucket = "brownfield-legacy-artifacts-example"
  acl    = "public-read"
}

resource "aws_iam_policy" "legacy_admin" {
  name = "brownfield-legacy-admin"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  })
}
