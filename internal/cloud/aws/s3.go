package aws

import (
	"bytes"
	"context"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// UploadReceipt uploads the deterministic JSON decision receipt to s3://<bucket>/evidence/<repo>/<YYYY-MM>/<decision_hash>.json.
func UploadReceipt(
	ctx context.Context,
	client S3Client,
	bucket string,
	repoSlug string,
	monthYYYYMM string,
	decisionHash string,
	receiptJSON []byte,
) (string, error) {
	if client == nil {
		return "", fmt.Errorf("s3 upload: nil S3 client")
	}
	cleanBucket := strings.TrimSpace(bucket)
	if cleanBucket == "" {
		return "", fmt.Errorf("s3 upload: empty bucket name")
	}
	cleanRepo := strings.Trim(strings.TrimSpace(repoSlug), "/")
	if cleanRepo == "" {
		cleanRepo = "local"
	}
	cleanHash := strings.TrimSpace(decisionHash)
	if cleanHash == "" {
		cleanHash = "unknown"
	}

	key := fmt.Sprintf("evidence/%s/%s/%s.json", cleanRepo, monthYYYYMM, cleanHash)
	_, err := client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:      aws.String(cleanBucket),
		Key:         aws.String(key),
		Body:        bytes.NewReader(receiptJSON),
		ContentType: aws.String("application/json"),
	})
	if err != nil {
		return "", fmt.Errorf("s3:PutObject s3://%s/%s failed: %w", cleanBucket, key, err)
	}
	return fmt.Sprintf("s3://%s/%s", cleanBucket, key), nil
}
