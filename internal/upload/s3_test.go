package upload

import (
	"testing"
)

func TestParseS3URL(t *testing.T) {
	bucket, key, err := ParseS3URL("s3://my-bucket/path/to/dir")
	if err != nil {
		t.Fatalf("ParseS3URL failed: %v", err)
	}
	if bucket != "my-bucket" {
		t.Errorf("expected my-bucket, got %s", bucket)
	}
	if key != "path/to/dir" {
		t.Errorf("expected path/to/dir, got %s", key)
	}
}

func TestParseS3URL_Invalid(t *testing.T) {
	_, _, err := ParseS3URL("https://not-s3-url")
	if err == nil {
		t.Error("expected error for non-s3 URL")
	}
}
