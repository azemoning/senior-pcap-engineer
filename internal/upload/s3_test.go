package upload

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/s3"
)

type fakeS3Client struct {
	mu       sync.Mutex
	uploads  []fakeUpload
	putErr   error
}

type fakeUpload struct {
	Bucket string
	Key    string
	Body   string
}

func (f *fakeS3Client) PutObject(ctx context.Context, params *s3.PutObjectInput, optFns ...func(*s3.Options)) (*s3.PutObjectOutput, error) {
	if f.putErr != nil {
		return nil, f.putErr
	}
	body, _ := io.ReadAll(params.Body)
	f.mu.Lock()
	f.uploads = append(f.uploads, fakeUpload{
		Bucket: *params.Bucket,
		Key:    *params.Key,
		Body:   string(body),
	})
	f.mu.Unlock()
	return &s3.PutObjectOutput{}, nil
}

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

func TestUploadDir(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.txt"), []byte("aaa"), 0o644)
	sub := filepath.Join(dir, "sub")
	os.MkdirAll(sub, 0o755)
	os.WriteFile(filepath.Join(sub, "b.txt"), []byte("bbb"), 0o644)

	client := &fakeS3Client{}
	err := UploadDir(context.Background(), client, dir, "s3://bucket/prefix")
	if err != nil {
		t.Fatalf("UploadDir failed: %v", err)
	}

	if len(client.uploads) != 2 {
		t.Fatalf("expected 2 uploads, got %d", len(client.uploads))
	}

	got := map[string]string{}
	for _, u := range client.uploads {
		got[u.Key] = u.Body
	}

	if body, ok := got["prefix/a.txt"]; !ok || body != "aaa" {
		t.Errorf("missing or wrong a.txt: key=%q body=%q", "prefix/a.txt", body)
	}
	if body, ok := got["prefix/sub/b.txt"]; !ok || body != "bbb" {
		t.Errorf("missing or wrong b.txt: key=%q body=%q", "prefix/sub/b.txt", body)
	}
}

func TestUploadDir_ForwardSlashes(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "deep", "nested")
	os.MkdirAll(sub, 0o755)
	os.WriteFile(filepath.Join(sub, "f.txt"), []byte("data"), 0o644)

	client := &fakeS3Client{}
	err := UploadDir(context.Background(), client, dir, "s3://bucket/pre")
	if err != nil {
		t.Fatalf("UploadDir failed: %v", err)
	}

	for _, u := range client.uploads {
		if strings.Contains(u.Key, `\`) {
			t.Errorf("S3 key contains backslash: %q", u.Key)
		}
	}
}

func TestUploadDir_EmptyPrefix(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "x.txt"), []byte("x"), 0o644)

	client := &fakeS3Client{}
	err := UploadDir(context.Background(), client, dir, "s3://bucket")
	if err != nil {
		t.Fatalf("UploadDir failed: %v", err)
	}

	if len(client.uploads) != 1 {
		t.Fatalf("expected 1 upload, got %d", len(client.uploads))
	}
	if client.uploads[0].Key != "x.txt" {
		t.Errorf("expected key x.txt, got %s", client.uploads[0].Key)
	}
}

func TestUploadDir_PutError(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.txt"), []byte("a"), 0o644)

	client := &fakeS3Client{putErr: io.ErrUnexpectedEOF}
	err := UploadDir(context.Background(), client, dir, "s3://bucket/pre")
	if err == nil {
		t.Fatal("expected error from PutObject")
	}
	if !strings.Contains(err.Error(), "uploading") {
		t.Errorf("error should mention uploading: %v", err)
	}
}
