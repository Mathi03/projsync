package storage

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
)

// Config holds everything needed to build an S3Backend. Credentials are
// passed in plain — callers resolve them (keychain, env, etc.) and hand
// them here. This package never reads keychain or filesystem.
type Config struct {
	// Endpoint is the full URL of the S3-compatible API
	// (e.g. "https://<account>.r2.cloudflarestorage.com"). Required.
	Endpoint string

	// Region. Defaults to "auto" (the R2 convention) when empty.
	Region string

	// Bucket name. Required.
	Bucket string

	// Credentials. Both required.
	AccessKey string
	SecretKey string
}

func (c Config) validate() error {
	switch {
	case c == (Config{}):
		return errors.New("storage: config is empty")
	case c.Endpoint == "":
		return errors.New("storage: config: endpoint required")
	case c.Bucket == "":
		return errors.New("storage: config: bucket required")
	case c.AccessKey == "":
		return errors.New("storage: config: access key required")
	case c.SecretKey == "":
		return errors.New("storage: config: secret key required")
	}
	return nil
}

// S3Backend implements Backend against any S3-compatible API. It is
// tuned for Cloudflare R2 (path-style addressing, default region "auto")
// but works against MinIO or AWS S3 proper with appropriate config.
type S3Backend struct {
	client *s3.Client
	bucket string
}

// NewS3Backend validates cfg and constructs the underlying S3 client.
// No network calls happen here; connectivity errors surface on first use.
func NewS3Backend(ctx context.Context, cfg Config) (*S3Backend, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	region := cfg.Region
	if region == "" {
		region = "auto"
	}

	awsCfg, err := awsconfig.LoadDefaultConfig(ctx,
		awsconfig.WithRegion(region),
		awsconfig.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(
			cfg.AccessKey, cfg.SecretKey, "",
		)),
	)
	if err != nil {
		return nil, fmt.Errorf("storage: load aws config: %w", err)
	}

	client := s3.NewFromConfig(awsCfg, func(o *s3.Options) {
		o.BaseEndpoint = aws.String(cfg.Endpoint)
		// R2 (and MinIO by default) require path-style addressing; the
		// virtual-hosted form requires wildcard DNS we don't control.
		o.UsePathStyle = true
	})

	return &S3Backend{client: client, bucket: cfg.Bucket}, nil
}

// Put uploads body to key. S3 requires a Seeker or known length for
// signing; the SDK handles buffering transparently when body is a plain
// Reader, but large objects are read into memory. Acceptable for MVP:
// projsync objects are typically small text/config files.
func (b *S3Backend) Put(ctx context.Context, key string, body io.Reader) error {
	if err := validateKey(key); err != nil {
		return err
	}
	if body == nil {
		return errors.New("storage: put: nil body")
	}
	_, err := b.client.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String(b.bucket),
		Key:    aws.String(key),
		Body:   body,
	})
	if err != nil {
		return fmt.Errorf("storage: put %s: %w", key, err)
	}
	return nil
}

// Get opens key for streaming read. The caller MUST Close the returned
// reader. Missing keys map to ErrNotFound.
func (b *S3Backend) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	if err := validateKey(key); err != nil {
		return nil, err
	}
	out, err := b.client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(b.bucket),
		Key:    aws.String(key),
	})
	if err != nil {
		if isNotFound(err) {
			return nil, fmt.Errorf("storage: get %s: %w", key, ErrNotFound)
		}
		return nil, fmt.Errorf("storage: get %s: %w", key, err)
	}
	return out.Body, nil
}

// Exists uses HeadObject, which is a free metadata call on R2/S3 and
// doesn't transfer the body.
func (b *S3Backend) Exists(ctx context.Context, key string) (bool, error) {
	if err := validateKey(key); err != nil {
		return false, err
	}
	_, err := b.client.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: aws.String(b.bucket),
		Key:    aws.String(key),
	})
	if err != nil {
		if isNotFound(err) {
			return false, nil
		}
		return false, fmt.Errorf("storage: exists %s: %w", key, err)
	}
	return true, nil
}

// List walks all objects under prefix, paginating as needed. Empty
// prefix lists the whole bucket.
func (b *S3Backend) List(ctx context.Context, prefix string) ([]ObjectInfo, error) {
	if err := validatePrefix(prefix); err != nil {
		return nil, err
	}
	var out []ObjectInfo
	paginator := s3.NewListObjectsV2Paginator(b.client, &s3.ListObjectsV2Input{
		Bucket: aws.String(b.bucket),
		Prefix: aws.String(prefix),
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("storage: list %q: %w", prefix, err)
		}
		for _, obj := range page.Contents {
			if obj.Key == nil {
				continue
			}
			var size int64
			if obj.Size != nil {
				size = *obj.Size
			}
			out = append(out, ObjectInfo{Key: *obj.Key, Size: size})
		}
	}
	return out, nil
}

// Delete removes key. Deleting a non-existent key is a no-op per S3
// semantics (DeleteObject returns 204 either way).
func (b *S3Backend) Delete(ctx context.Context, key string) error {
	if err := validateKey(key); err != nil {
		return err
	}
	_, err := b.client.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket: aws.String(b.bucket),
		Key:    aws.String(key),
	})
	if err != nil {
		return fmt.Errorf("storage: delete %s: %w", key, err)
	}
	return nil
}

// validateKey rejects obviously-malformed keys before any network call.
// The projsync layout is "<project_id>/objects/<hash>" etc.; keys with
// ".." segments or leading "/" are a bug and we want to fail loudly.
func validateKey(key string) error {
	if key == "" {
		return errors.New("storage: empty key")
	}
	if strings.HasPrefix(key, "/") {
		return fmt.Errorf("storage: key must not start with '/': %q", key)
	}
	for _, seg := range strings.Split(key, "/") {
		if seg == ".." {
			return fmt.Errorf("storage: key contains '..': %q", key)
		}
	}
	return nil
}

// validatePrefix allows the empty string (whole-bucket list) but
// otherwise applies the same rules as validateKey.
func validatePrefix(prefix string) error {
	if prefix == "" {
		return nil
	}
	return validateKey(prefix)
}

// isNotFound recognises the S3 404 family across the surfaces the SDK
// might surface it: typed NoSuchKey, typed NotFound (HeadObject), and
// generic smithy APIErrors with those codes.
func isNotFound(err error) bool {
	var nsk *types.NoSuchKey
	if errors.As(err, &nsk) {
		return true
	}
	var nf *types.NotFound
	if errors.As(err, &nf) {
		return true
	}
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		switch apiErr.ErrorCode() {
		case "NoSuchKey", "NotFound", "404":
			return true
		}
	}
	return false
}
