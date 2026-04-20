package storage

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
)

// opTimeout is the per-call deadline applied on top of the caller's
// context. A tighter caller deadline still wins.
const opTimeout = 30 * time.Second

// S3Backend implements Backend against any S3-compatible API. It is
// tuned for Cloudflare R2 (path-style addressing, region "auto") but
// also works against MinIO, Backblaze B2, or AWS S3 proper.
//
// Every key written or read through this backend is prefixed with the
// project-scoped prefix supplied at construction time, so callers pass
// relative keys like "objects/<hash>" or "snapshots/<ts>.json.age".
type S3Backend struct {
	client *s3.Client
	bucket string
	prefix string
}

// NewS3Backend creates a backend for an S3-compatible service (R2, B2,
// MinIO). endpoint is the full URL; region should be "auto" for R2.
// prefix is the project_id — all keys are stored under it.
//
// No network calls happen here; connectivity errors surface on first use.
func NewS3Backend(endpoint, region, bucket, prefix, accessKey, secretKey string) (*S3Backend, error) {
	switch {
	case endpoint == "":
		return nil, errors.New("storage: new s3 backend: endpoint required")
	case bucket == "":
		return nil, errors.New("storage: new s3 backend: bucket required")
	case prefix == "":
		return nil, errors.New("storage: new s3 backend: prefix required")
	case accessKey == "":
		return nil, errors.New("storage: new s3 backend: access key required")
	case secretKey == "":
		return nil, errors.New("storage: new s3 backend: secret key required")
	}
	if region == "" {
		region = "auto"
	}

	ctx, cancel := context.WithTimeout(context.Background(), opTimeout)
	defer cancel()
	awsCfg, err := awsconfig.LoadDefaultConfig(ctx,
		awsconfig.WithRegion(region),
		awsconfig.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(
			accessKey, secretKey, "",
		)),
	)
	if err != nil {
		return nil, fmt.Errorf("storage: new s3 backend: load aws config: %w", err)
	}

	client := s3.NewFromConfig(awsCfg, func(o *s3.Options) {
		o.BaseEndpoint = aws.String(endpoint)
		// R2 and MinIO require path-style; virtual-hosted needs DNS we
		// don't control.
		o.UsePathStyle = true
	})

	return &S3Backend{
		client: client,
		bucket: bucket,
		prefix: strings.TrimSuffix(prefix, "/"),
	}, nil
}

// fullKey prefixes the caller's relative key with the project prefix.
// Validates against escape attempts before constructing it.
func (b *S3Backend) fullKey(key string) (string, error) {
	if err := validateRelKey(key); err != nil {
		return "", err
	}
	return b.prefix + "/" + key, nil
}

// Put uploads r under key. R2 requires Content-Length on uploads and
// does not accept chunked transfer without a known size, so the body
// is buffered fully into memory before the request. Acceptable for the
// MVP: projsync objects are small config files. Multipart upload for
// >50 MB is explicitly out of scope.
func (b *S3Backend) Put(ctx context.Context, key string, r io.Reader) error {
	fk, err := b.fullKey(key)
	if err != nil {
		return err
	}
	if r == nil {
		return fmt.Errorf("storage: put %s: nil reader", key)
	}

	var buf bytes.Buffer
	if _, err := io.Copy(&buf, r); err != nil {
		return fmt.Errorf("storage: put %s: buffer body: %w", key, err)
	}
	data := buf.Bytes()

	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	_, err = b.client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:        aws.String(b.bucket),
		Key:           aws.String(fk),
		Body:          bytes.NewReader(data),
		ContentLength: aws.Int64(int64(len(data))),
	})
	if err != nil {
		return fmt.Errorf("storage: put %s: %w", key, err)
	}
	return nil
}

// Get opens key for streaming read. The caller MUST Close the returned
// reader. Missing keys map to ErrNotFound.
func (b *S3Backend) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	fk, err := b.fullKey(key)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	// cancel must outlive the returned body; wrap it so Close cancels.
	out, err := b.client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(b.bucket),
		Key:    aws.String(fk),
	})
	if err != nil {
		cancel()
		if isNotFound(err) {
			return nil, fmt.Errorf("storage: get %s: %w", key, ErrNotFound)
		}
		return nil, fmt.Errorf("storage: get %s: %w", key, err)
	}
	return &cancelingReadCloser{rc: out.Body, cancel: cancel}, nil
}

// Exists uses HeadObject — a free metadata call on R2/S3. A missing key
// is not an error; we return (false, nil).
func (b *S3Backend) Exists(ctx context.Context, key string) (bool, error) {
	fk, err := b.fullKey(key)
	if err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	_, err = b.client.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: aws.String(b.bucket),
		Key:    aws.String(fk),
	})
	if err != nil {
		if isNotFound(err) {
			return false, nil
		}
		return false, fmt.Errorf("storage: exists %s: %w", key, err)
	}
	return true, nil
}

// List returns all keys under prefix, paginating as needed. The prefix
// is relative to the project (e.g. "objects/"); returned keys are also
// relative — the project prefix is stripped from each result.
func (b *S3Backend) List(ctx context.Context, prefix string) ([]string, error) {
	if err := validateRelPrefix(prefix); err != nil {
		return nil, err
	}
	full := b.prefix + "/" + prefix

	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()

	out := []string{}
	paginator := s3.NewListObjectsV2Paginator(b.client, &s3.ListObjectsV2Input{
		Bucket: aws.String(b.bucket),
		Prefix: aws.String(full),
	})
	stripPrefix := b.prefix + "/"
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("storage: list %q: %w", prefix, err)
		}
		for _, obj := range page.Contents {
			if obj.Key == nil {
				continue
			}
			rel := strings.TrimPrefix(*obj.Key, stripPrefix)
			out = append(out, rel)
		}
	}
	return out, nil
}

// Delete removes key. Deleting a non-existent key is a no-op per S3
// semantics.
func (b *S3Backend) Delete(ctx context.Context, key string) error {
	fk, err := b.fullKey(key)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	_, err = b.client.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket: aws.String(b.bucket),
		Key:    aws.String(fk),
	})
	if err != nil {
		return fmt.Errorf("storage: delete %s: %w", key, err)
	}
	return nil
}

// validateRelKey rejects malformed or escape-attempting keys. Keys here
// are project-relative, so they must not start with '/' and must not
// contain ".." segments.
func validateRelKey(key string) error {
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

// validateRelPrefix is like validateRelKey but allows the empty prefix
// (whole-project list).
func validateRelPrefix(prefix string) error {
	if prefix == "" {
		return nil
	}
	return validateRelKey(prefix)
}

// isNotFound recognises the S3 404 family across every surface the SDK
// might raise it: typed NoSuchKey, typed NotFound (HeadObject), and
// generic smithy APIErrors.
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

// cancelingReadCloser wraps a GetObject body so closing it also cancels
// the per-call context, preventing leaks when the caller short-reads.
type cancelingReadCloser struct {
	rc     io.ReadCloser
	cancel context.CancelFunc
}

func (c *cancelingReadCloser) Read(p []byte) (int, error) { return c.rc.Read(p) }
func (c *cancelingReadCloser) Close() error {
	err := c.rc.Close()
	c.cancel()
	return err
}
