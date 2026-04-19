// Package crypto wraps filippo.io/age to provide the minimal primitives
// projsync needs for client-side, multi-recipient encryption of project
// context files.
//
// Invariants enforced here:
//   - Private keys never appear in error messages (ParseIdentity).
//   - All public functions validate inputs; none panic or exit the process.
//   - Multi-recipient parsing is all-or-nothing.
package crypto

import (
	"bytes"
	"fmt"
	"io"

	"filippo.io/age"
)

// KeyPair is a freshly generated X25519 age key pair encoded in age's
// canonical text format. PublicKey starts with "age1"; PrivateKey starts
// with "AGE-SECRET-KEY-1".
type KeyPair struct {
	PublicKey  string
	PrivateKey string
}

// GenerateKeyPair produces a new X25519 age key pair.
func GenerateKeyPair() (*KeyPair, error) {
	id, err := age.GenerateX25519Identity()
	if err != nil {
		return nil, fmt.Errorf("crypto: generate key pair: %w", err)
	}
	return &KeyPair{
		PublicKey:  id.Recipient().String(),
		PrivateKey: id.String(),
	}, nil
}

// ParseRecipient parses an age public key ("age1...") into a recipient.
func ParseRecipient(pubkey string) (age.Recipient, error) {
	if pubkey == "" {
		return nil, fmt.Errorf("crypto: parse recipient: empty public key")
	}
	r, err := age.ParseX25519Recipient(pubkey)
	if err != nil {
		return nil, fmt.Errorf("crypto: parse recipient: %w", err)
	}
	return r, nil
}

// ParseRecipients parses multiple public keys. It is all-or-nothing: any
// invalid entry causes the whole call to fail, and an empty slice is an
// error (encryption without recipients is never desired).
func ParseRecipients(pubkeys []string) ([]age.Recipient, error) {
	if len(pubkeys) == 0 {
		return nil, fmt.Errorf("crypto: parse recipients: at least one public key required")
	}
	out := make([]age.Recipient, 0, len(pubkeys))
	for i, pk := range pubkeys {
		r, err := age.ParseX25519Recipient(pk)
		if err != nil {
			return nil, fmt.Errorf("crypto: parse recipients: invalid key at index %d: %w", i, err)
		}
		out = append(out, r)
	}
	return out, nil
}

// ParseIdentity parses an age private key ("AGE-SECRET-KEY-1...") into an
// identity. The returned error never contains any substring of the input:
// private keys must not leak to logs.
func ParseIdentity(privkey string) (age.Identity, error) {
	if privkey == "" {
		return nil, fmt.Errorf("crypto: parse identity: empty private key")
	}
	id, err := age.ParseX25519Identity(privkey)
	if err != nil {
		return nil, fmt.Errorf("crypto: parse identity: invalid age X25519 private key")
	}
	return id, nil
}

// EncryptStream returns a WriteCloser that encrypts data written to it for
// the given recipients and writes the ciphertext to dst.
//
// IMPORTANT: the caller MUST Close the returned writer. age writes its final
// authenticated frame on Close; skipping it yields truncated, undecryptable
// output and no error from Write.
func EncryptStream(dst io.Writer, recipients []age.Recipient) (io.WriteCloser, error) {
	if dst == nil {
		return nil, fmt.Errorf("crypto: encrypt stream: nil destination")
	}
	if len(recipients) == 0 {
		return nil, fmt.Errorf("crypto: encrypt stream: at least one recipient required")
	}
	for i, r := range recipients {
		if r == nil {
			return nil, fmt.Errorf("crypto: encrypt stream: recipient at index %d is nil", i)
		}
	}
	wc, err := age.Encrypt(dst, recipients...)
	if err != nil {
		return nil, fmt.Errorf("crypto: encrypt stream: %w", err)
	}
	return wc, nil
}

// DecryptStream returns a Reader that yields plaintext from an age stream.
// Errors that stem from the ciphertext itself (truncation, tampering, wrong
// identity for a payload frame) surface on Read, not from this call.
func DecryptStream(src io.Reader, identity age.Identity) (io.Reader, error) {
	if src == nil {
		return nil, fmt.Errorf("crypto: decrypt stream: nil source")
	}
	if identity == nil {
		return nil, fmt.Errorf("crypto: decrypt stream: nil identity")
	}
	r, err := age.Decrypt(src, identity)
	if err != nil {
		return nil, fmt.Errorf("crypto: decrypt stream: %w", err)
	}
	return r, nil
}

// EncryptBytes is the one-shot equivalent of EncryptStream. It rejects an
// empty recipient list but accepts empty data (a valid, header-only stream).
func EncryptBytes(data []byte, recipients []age.Recipient) ([]byte, error) {
	if len(recipients) == 0 {
		return nil, fmt.Errorf("crypto: encrypt bytes: at least one recipient required")
	}
	var buf bytes.Buffer
	wc, err := EncryptStream(&buf, recipients)
	if err != nil {
		return nil, err
	}
	if _, err := wc.Write(data); err != nil {
		_ = wc.Close()
		return nil, fmt.Errorf("crypto: encrypt bytes: write: %w", err)
	}
	if err := wc.Close(); err != nil {
		return nil, fmt.Errorf("crypto: encrypt bytes: close: %w", err)
	}
	return buf.Bytes(), nil
}

// DecryptBytes is the one-shot equivalent of DecryptStream.
func DecryptBytes(ciphertext []byte, identity age.Identity) ([]byte, error) {
	r, err := DecryptStream(bytes.NewReader(ciphertext), identity)
	if err != nil {
		return nil, err
	}
	out, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("crypto: decrypt bytes: read: %w", err)
	}
	return out, nil
}
