package crypto

import (
	"bytes"
	"crypto/rand"
	"io"
	"strings"
	"testing"

	"filippo.io/age"
	"github.com/stretchr/testify/require"
)

// newKeyPair is a test helper that fails fast if key generation breaks.
func newKeyPair(t *testing.T) *KeyPair {
	t.Helper()
	kp, err := GenerateKeyPair()
	require.NoError(t, err)
	require.NotNil(t, kp)
	return kp
}

func TestGenerateKeyPair_ProducesValidFormat(t *testing.T) {
	kp := newKeyPair(t)

	require.True(t, strings.HasPrefix(kp.PublicKey, "age1"),
		"public key must start with age1, got %q", kp.PublicKey)
	require.True(t, strings.HasPrefix(kp.PrivateKey, "AGE-SECRET-KEY-1"),
		"private key must start with AGE-SECRET-KEY-1")

	// Parseable round-trip via the public API.
	r, err := ParseRecipient(kp.PublicKey)
	require.NoError(t, err)
	require.NotNil(t, r)

	id, err := ParseIdentity(kp.PrivateKey)
	require.NoError(t, err)
	require.NotNil(t, id)
}

func TestGenerateKeyPair_IsUnique(t *testing.T) {
	const iters = 100
	pubs := make(map[string]struct{}, iters)
	privs := make(map[string]struct{}, iters)

	for i := 0; i < iters; i++ {
		kp, err := GenerateKeyPair()
		require.NoError(t, err)

		_, pubDup := pubs[kp.PublicKey]
		require.False(t, pubDup, "duplicate public key at iteration %d", i)
		_, privDup := privs[kp.PrivateKey]
		require.False(t, privDup, "duplicate private key at iteration %d", i)

		pubs[kp.PublicKey] = struct{}{}
		privs[kp.PrivateKey] = struct{}{}
	}

	require.Len(t, pubs, iters)
	require.Len(t, privs, iters)
}

func TestParseRecipient_Valid(t *testing.T) {
	kp := newKeyPair(t)

	r, err := ParseRecipient(kp.PublicKey)
	require.NoError(t, err)
	require.NotNil(t, r)
}

func TestParseRecipient_Invalid(t *testing.T) {
	cases := []struct {
		name  string
		input string
	}{
		{"empty", ""},
		{"not_bech32", "not-a-key"},
		{"wrong_prefix", "AGE-SECRET-KEY-1QQPQQPQQPQQPQQPQQPQQPQQPQQPQQPQQPQQPQQPQQPQQPQQPQQQ"},
		{"truncated_age1", "age1abcdef"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			r, err := ParseRecipient(tc.input)
			require.Error(t, err)
			require.Nil(t, r)
		})
	}
}

func TestParseRecipients_MixedValid(t *testing.T) {
	kpA := newKeyPair(t)
	kpB := newKeyPair(t)
	kpC := newKeyPair(t)

	rs, err := ParseRecipients([]string{kpA.PublicKey, kpB.PublicKey, kpC.PublicKey})
	require.NoError(t, err)
	require.Len(t, rs, 3)
	for i, r := range rs {
		require.NotNil(t, r, "recipient %d is nil", i)
	}
}

func TestParseRecipients_OneInvalidFailsAll(t *testing.T) {
	kpA := newKeyPair(t)
	kpB := newKeyPair(t)

	rs, err := ParseRecipients([]string{kpA.PublicKey, "not-a-key", kpB.PublicKey})
	require.Error(t, err)
	require.Nil(t, rs, "all-or-nothing: no partial slice on failure")
}

func TestParseRecipients_EmptyIsError(t *testing.T) {
	rs, err := ParseRecipients(nil)
	require.Error(t, err)
	require.Nil(t, rs)

	rs, err = ParseRecipients([]string{})
	require.Error(t, err)
	require.Nil(t, rs)
}

func TestParseIdentity_ErrorDoesNotLeakKey(t *testing.T) {
	// Build a malformed-but-plausible private key with enough entropy that any
	// 8-char substring would be distinctive if it leaked.
	bad := "AGE-SECRET-KEY-1ZZZZZZZZZZZZZZZZZZZZZZZZ7F4KJQ9XT2PBCVNMLKJHGFDSA"

	_, err := ParseIdentity(bad)
	require.Error(t, err)

	msg := err.Error()
	// Scan every 8-char window of the input. None may appear in the error.
	const win = 8
	require.GreaterOrEqual(t, len(bad), win)
	for i := 0; i+win <= len(bad); i++ {
		sub := bad[i : i+win]
		require.NotContains(t, msg, sub,
			"error message leaks %d..%d-char window %q", i, i+win, sub)
	}
}

func TestEncryptDecryptBytes_RoundTrip(t *testing.T) {
	kp := newKeyPair(t)
	id, err := ParseIdentity(kp.PrivateKey)
	require.NoError(t, err)
	rs, err := ParseRecipients([]string{kp.PublicKey})
	require.NoError(t, err)

	plain := make([]byte, 1024)
	_, err = rand.Read(plain)
	require.NoError(t, err)

	ct, err := EncryptBytes(plain, rs)
	require.NoError(t, err)
	require.NotEqual(t, plain, ct)

	got, err := DecryptBytes(ct, id)
	require.NoError(t, err)
	require.Equal(t, plain, got)
}

func TestEncryptDecryptBytes_EmptyData(t *testing.T) {
	kp := newKeyPair(t)
	id, err := ParseIdentity(kp.PrivateKey)
	require.NoError(t, err)
	rs, err := ParseRecipients([]string{kp.PublicKey})
	require.NoError(t, err)

	ct, err := EncryptBytes(nil, rs)
	require.NoError(t, err)
	require.NotEmpty(t, ct, "age produces a header even for empty payloads")

	got, err := DecryptBytes(ct, id)
	require.NoError(t, err)
	require.Empty(t, got)
}

func TestEncryptBytes_MultiRecipient(t *testing.T) {
	kpA := newKeyPair(t)
	kpB := newKeyPair(t)
	kpC := newKeyPair(t)

	rs, err := ParseRecipients([]string{kpA.PublicKey, kpB.PublicKey, kpC.PublicKey})
	require.NoError(t, err)

	plain := []byte("fleet-wide projsync payload")
	ct, err := EncryptBytes(plain, rs)
	require.NoError(t, err)

	for _, kp := range []*KeyPair{kpA, kpB, kpC} {
		id, err := ParseIdentity(kp.PrivateKey)
		require.NoError(t, err)

		got, err := DecryptBytes(ct, id)
		require.NoError(t, err)
		require.Equal(t, plain, got)
	}
}

func TestDecryptBytes_WrongIdentity(t *testing.T) {
	kpEnc := newKeyPair(t)
	kpWrong := newKeyPair(t)

	rs, err := ParseRecipients([]string{kpEnc.PublicKey})
	require.NoError(t, err)

	ct, err := EncryptBytes([]byte("do not read"), rs)
	require.NoError(t, err)

	wrong, err := ParseIdentity(kpWrong.PrivateKey)
	require.NoError(t, err)

	got, err := DecryptBytes(ct, wrong)
	require.Error(t, err)
	require.Nil(t, got)
}

func TestEncryptDecryptStream_RoundTrip(t *testing.T) {
	kp := newKeyPair(t)
	id, err := ParseIdentity(kp.PrivateKey)
	require.NoError(t, err)
	rs, err := ParseRecipients([]string{kp.PublicKey})
	require.NoError(t, err)

	plain := make([]byte, 5*1024*1024) // 5 MB
	_, err = rand.Read(plain)
	require.NoError(t, err)

	var ctBuf bytes.Buffer
	wc, err := EncryptStream(&ctBuf, rs)
	require.NoError(t, err)
	n, err := io.Copy(wc, bytes.NewReader(plain))
	require.NoError(t, err)
	require.Equal(t, int64(len(plain)), n)
	require.NoError(t, wc.Close())

	r, err := DecryptStream(&ctBuf, id)
	require.NoError(t, err)
	var out bytes.Buffer
	n, err = io.Copy(&out, r)
	require.NoError(t, err)
	require.Equal(t, int64(len(plain)), n)
	require.Equal(t, plain, out.Bytes())
}

// TestEncryptStream_RequiresClose documents the hard gotcha that age writes
// its final authenticated frame on Close. Forgetting Close produces silent
// truncation: the Writes return no error, but decryption fails.
func TestEncryptStream_RequiresClose(t *testing.T) {
	kp := newKeyPair(t)
	id, err := ParseIdentity(kp.PrivateKey)
	require.NoError(t, err)
	rs, err := ParseRecipients([]string{kp.PublicKey})
	require.NoError(t, err)

	var buf bytes.Buffer
	wc, err := EncryptStream(&buf, rs)
	require.NoError(t, err)
	// Intentionally skip Close — this is the bug we're asserting against.
	_, err = wc.Write([]byte("payload that will be truncated"))
	require.NoError(t, err, "Write itself succeeds; truncation is silent pre-Close")

	r, err := DecryptStream(bytes.NewReader(buf.Bytes()), id)
	if err != nil {
		// Also acceptable: header may already parse but payload won't.
		return
	}
	_, err = io.ReadAll(r)
	require.Error(t, err, "unclosed ciphertext must not decrypt successfully")
}

func TestDecryptStream_TruncatedCiphertext(t *testing.T) {
	kp := newKeyPair(t)
	id, err := ParseIdentity(kp.PrivateKey)
	require.NoError(t, err)
	rs, err := ParseRecipients([]string{kp.PublicKey})
	require.NoError(t, err)

	ct, err := EncryptBytes(bytes.Repeat([]byte("projsync-"), 4096), rs)
	require.NoError(t, err)
	require.Greater(t, len(ct), 100)

	truncated := ct[:len(ct)-50]

	r, err := DecryptStream(bytes.NewReader(truncated), id)
	if err != nil {
		return // header-time rejection is fine
	}
	_, err = io.ReadAll(r)
	require.Error(t, err, "truncated ciphertext must fail on Read")
}

// Input-guard tests — kept at the bottom because they are small and each
// exercises a single rejection branch rather than a behavior.

func TestParseIdentity_EmptyString(t *testing.T) {
	id, err := ParseIdentity("")
	require.Error(t, err)
	require.Nil(t, id)
}

func TestEncryptStream_RejectsNilDst(t *testing.T) {
	kp := newKeyPair(t)
	rs, err := ParseRecipients([]string{kp.PublicKey})
	require.NoError(t, err)

	wc, err := EncryptStream(nil, rs)
	require.Error(t, err)
	require.Nil(t, wc)
}

func TestEncryptStream_RejectsEmptyRecipients(t *testing.T) {
	var buf bytes.Buffer

	wc, err := EncryptStream(&buf, nil)
	require.Error(t, err)
	require.Nil(t, wc)

	wc, err = EncryptStream(&buf, []age.Recipient{})
	require.Error(t, err)
	require.Nil(t, wc)
}

func TestEncryptStream_RejectsNilRecipient(t *testing.T) {
	kp := newKeyPair(t)
	r, err := ParseRecipient(kp.PublicKey)
	require.NoError(t, err)

	wc, err := EncryptStream(&bytes.Buffer{}, []age.Recipient{r, nil})
	require.Error(t, err)
	require.Nil(t, wc)
}

func TestDecryptStream_RejectsNilSrc(t *testing.T) {
	kp := newKeyPair(t)
	id, err := ParseIdentity(kp.PrivateKey)
	require.NoError(t, err)

	r, err := DecryptStream(nil, id)
	require.Error(t, err)
	require.Nil(t, r)
}

func TestDecryptStream_RejectsNilIdentity(t *testing.T) {
	r, err := DecryptStream(bytes.NewReader([]byte("x")), nil)
	require.Error(t, err)
	require.Nil(t, r)
}

func TestEncryptBytes_RejectsEmptyRecipients(t *testing.T) {
	ct, err := EncryptBytes([]byte("x"), nil)
	require.Error(t, err)
	require.Nil(t, ct)
}

func TestEncryptBytes_PropagatesStreamError(t *testing.T) {
	kp := newKeyPair(t)
	r, err := ParseRecipient(kp.PublicKey)
	require.NoError(t, err)

	// A nil entry in a non-empty slice triggers EncryptStream validation;
	// EncryptBytes must propagate that error without partial output.
	ct, err := EncryptBytes([]byte("x"), []age.Recipient{r, nil})
	require.Error(t, err)
	require.Nil(t, ct)
}

func TestDecryptBytes_RandomGarbage(t *testing.T) {
	kp := newKeyPair(t)
	id, err := ParseIdentity(kp.PrivateKey)
	require.NoError(t, err)

	garbage := make([]byte, 4096)
	_, err = rand.Read(garbage)
	require.NoError(t, err)

	got, err := DecryptBytes(garbage, id)
	require.Error(t, err)
	require.Nil(t, got)
}
