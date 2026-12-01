package buffer

import (
	"context"
	"crypto/md5"  //nolint:gosec // identification hash, not security
	"crypto/sha1" //nolint:gosec // identification hash, not security
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"strings"

	"github.com/glaslos/tlsh"

	"staticbench/internal/evidence"
)

// tlshMinLen is TLSH's minimum input length; shorter data has no digest.
const tlshMinLen = 50

// chunkSize bounds the work between cancellation checks. A var for tests.
var chunkSize = 1 << 20

// Digests are the identification hashes stored in sample rows.
type Digests struct {
	SHA256 evidence.BufferID // zero unless requested
	MD5    [md5.Size]byte
	SHA1   [sha1.Size]byte
	// TLSH is "T1" followed by 70 uppercase hex digits, the reference
	// implementation's display form. Empty when the input is under 50 bytes
	// or too uniform for TLSH to produce a digest.
	TLSH string
}

// MD5Hex and SHA1Hex render the digests as lowercase hex.
func (d Digests) MD5Hex() string  { return hex.EncodeToString(d.MD5[:]) }
func (d Digests) SHA1Hex() string { return hex.EncodeToString(d.SHA1[:]) }

// SHA256 hashes data under Guard.
func SHA256(data []byte) (evidence.BufferID, error) {
	var id evidence.BufferID
	err := Guard(func() { id = sha256.Sum256(data) })
	return id, err
}

// ComputeDigests computes md5, sha1 and TLSH (and sha256 if withSHA256) in a
// single pass over data, checking ctx between 1 MiB chunks. Ingest uses
// withSHA256; open already has the sha256 as the BufferID.
func ComputeDigests(ctx context.Context, data []byte, withSHA256 bool) (Digests, error) {
	var d Digests
	m, s1 := md5.New(), sha1.New() //nolint:gosec // identification only
	th := tlsh.New()
	hs := []hash.Hash{m, s1, th}
	var s256 hash.Hash
	if withSHA256 {
		s256 = sha256.New()
		hs = append(hs, s256)
	}
	var ctxErr error
	err := Guard(func() {
		for off := 0; off < len(data); off += chunkSize {
			if ctxErr = ctx.Err(); ctxErr != nil {
				return
			}
			chunk := data[off:min(off+chunkSize, len(data))]
			for _, h := range hs {
				_, _ = h.Write(chunk) // hash.Hash writes never fail
			}
		}
	})
	if err != nil {
		return Digests{}, err
	}
	if ctxErr != nil {
		return Digests{}, ctxErr
	}
	m.Sum(d.MD5[:0])
	s1.Sum(d.SHA1[:0])
	if s256 != nil {
		s256.Sum(d.SHA256[:0])
	}
	d.TLSH = tlshString(th, len(data))
	return d, nil
}

func tlshString(th hash.Hash, n int) string {
	if n < tlshMinLen {
		return ""
	}
	sum := th.Sum(nil)
	// glaslos/tlsh returns a shorter all-zero slice when it cannot produce a
	// digest (e.g. q3 == 0 for uniform data).
	if len(sum) != 35 {
		return ""
	}
	return "T1" + strings.ToUpper(hex.EncodeToString(sum))
}

// DigestResult is delivered once by StartDigests.
type DigestResult struct {
	ID      evidence.BufferID
	Digests Digests
	Err     error // ctx.Err() on cancel, *FaultError on a truncated mapping
}

// StartDigests computes md5, sha1 and TLSH for buf on a new goroutine and
// sends exactly one result on the returned (buffered) channel. buf must stay
// open until the result arrives; cancel ctx to stop early. The event bus
// (step 7) wraps this as a job.
func StartDigests(ctx context.Context, buf *evidence.Buffer) <-chan DigestResult {
	ch := make(chan DigestResult, 1)
	id, data := buf.ID, buf.Data
	go func() {
		d, err := ComputeDigests(ctx, data, false)
		d.SHA256 = id
		ch <- DigestResult{ID: id, Digests: d, Err: err}
	}()
	return ch
}

// TLSHDistance is the TLSH distance between two digests in the "T1" form
// ComputeDigests produces (0 = identical).
// ok is false when either digest is missing or malformed.
func TLSHDistance(a, b string) (d int, ok bool) {
	ta, ok := parseTLSH(a)
	if !ok {
		return 0, false
	}
	tb, ok := parseTLSH(b)
	if !ok {
		return 0, false
	}
	return ta.Diff(tb), true
}

// ParseTLSH checks a "T1" digest and returns it parsed, for callers that
// compare one digest against many (the pivot list).
func ParseTLSH(s string) (*tlsh.TLSH, bool) { return parseTLSH(s) }

func parseTLSH(s string) (*tlsh.TLSH, bool) {
	h, ok := strings.CutPrefix(s, "T1")
	// glaslos/tlsh indexes the decoded bytes without checking their length.
	if !ok || len(h) != 70 {
		return nil, false
	}
	if _, err := hex.DecodeString(h); err != nil {
		return nil, false
	}
	t, err := tlsh.ParseStringToTlsh(strings.ToLower(h))
	if err != nil {
		return nil, false
	}
	return t, true
}
