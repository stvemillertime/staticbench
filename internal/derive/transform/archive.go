package transform

import (
	"errors"
	"fmt"

	"staticbench/internal/derive/archive"
)

// ErrPassword: an archive member needs a password, or the one given is
// wrong. It is also an ErrParam: the recipe's password is what to change.
var ErrPassword = fmt.Errorf("%w: password", ErrParam)

func registerArchive() {
	register(Spec{
		Name: "unzip", Help: "extract one member of a ZIP archive (stored, DEFLATE, bzip2, zstd; ZipCrypto and WinZip AES passwords)",
		Params: []Param{
			{Name: "entry", Kind: Int, Help: "the member's index in the archive's directory, from 0 (default 0)"},
			{Name: "password", Kind: Bytes, Help: "the password of an encrypted member"},
			{Name: "name", Kind: Bytes, Help: "the member's name, instead of its index"},
		},
		Expands: true, Fn: unzipFn,
	})
}

// unzipFn extracts one member. The archive may start after other bytes
// (a self-extractor's stub): the last whole one in the input is read.
func unzipFn(in []byte, p Params) ([]byte, error) {
	z, err := archive.Open(in)
	if err != nil {
		return nil, inputErr("unzip: %v", err)
	}
	i := int(p.num("entry", 0)) //nolint:gosec // checked against the entry list
	if v, ok := p["name"]; ok {
		if _, byIndex := p["entry"]; byIndex {
			return nil, paramErr("give entry or name, not both")
		}
		i = -1
		for k := range z.Entries {
			if z.Entries[k].Name == string(v.B) {
				i = k
				break
			}
		}
		if i < 0 {
			return nil, inputErr("unzip: no member named %q among %d", v.B, len(z.Entries))
		}
	}
	var password []byte
	if v, ok := p["password"]; ok {
		password = v.B
		if password == nil {
			password = []byte{}
		}
	}
	out, err := z.Extract(in, i, password, int64(MaxOutput))
	switch {
	case err == nil:
		return out, nil
	case errors.Is(err, archive.ErrTooLarge):
		return nil, ErrTooLarge
	case errors.Is(err, archive.ErrNeedPassword), errors.Is(err, archive.ErrPassword):
		return nil, fmt.Errorf("%w: unzip: %w", ErrPassword, err)
	}
	return nil, inputErr("unzip: %v", err)
}
