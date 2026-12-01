package transform

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rc4" //nolint:gosec // RC4 is what the samples use; this decodes their data, it protects nothing
	"encoding/binary"
	"math/bits"

	"golang.org/x/crypto/chacha20"
)

func registerCrypto() {
	width := Param{Name: "width", Kind: Int, Help: "word size in bits: 8 (default), 16 or 32, little-endian"}
	register(
		Spec{
			Name: "xor", Help: "XOR with a repeating key; rolling feeds the key from the data",
			Params: []Param{
				{Name: "key", Kind: Bytes, Required: true, Help: "the key: 0x…, \"text\" or @offset+len"},
				{Name: "rolling", Kind: Word, Values: []string{"none", "cipher", "plain", "inc", "dec"},
					Help: "one-byte key that changes: cipher (next key is the input byte), plain (the output byte), inc / dec (key ±1 per byte)"},
			},
			Fn: xorFn,
		},
		Spec{Name: "add", Help: "add a value to every word", Params: []Param{{Name: "value", Kind: Int, Required: true}, width}, Fn: arith(func(v, k uint32, _ int) uint32 { return v + k })},
		Spec{Name: "sub", Help: "subtract a value from every word", Params: []Param{{Name: "value", Kind: Int, Required: true}, width}, Fn: arith(func(v, k uint32, _ int) uint32 { return v - k })},
		Spec{Name: "rol", Help: "rotate every word left", Params: []Param{{Name: "bits", Kind: Int, Required: true}, width}, Fn: arith(rotl)},
		Spec{Name: "ror", Help: "rotate every word right", Params: []Param{{Name: "bits", Kind: Int, Required: true}, width}, Fn: arith(func(v, k uint32, w int) uint32 { return rotl(v, uint32(w)-k%uint32(w), w) })}, //nolint:gosec // w is 8, 16 or 32
		Spec{Name: "rc4", Help: "RC4", Params: []Param{{Name: "key", Kind: Bytes, Required: true, Help: "1 to 256 bytes"}}, Fn: rc4Fn},
		Spec{
			Name: "aes", Help: "AES decrypt (the key length picks 128, 192 or 256)",
			Params: []Param{
				{Name: "key", Kind: Bytes, Required: true, Help: "16, 24 or 32 bytes"},
				{Name: "iv", Kind: Bytes, Help: "the IV (cbc, ctr: 16 bytes) or nonce (gcm)"},
				{Name: "mode", Kind: Word, Values: []string{"cbc", "ecb", "ctr", "gcm"}, Help: "gcm reads the 16-byte tag from the end of the data"},
				{Name: "pad", Kind: Word, Values: []string{"none", "pkcs7"}, Help: "pkcs7 checks and removes the padding (cbc, ecb)"},
				{Name: "aad", Kind: Bytes, Help: "gcm's additional data"},
			},
			Fn: aesFn,
		},
		Spec{
			Name: "chacha20", Help: "ChaCha20 (XChaCha20 with a 24-byte nonce)",
			Params: []Param{
				{Name: "key", Kind: Bytes, Required: true, Help: "32 bytes"},
				{Name: "nonce", Kind: Bytes, Required: true, Help: "12 bytes (IETF), 8 (the original, 64-bit counter) or 24 (XChaCha20)"},
				{Name: "counter", Kind: Int, Help: "the first block's counter (default 0)"},
			},
			Fn: chachaFn,
		},
	)
}

func xorFn(in []byte, p Params) ([]byte, error) {
	key, err := p.key("key")
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(in))
	mode := p.word("rolling", "none")
	if mode == "none" {
		for i, b := range in {
			out[i] = b ^ key[i%len(key)]
		}
		return out, nil
	}
	if len(key) != 1 {
		return nil, paramErr("a rolling XOR takes a one-byte key, not %d bytes", len(key))
	}
	k := key[0]
	for i, b := range in {
		out[i] = b ^ k
		switch mode {
		case "cipher":
			k = b
		case "plain":
			k = out[i]
		case "inc":
			k++
		case "dec":
			k--
		}
	}
	return out, nil
}

func rotl(v, k uint32, w int) uint32 {
	switch w {
	case 8:
		return uint32(bits.RotateLeft8(uint8(v), int(k%8))) //nolint:gosec // v is one byte
	case 16:
		return uint32(bits.RotateLeft16(uint16(v), int(k%16))) //nolint:gosec // v is one 16-bit word
	}
	return bits.RotateLeft32(v, int(k%32))
}

// arith applies op to every little-endian word of the width parameter.
// Bytes after the last whole word are copied as they are.
func arith(op func(v, k uint32, width int) uint32) Func {
	return func(in []byte, p Params) ([]byte, error) {
		w := int(p.num("width", 8))
		if w != 8 && w != 16 && w != 32 {
			return nil, paramErr("width is 8, 16 or 32, not %d", w)
		}
		var k int64
		for _, name := range []string{"value", "bits"} {
			if v, ok := p[name]; ok {
				k = v.N
			}
		}
		if k < 0 || k > 0xFFFFFFFF {
			return nil, paramErr("%d does not fit a %d-bit word", k, w)
		}
		out := make([]byte, len(in))
		copy(out, in)
		kk := uint32(k)
		switch w {
		case 8:
			for i, b := range in {
				out[i] = byte(op(uint32(b), kk, 8)) //nolint:gosec // one byte of the result
			}
		case 16:
			for i := 0; i+2 <= len(in); i += 2 {
				binary.LittleEndian.PutUint16(out[i:], uint16(op(uint32(binary.LittleEndian.Uint16(in[i:])), kk, 16))) //nolint:gosec // 16 bits of the result
			}
		case 32:
			for i := 0; i+4 <= len(in); i += 4 {
				binary.LittleEndian.PutUint32(out[i:], op(binary.LittleEndian.Uint32(in[i:]), kk, 32))
			}
		}
		return out, nil
	}
}

func rc4Fn(in []byte, p Params) ([]byte, error) {
	key, err := p.key("key")
	if err != nil {
		return nil, err
	}
	c, err := rc4.NewCipher(key) //nolint:gosec // see the import
	if err != nil {
		return nil, paramErr("key is %d bytes; RC4 takes 1 to 256", len(key))
	}
	out := make([]byte, len(in))
	c.XORKeyStream(out, in)
	return out, nil
}

func aesFn(in []byte, p Params) ([]byte, error) {
	key, err := p.key("key")
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, paramErr("key is %d bytes; AES takes 16, 24 or 32", len(key))
	}
	mode, iv := p.word("mode", "cbc"), p["iv"].B
	const bs = aes.BlockSize
	needIV := func() error {
		if len(iv) != bs {
			return paramErr("%s needs a 16-byte iv, not %d bytes", mode, len(iv))
		}
		return nil
	}
	blocks := func() error {
		if len(in)%bs != 0 {
			return inputErr("%d bytes is not a whole number of 16-byte blocks", len(in))
		}
		return nil
	}
	out := make([]byte, len(in))
	switch mode {
	case "ecb":
		if err := blocks(); err != nil {
			return nil, err
		}
		for i := 0; i < len(in); i += bs {
			block.Decrypt(out[i:i+bs], in[i:i+bs])
		}
	case "cbc":
		if err := needIV(); err != nil {
			return nil, err
		}
		if err := blocks(); err != nil {
			return nil, err
		}
		cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, in)
	case "ctr":
		if err := needIV(); err != nil {
			return nil, err
		}
		cipher.NewCTR(block, iv).XORKeyStream(out, in)
		return out, nil
	case "gcm":
		if len(iv) == 0 {
			return nil, paramErr("gcm needs a nonce (iv)")
		}
		g, err := cipher.NewGCMWithNonceSize(block, len(iv))
		if err != nil {
			return nil, paramErr("gcm: %v", err)
		}
		if len(in) < g.Overhead() {
			return nil, inputErr("%d bytes is shorter than gcm's 16-byte tag", len(in))
		}
		pt, err := g.Open(nil, iv, in, p["aad"].B)
		if err != nil {
			return nil, inputErr("gcm: the tag does not verify (wrong key, nonce or data)")
		}
		return pt, nil
	default:
		return nil, paramErr("mode %q", mode)
	}
	if p.word("pad", "none") == "pkcs7" {
		if len(out) == 0 {
			return nil, inputErr("no data to unpad")
		}
		n := int(out[len(out)-1])
		if n == 0 || n > bs || n > len(out) {
			return nil, inputErr("the PKCS#7 padding is not valid (last byte %#x)", n)
		}
		for _, b := range out[len(out)-n:] {
			if int(b) != n {
				return nil, inputErr("the PKCS#7 padding is not valid")
			}
		}
		out = out[:len(out)-n]
	}
	return out, nil
}

func chachaFn(in []byte, p Params) ([]byte, error) {
	key, err := p.key("key")
	if err != nil {
		return nil, err
	}
	nonce, err := p.key("nonce")
	if err != nil {
		return nil, err
	}
	if len(key) != chacha20.KeySize {
		return nil, paramErr("key is %d bytes; ChaCha20 takes 32", len(key))
	}
	counter := p.num("counter", 0)
	if counter < 0 || counter > 0xFFFFFFFF {
		return nil, paramErr("counter %d does not fit 32 bits", counter)
	}
	switch len(nonce) {
	case chacha20.NonceSize, chacha20.NonceSizeX:
	case 8:
		// The original layout: a 64-bit counter and a 64-bit nonce. Its
		// counter's high half is the IETF nonce's first word, zero until
		// 256 GiB of keystream.
		nonce = append(make([]byte, 4, 12), nonce...)
	default:
		return nil, paramErr("nonce is %d bytes; ChaCha20 takes 12, 8 or 24", len(nonce))
	}
	c, err := chacha20.NewUnauthenticatedCipher(key, nonce)
	if err != nil {
		return nil, paramErr("chacha20: %v", err)
	}
	if counter+(int64(len(in))+63)/64 > 1<<32 {
		return nil, paramErr("counter %d runs out before %d bytes", counter, len(in))
	}
	c.SetCounter(uint32(counter))
	out := make([]byte, len(in))
	c.XORKeyStream(out, in)
	return out, nil
}
