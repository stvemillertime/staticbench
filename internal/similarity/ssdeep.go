package similarity

import "strconv"

// SSDeep is the ssdeep (spamsum) fuzzy hash of data, in its usual
// "blocksize:hash:hash" form. It is here for looking a sample up in
// feeds that publish ssdeep; nothing in staticbench compares two of
// them, TLSH being the similarity signal.
//
// The algorithm is the published one: a rolling hash over a seven-byte
// window cuts the input into pieces wherever it is one less than a
// multiple of the block size, each piece is hashed (FNV-style) to one
// base64 character, and the block size is the smallest that keeps the
// first hash to 64 characters. The second hash is the same at twice the
// block size, cut at 32.
func SSDeep(data []byte) string {
	const (
		window   = 7
		minBlock = 3
		length   = 64
		hashInit = 0x28021967
		prime    = 0x01000193
		b64      = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	)
	bs := uint32(minBlock)
	for uint64(bs)*length < uint64(len(data)) {
		bs *= 2
	}
	for {
		var (
			win           [window]byte
			h1, h2, h3, n uint32 // the rolling hash's three parts and its position
			s1, s2        = uint32(hashInit), uint32(hashInit)
			sig1          = make([]byte, 0, length)
			sig2          = make([]byte, 0, length/2)
			roll          uint32
		)
		for _, c := range data {
			s1 = (s1 * prime) ^ uint32(c)
			s2 = (s2 * prime) ^ uint32(c)
			h2 = h2 - h1 + window*uint32(c)
			h1 = h1 + uint32(c) - uint32(win[n%window])
			win[n%window] = c
			n++
			h3 = (h3 << 5) ^ uint32(c)
			roll = h1 + h2 + h3
			if roll%bs == bs-1 {
				// The last character of each hash is left for the
				// tail, so a long input does not lose its end.
				if len(sig1) < length-1 {
					sig1 = append(sig1, b64[s1%64])
					s1 = hashInit
				}
				if roll%(bs*2) == bs*2-1 && len(sig2) < length/2-1 {
					sig2 = append(sig2, b64[s2%64])
					s2 = hashInit
				}
			}
		}
		if roll != 0 {
			sig1 = append(sig1, b64[s1%64])
			sig2 = append(sig2, b64[s2%64])
		}
		if bs > minBlock && len(sig1) < length/2 {
			bs /= 2
			continue
		}
		return strconv.FormatUint(uint64(bs), 10) + ":" + string(sig1) + ":" + string(sig2)
	}
}
