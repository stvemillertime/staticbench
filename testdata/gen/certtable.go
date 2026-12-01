package gen

import "encoding/binary"

// der is one DER element: tag, definite length, content.
func der(tag byte, content ...[]byte) []byte {
	n := 0
	for _, c := range content {
		n += len(c)
	}
	out := []byte{tag}
	switch {
	case n < 0x80:
		out = append(out, byte(n))
	case n < 0x100:
		out = append(out, 0x81, byte(n))
	default:
		out = append(out, 0x82, byte(n>>8), byte(n))
	}
	for _, c := range content {
		out = append(out, c...)
	}
	return out
}

// SignerDigest is the digest CertTable writes in its signer info: twenty
// bytes that are nothing's hash.
var SignerDigest = []byte("sbgen: not a digest.")

// CertTable returns the PE pe with a certificate table appended and its
// security directory pointing at it: one WIN_CERTIFICATE holding a
// PKCS#7 SignedData in outline (the content type, a version, an empty
// digest set, a content with SignerDigest in it, the certificates, an
// empty signer set). It has the shape of a signed PE and signs nothing:
// no tool will verify it. certs are DER certificates (Certificate).
func CertTable(pe []byte, certs ...[]byte) []byte {
	oidSignedData := []byte{0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02}
	content := der(0x30, []byte{0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04}, der(0xa0, der(0x04, SignerDigest)))
	signed := der(0x30, []byte{0x02, 0x01, 0x01}, der(0x31), content, der(0xa0, certs...), der(0x31))
	blob := der(0x30, oidSignedData, der(0xa0, signed))

	out := append([]byte(nil), pe...)
	for len(out)%8 != 0 {
		out = append(out, 0)
	}
	at := len(out)
	entry := make([]byte, 8, 8+len(blob))
	binary.LittleEndian.PutUint32(entry, uint32(8+len(blob))) //nolint:gosec // a fixture's size
	binary.LittleEndian.PutUint16(entry[4:], 0x0200)          // WIN_CERT_REVISION_2_0
	binary.LittleEndian.PutUint16(entry[6:], 0x0002)          // WIN_CERT_TYPE_PKCS_SIGNED_DATA
	entry = append(entry, blob...)
	out = append(out, entry...)
	for len(out)%8 != 0 {
		out = append(out, 0)
	}
	// The security directory is entry 4 of the optional header's data
	// directories; its "RVA" is a file offset.
	opt := int(binary.LittleEndian.Uint32(out[0x3c:])) + 24
	dirs := opt + 96
	if binary.LittleEndian.Uint16(out[opt:]) == 0x20b {
		dirs = opt + 112
	}
	binary.LittleEndian.PutUint32(out[dirs+8*4:], uint32(at))            //nolint:gosec // as above
	binary.LittleEndian.PutUint32(out[dirs+8*4+4:], uint32(len(out)-at)) //nolint:gosec // as above
	return out
}
