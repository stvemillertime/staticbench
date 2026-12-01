package pe

import (
	"staticbench/internal/parsers/obj"
)

// Cert is one X.509 certificate found in a PE's certificate table: where
// its DER sits in the file, and where its serial number's bytes do.
type Cert struct {
	obj.Range           // the whole certificate
	Serial    obj.Range // the serial number's content bytes
}

// Limits of the walk: a certificate table is the sample's, so its
// nesting, its element count and the certificates kept are bounded.
const (
	maxCertDepth = 24
	maxCertNodes = 1 << 16
	// MaxCerts is the most certificates Certificates returns.
	MaxCerts = 256
)

// Certificates finds the certificates in the certificate table at table
// (the security directory: a file offset and a size), so that what
// YARA-X reports of a signature (pe.signatures.*) can be shown at its
// bytes.
//
// The table is a run of WIN_CERTIFICATE entries, each a PKCS#7
// SignedData. It is not parsed as PKCS#7: every element of the DER is
// walked, and a SEQUENCE shaped as a Certificate (a TBSCertificate with
// its serial number, an algorithm, a BIT STRING) is one, wherever it is:
// the signature's own certificates, and those of a countersignature's
// timestamp token nested in its attributes. A table that is not
// definite-length DER gives what was found before the walk stopped;
// nothing here verifies anything.
func Certificates(data []byte, table obj.Range) []Cert {
	end := table.Offset + table.Length
	if table.Offset < 0 || table.Length <= 0 || end > int64(len(data)) {
		return nil
	}
	w := &certWalk{data: data}
	for off := table.Offset; off+8 <= end && w.nodes < maxCertNodes; {
		// WIN_CERTIFICATE: dwLength, wRevision, wCertificateType, then
		// the certificate; entries are aligned to 8 bytes.
		n := int64(le.Uint32(data[off:]))
		if n <= 8 || off+n > end {
			break
		}
		w.walk(off+8, off+n, 0)
		off += (n + 7) &^ 7
	}
	return w.certs
}

type certWalk struct {
	data  []byte
	nodes int
	certs []Cert
}

// tlv is one DER element: its tag, where its content is, and where the
// element ends.
type tlv struct {
	tag     byte
	content int64
	end     int64
}

// read reads the element at off, which must end by limit. Multi-byte
// tags and indefinite lengths are not read.
func (w *certWalk) read(off, limit int64) (tlv, bool) {
	if off < 0 || off+2 > limit || limit > int64(len(w.data)) {
		return tlv{}, false
	}
	tag := w.data[off]
	if tag&0x1f == 0x1f {
		return tlv{}, false
	}
	l := int64(w.data[off+1])
	at := off + 2
	if l&0x80 != 0 {
		k := l & 0x7f
		if k == 0 || k > 4 || at+k > limit {
			return tlv{}, false
		}
		l = 0
		for i := int64(0); i < k; i++ {
			l = l<<8 | int64(w.data[at+i])
		}
		at += k
	}
	if l > limit-at {
		return tlv{}, false
	}
	return tlv{tag: tag, content: at, end: at + l}, true
}

// walk reads the elements of [off, end), noting certificates and
// descending into every other constructed element.
func (w *certWalk) walk(off, end int64, depth int) {
	for off < end {
		if w.nodes++; w.nodes > maxCertNodes || len(w.certs) >= MaxCerts {
			return
		}
		e, ok := w.read(off, end)
		if !ok {
			return
		}
		switch {
		case e.tag == 0x30 && w.cert(off, e):
		case e.tag&0x20 != 0 && depth < maxCertDepth:
			w.walk(e.content, e.end, depth+1)
		}
		off = e.end
	}
}

// cert reports whether the SEQUENCE e at off is a Certificate, and
// records it:
//
//	Certificate    ::= SEQUENCE { tbsCertificate, signatureAlgorithm SEQUENCE, signature BIT STRING }
//	TBSCertificate ::= SEQUENCE { [0] version OPTIONAL, serialNumber INTEGER,
//	                              signature SEQUENCE, issuer SEQUENCE, validity SEQUENCE { time, time }, ... }
func (w *certWalk) cert(off int64, e tlv) bool {
	tbs, ok := w.read(e.content, e.end)
	if !ok || tbs.tag != 0x30 {
		return false
	}
	alg, ok := w.read(tbs.end, e.end)
	if !ok || alg.tag != 0x30 {
		return false
	}
	sig, ok := w.read(alg.end, e.end)
	if !ok || sig.tag != 0x03 || sig.end != e.end {
		return false
	}
	at := tbs.content
	f, ok := w.read(at, tbs.end)
	if ok && f.tag == 0xa0 { // [0] EXPLICIT version
		at = f.end
		f, ok = w.read(at, tbs.end)
	}
	if !ok || f.tag != 0x02 || f.end == f.content {
		return false
	}
	serial := f
	at = f.end
	for range 2 { // signature algorithm, issuer
		if f, ok = w.read(at, tbs.end); !ok || f.tag != 0x30 {
			return false
		}
		at = f.end
	}
	val, ok := w.read(at, tbs.end)
	if !ok || val.tag != 0x30 {
		return false
	}
	// UTCTime or GeneralizedTime, twice.
	t1, ok := w.read(val.content, val.end)
	if !ok || t1.tag != 0x17 && t1.tag != 0x18 {
		return false
	}
	if t2, ok := w.read(t1.end, val.end); !ok || t2.tag != 0x17 && t2.tag != 0x18 {
		return false
	}
	w.certs = append(w.certs, Cert{
		Range:  obj.Range{Offset: off, Length: e.end - off},
		Serial: obj.Range{Offset: serial.content, Length: serial.end - serial.content},
	})
	return true
}
