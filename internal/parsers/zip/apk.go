package zip

import (
	"bytes"
	"encoding/binary"
	"strconv"
	"strings"

	"staticbench/internal/parsers/obj"
)

// apk reads an Android package: the binary manifest, the dex and native
// library counts, and the signers (the v1 blocks in META-INF and the
// APK Signing Block before the central directory).
func (p *parser) apk() {
	if b, loc := p.member(p.byName["AndroidManifest.xml"]); b != nil {
		m, ok := Manifest(b)
		if !ok {
			p.f.Anomaly("apk-manifest-unreadable", loc.Offset, "AndroidManifest.xml is not binary XML that can be read")
		}
		p.add("sb.apk.package", m.Package, loc)
		p.add("sb.apk.version_name", m.VersionName, loc)
		p.add("sb.apk.min_sdk", m.MinSDK, loc)
		p.add("sb.apk.target_sdk", m.TargetSDK, loc)
		p.add("sb.apk.application", m.Application, loc)
		for path, vs := range map[string][]string{"sb.apk.permissions": m.Permissions, "sb.apk.activities": m.Activities,
			"sb.apk.services": m.Services, "sb.apk.receivers": m.Receivers, "sb.apk.providers": m.Providers} {
			for _, v := range vs {
				p.add(path, v, loc)
			}
		}
	}
	dex, libs := 0, 0
	for i := range p.z.Entries {
		switch name := p.z.Entries[i].Name; {
		case strings.HasSuffix(name, ".dex") && !strings.Contains(name, "/"):
			dex++
		case strings.HasPrefix(name, "lib/") && strings.HasSuffix(name, ".so"):
			libs++
		}
	}
	p.add("sb.apk.dex_files", strconv.Itoa(dex))
	p.add("sb.apk.native_libs", strconv.Itoa(libs))
	p.signers("sb.apk.signer.")
	// The APK Signing Block (v2 and later) ends with its size and a
	// magic, just before the central directory.
	magic := []byte("APK Sig Block 42")
	if k := bytes.LastIndex(p.d[:min(p.z.End, p.size)], magic); k >= 8 {
		end := int64(k + len(magic))
		n := obj.I64(binary.LittleEndian.Uint64(p.d[k-8:]))
		start := end - n - 8
		if n >= 24 && n <= 16<<20 && start >= 0 {
			blk := p.d[start:end]
			p.f.Parts = append(p.f.Parts, obj.Part{Label: "APK signing block", Detail: size(end - start), Range: obj.Range{Offset: start, Length: end - start}})
			p.certs("sb.apk.signer.", blk, func(off, n int64) obj.Loc { return obj.L(start+off, n, "certificate") })
		}
	}
}

// AndroidManifest is what Manifest reads from a binary AndroidManifest.xml.
type AndroidManifest struct {
	Package, VersionName, Application string
	MinSDK, TargetSDK                 string
	Permissions                       []string
	Activities, Services              []string
	Receivers, Providers              []string
}

// Android attribute resource IDs: obfuscated manifests blank the
// attribute names, and the framework reads the IDs anyway.
const (
	resName        = 0x01010003
	resVersionName = 0x0101021c
	resMinSDK      = 0x0101020c
	resTargetSDK   = 0x01010270
)

const (
	maxAXMLStrings = 1 << 16
	maxAXMLList    = 2048
)

// Manifest reads Android binary XML (a string pool, a resource map and
// element chunks) for the manifest's package, SDK levels, permissions
// and components. It never reads outside b.
func Manifest(b []byte) (AndroidManifest, bool) {
	le := binary.LittleEndian
	var m AndroidManifest
	if len(b) < 8 || le.Uint16(b) != 0x0003 {
		return m, false
	}
	var pool []byte // the string pool chunk
	var nstr, strStart int
	utf8pool := false
	var resIDs []byte
	str := func(i uint32) string {
		if pool == nil || int64(i) >= int64(nstr) {
			return ""
		}
		o := 28 + 4*int(i)
		if o+4 > len(pool) {
			return ""
		}
		at := int64(strStart) + int64(le.Uint32(pool[o:]))
		if at < 0 || at+2 > int64(len(pool)) {
			return ""
		}
		s := pool[at:]
		if utf8pool {
			skip := func() { // a length of one or two bytes
				if len(s) > 0 && s[0]&0x80 != 0 {
					s = s[min(2, len(s)):]
				} else if len(s) > 0 {
					s = s[1:]
				}
			}
			skip()
			if len(s) == 0 {
				return ""
			}
			n := int(s[0])
			if s[0]&0x80 != 0 && len(s) > 1 {
				n = int(s[0]&0x7f)<<8 | int(s[1])
			}
			skip()
			return string(s[:min(n, len(s), 1024)])
		}
		n := int(le.Uint16(s))
		s = s[2:]
		if n&0x8000 != 0 && len(s) >= 2 {
			n = (n&0x7fff)<<16 | int(le.Uint16(s))
			s = s[2:]
		}
		return obj.UTF16(s[:min(2*n, len(s)&^1, 2048)])
	}
	resID := func(name uint32) uint32 {
		if o := 4 * int64(name); o+4 <= int64(len(resIDs)) {
			return le.Uint32(resIDs[o:])
		}
		return 0
	}
	appendCapped := func(l *[]string, v string) {
		if v != "" && len(*l) < maxAXMLList {
			*l = append(*l, v)
		}
	}
	seen := false
	for at, chunks := 8, 0; at+8 <= len(b) && chunks < 1<<18; chunks++ {
		typ, hs, n := le.Uint16(b[at:]), int(le.Uint16(b[at+2:])), int64(le.Uint32(b[at+4:]))
		if n < 8 || n > int64(len(b)-at) || hs < 8 || int64(hs) > n {
			break
		}
		c := b[at : at+int(n)]
		at += int(n)
		switch typ {
		case 0x0001:
			if len(c) >= 28 && pool == nil {
				pool = c
				nstr = int(min(le.Uint32(c[8:]), maxAXMLStrings))
				utf8pool = le.Uint32(c[16:])&0x100 != 0
				strStart = int(min(le.Uint32(c[20:]), uint32(len(c)))) //nolint:gosec // bounded by the chunk
			}
		case 0x0180:
			resIDs = c[hs:]
		case 0x0102:
			if len(c) < hs+20 {
				continue
			}
			seen = true
			e := c[hs:]
			tag := str(le.Uint32(e[4:]))
			attrStart, attrSize, count := int(le.Uint16(e[8:])), int(le.Uint16(e[10:])), int(le.Uint16(e[12:]))
			if attrSize < 20 {
				continue
			}
			for k := 0; k < min(count, 256); k++ {
				o := attrStart + k*attrSize
				if o+20 > len(e) {
					break
				}
				a := e[o:]
				nameIdx, raw, dtype, data := le.Uint32(a[4:]), le.Uint32(a[8:]), a[15], le.Uint32(a[16:])
				name, id := str(nameIdx), resID(nameIdx)
				val := ""
				switch {
				case dtype == 0x03:
					val = str(data)
				case raw != 0xffffffff:
					val = str(raw)
				case dtype == 0x10 || dtype == 0x11:
					val = strconv.FormatUint(uint64(data), 10)
				}
				isName := id == resName || id == 0 && name == "name"
				switch {
				case tag == "manifest" && name == "package" && id == 0:
					m.Package = val
				case tag == "manifest" && (id == resVersionName || id == 0 && name == "versionName"):
					m.VersionName = val
				case tag == "uses-sdk" && (id == resMinSDK || id == 0 && name == "minSdkVersion"):
					m.MinSDK = val
				case tag == "uses-sdk" && (id == resTargetSDK || id == 0 && name == "targetSdkVersion"):
					m.TargetSDK = val
				case tag == "uses-permission" && isName:
					appendCapped(&m.Permissions, val)
				case tag == "application" && isName:
					m.Application = val
				case tag == "activity" && isName:
					appendCapped(&m.Activities, val)
				case tag == "service" && isName:
					appendCapped(&m.Services, val)
				case tag == "receiver" && isName:
					appendCapped(&m.Receivers, val)
				case tag == "provider" && isName:
					appendCapped(&m.Providers, val)
				}
			}
		}
	}
	return m, seen
}
