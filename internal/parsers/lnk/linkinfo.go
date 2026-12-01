package lnk

import (
	"fmt"
	"strconv"
	"strings"

	"staticbench/internal/parsers/obj"
)

// linkInfo reads the LinkInfo at off ([MS-SHLLINK] 2.3) the way YARA-X
// does: its offsets are from its start, the Unicode ones only with a
// header of 0x24 bytes or more. It returns where the StringData starts,
// and false when the LinkInfo runs past the end.
func (p *parser) linkInfo(off int64) (int64, bool) {
	h := p.bytes(off, 28)
	if h == nil {
		p.f.Anomaly("link-info-past-eof", off, "the LinkInfo header is past the end")
		return off, false
	}
	size, hsize, flags := int64(le.Uint32(h)), le.Uint32(h[4:]), le.Uint32(h[8:])
	volOff, lbpOff, netOff, sufOff := le.Uint32(h[12:]), le.Uint32(h[16:]), le.Uint32(h[20:]), le.Uint32(h[24:])
	var lbpU, sufU uint32
	if hsize >= 0x24 {
		x := p.bytes(off+28, 8)
		if x == nil {
			p.f.Anomaly("link-info-past-eof", off, "the LinkInfo header (%#x bytes) is past the end", hsize)
			return off, false
		}
		lbpU, sufU = le.Uint32(x), le.Uint32(x[4:])
	}
	li := p.bytes(off, size)
	if li == nil {
		p.f.Anomaly("link-info-past-eof", off, "the LinkInfo (%d bytes) runs past the end", size)
		return off, false
	}
	if hsize != 0x1c && hsize < 0x24 || int64(hsize) > size {
		p.f.Anomaly("link-info-header-size", off+4, "the LinkInfo header size is %#x", hsize)
	}
	pt := obj.Part{Label: "link info", Cells: []string{hexOff(off), sizeText(size)}, Range: obj.Range{Offset: off, Length: size}, Open: true}
	at := func(o uint32) int64 { return off + int64(o) }
	sub := func(o uint32) []byte {
		if int64(o) > int64(len(li)) {
			p.f.Anomaly("link-info-offset-out-of-range", off, "a LinkInfo offset (%#x) is outside its %d bytes", o, len(li))
			return nil
		}
		return li[o:]
	}
	row := func(label, detail string, o, n int64, path, value string) {
		pt.Children = append(pt.Children, obj.Part{Label: label, Detail: detail, Range: obj.Range{Offset: o, Length: n}, Path: path, Value: value})
	}
	// str reads a string at a LinkInfo offset: UTF-16 when u, else the
	// bytes up to a NUL. n is its length in the file.
	str := func(b []byte, u bool) (string, int64) {
		if u {
			s, _ := utf16z(b)
			return s, int64(min(len(b), 2*len([]rune(s))))
		}
		s := cstr(b)
		return s, int64(len(s))
	}
	var detail []string
	var localPath, suffix string
	if flags&1 != 0 {
		if v := sub(volOff); v != nil {
			p.volume(&pt, at(volOff), v)
		}
		u := hsize >= 0x24 && lbpU > 0
		o := lbpOff
		if u {
			o = lbpU
		}
		if b := sub(o); b != nil {
			s, n := str(b, u)
			localPath = s
			p.mirrorText("local_base_path", s, obj.L(at(o), n, "local base path"))
			row("local base path", s, at(o), n, "sb.lnk.local_base_path", clip(s))
		}
	}
	if flags&2 != 0 {
		if b := sub(netOff); b != nil {
			if net := p.network(&pt, at(netOff), b); net != "" {
				detail = append(detail, net)
			}
		}
	}
	u := hsize >= 0x24 && sufU > 0
	o := sufOff
	if u {
		o = sufU
	}
	// YARA-X reads the suffix of a network link only, and at whatever
	// offset it is given; the format has one in every LinkInfo.
	if b := sub(o); b != nil && (sufOff != 0 || flags&2 != 0) {
		s, n := str(b, u)
		suffix = s
		if flags&2 != 0 {
			p.mirrorText("common_path_suffix", s, obj.L(at(o), n, "common path suffix"))
		} else {
			p.text("sb.lnk.common_path_suffix", s, obj.L(at(o), n, "common path suffix"))
		}
		if s != "" {
			row("common path suffix", s, at(o), n, "sb.lnk.common_path_suffix", clip(s))
		}
	}
	switch {
	case localPath != "":
		p.infoPath = join(localPath, suffix)
	case len(detail) > 0:
		p.infoPath = join(detail[0], suffix)
	}
	if p.infoPath != "" {
		p.text("sb.lnk.target_path", p.infoPath, obj.L(off, size, "link info"))
		pt.Detail = p.infoPath
	}
	pt.Detail = strings.TrimPrefix(strings.Join(append([]string{pt.Detail}, flagsText(flags)), " · "), " · ")
	p.f.Parts = append(p.f.Parts, pt)
	return off + size, true
}

func flagsText(f uint32) string {
	var s []string
	if f&1 != 0 {
		s = append(s, "VolumeIDAndLocalBasePath")
	}
	if f&2 != 0 {
		s = append(s, "CommonNetworkRelativeLinkAndPathSuffix")
	}
	if len(s) == 0 {
		return "no flags"
	}
	return strings.Join(s, ", ")
}

// volume reads a VolumeID at off (v is its bytes to the LinkInfo's end).
func (p *parser) volume(pt *obj.Part, off int64, v []byte) {
	if len(v) < 16 {
		p.f.Anomaly("volume-id-truncated", off, "the VolumeID is cut off by the LinkInfo's end")
		return
	}
	vsize, dt, serial, labelOff := le.Uint32(v), le.Uint32(v[4:]), le.Uint32(v[8:]), le.Uint32(v[12:])
	loc := obj.L(off, int64(min(int(vsize), len(v))), "volume ID")
	dtv := driveType(dt)
	if dtv != "" {
		p.mirrored("drive_type", dtv, obj.L(off+4, 4, "drive type"))
	}
	sv := strconv.FormatUint(uint64(serial), 10)
	p.mirrored("drive_serial_number", sv, obj.L(off+8, 4, "drive serial number"))
	detail := []string{dtv, fmt.Sprintf("serial %04X-%04X", serial>>16, serial&0xffff)}
	if int64(vsize) > int64(len(v)) {
		p.f.Anomaly("volume-id-truncated", off, "the VolumeID (%d bytes) is cut off by the LinkInfo's end", vsize)
	} else {
		vol := v[:vsize]
		var label string
		var lo uint32
		u := false
		switch {
		case labelOff == 0x14 && len(v) >= 20:
			lo, u = le.Uint32(v[16:]), true
		case labelOff != 0x14:
			lo = labelOff
		}
		if (labelOff != 0x14 || len(v) >= 20) && int64(lo) <= int64(len(vol)) {
			n := int64(0)
			if u {
				label, _ = utf16z(vol[lo:])
				n = int64(2 * len([]rune(label)))
			} else {
				label = cstr(vol[lo:])
				n = int64(len(label))
			}
			p.mirrorText("volume_label", label, obj.L(off+int64(lo), n, "volume label"))
			detail = append(detail, fmt.Sprintf("label %q", label))
		}
	}
	pt.Children = append(pt.Children, obj.Part{Label: "volume", Cells: []string{dtv}, Detail: strings.Join(detail[1:], " · "),
		Range: loc.Range, Path: "sb.lnk.drive_serial_number", Value: sv})
}

// network reads a CommonNetworkRelativeLink at off and returns its net
// name.
func (p *parser) network(pt *obj.Part, off int64, b []byte) string {
	if len(b) < 20 {
		p.f.Anomaly("network-link-truncated", off, "the CommonNetworkRelativeLink is cut off by the LinkInfo's end")
		return ""
	}
	size, flags := le.Uint32(b), le.Uint32(b[4:])
	netOff, devOff, provider := le.Uint32(b[8:]), le.Uint32(b[12:]), le.Uint32(b[16:])
	if int64(size) > int64(len(b)) || size < 20 {
		p.f.Anomaly("network-link-truncated", off, "the CommonNetworkRelativeLink (%d bytes) is cut off by the LinkInfo's end", size)
		size = uint32(min(int64(len(b)), 1<<32-1)) //nolint:gosec // bounded
	}
	nl := b[:size]
	read := func(o uint32, u bool) (string, int64, bool) {
		if o == 0 || int64(o) >= int64(len(nl)) {
			return "", 0, false
		}
		if u {
			s, _ := utf16z(nl[o:])
			return s, int64(2 * len([]rune(s))), true
		}
		s := cstr(nl[o:])
		return s, int64(len(s)), true
	}
	var netU, devU uint32
	if netOff > 0x14 && len(nl) >= 28 {
		netU, devU = le.Uint32(nl[20:]), le.Uint32(nl[24:])
	}
	name, nn, ok := read(netOff, false)
	if s, n, uok := read(netU, true); uok {
		name, nn, ok = s, n, true
		netOff = netU
	}
	var detail []string
	if ok && name != "" {
		p.text("sb.lnk.network.net_name", name, obj.L(off+int64(netOff), nn, "net name"))
		detail = append(detail, name)
	}
	if flags&1 != 0 {
		dev, dn, dok := read(devOff, false)
		if s, n, uok := read(devU, true); uok {
			dev, dn, dok = s, n, true
			devOff = devU
		}
		if dok && dev != "" {
			p.text("sb.lnk.network.device_name", dev, obj.L(off+int64(devOff), dn, "device name"))
			detail = append(detail, "device "+dev)
		}
	}
	if flags&2 != 0 {
		detail = append(detail, fmt.Sprintf("provider %#x", provider))
	}
	pt.Children = append(pt.Children, obj.Part{Label: "network", Detail: strings.Join(detail, " · "),
		Range: obj.Range{Offset: off, Length: int64(len(nl))}, Path: "sb.lnk.network.net_name", Value: clip(name)})
	return name
}
