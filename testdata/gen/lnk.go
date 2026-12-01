package gen

import (
	"encoding/binary"
	"strings"
	"time"
	"unicode/utf16"
)

// Shell link fixtures ([MS-SHLLINK]): LNKFrom builds one from an LNKSpec,
// and the LNK* helpers build its shell items and ExtraData blocks. They
// point at nothing on this machine and are never opened by a shell.

// LNK link flags ([MS-SHLLINK] 2.1.1) the fixtures set.
const (
	LNKHasLinkTargetIDList = 0x00000001
	LNKHasLinkInfo         = 0x00000002
	LNKHasName             = 0x00000004
	LNKHasRelativePath     = 0x00000008
	LNKHasWorkingDir       = 0x00000010
	LNKHasArguments        = 0x00000020
	LNKHasIconLocation     = 0x00000040
	LNKIsUnicode           = 0x00000080
	LNKHasExpString        = 0x00000200
	LNKHasDarwinID         = 0x00001000
	LNKHasExpIcon          = 0x00004000
	LNKRunWithShimLayer    = 0x00020000
	LNKPreferEnvironment   = 0x02000000
)

// LNKSpec is a shell link. A string left "" is left out (its flag is not
// set); IDList nil leaves out the LinkTargetIDList and Info nil the
// LinkInfo.
type LNKSpec struct {
	Unicode    bool   // IsUnicode: StringData in UTF-16LE, else the strings' bytes as they are
	Flags      uint32 // more LinkFlags, ORed in
	Attributes uint32
	// Created, Accessed and Written are unix seconds; 0 leaves the
	// FILETIME 0.
	Created, Accessed, Written int64
	FileSize                   uint32
	IconIndex                  uint32
	ShowCommand                uint32 // 0 is SW_SHOWNORMAL (1)
	Hotkey                     uint16
	IDList                     [][]byte // shell items, each without its size field
	Info                       *LNKInfo
	Name, RelativePath         string
	WorkingDir, Arguments      string
	IconLocation               string
	// CountOver sets the count of the name to this many characters
	// (more than it has), as a hostile file does.
	CountOver uint16
	Blocks    [][]byte // ExtraData blocks, each whole (LNKBlock)
	Overlay   []byte
	// NoTerminal leaves out the terminal block.
	NoTerminal bool
}

// LNKInfo is a LinkInfo structure ([MS-SHLLINK] 2.3).
type LNKInfo struct {
	DriveType, Serial uint32
	Label             string
	LocalBasePath     string
	// Unicode gives the 0x24-byte header with the Unicode local base
	// path and suffix (the ANSI ones stay too), and a Unicode label.
	Unicode    bool
	NetName    string // a CommonNetworkRelativeLink when set
	DeviceName string
	Suffix     string
}

// LNKFrom builds the shell link s describes.
func LNKFrom(s LNKSpec) []byte {
	le := binary.LittleEndian
	flags := s.Flags
	if s.Unicode {
		flags |= LNKIsUnicode
	}
	if s.IDList != nil {
		flags |= LNKHasLinkTargetIDList
	}
	if s.Info != nil {
		flags |= LNKHasLinkInfo
	}
	strs := []struct {
		flag uint32
		v    string
	}{{LNKHasName, s.Name}, {LNKHasRelativePath, s.RelativePath}, {LNKHasWorkingDir, s.WorkingDir},
		{LNKHasArguments, s.Arguments}, {LNKHasIconLocation, s.IconLocation}}
	for _, st := range strs {
		if st.v != "" {
			flags |= st.flag
		}
	}
	b := make([]byte, 0x4c)
	le.PutUint32(b, 0x4c)
	copy(b[4:], "\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46")
	le.PutUint32(b[0x14:], flags)
	le.PutUint32(b[0x18:], s.Attributes)
	le.PutUint64(b[0x1c:], fileTime(s.Created))
	le.PutUint64(b[0x24:], fileTime(s.Accessed))
	le.PutUint64(b[0x2c:], fileTime(s.Written))
	le.PutUint32(b[0x34:], s.FileSize)
	le.PutUint32(b[0x38:], s.IconIndex)
	show := s.ShowCommand
	if show == 0 {
		show = 1
	}
	le.PutUint32(b[0x3c:], show)
	le.PutUint16(b[0x40:], s.Hotkey)
	if s.IDList != nil {
		b = append(b, idList(s.IDList)...)
	}
	if s.Info != nil {
		b = append(b, linkInfo(*s.Info)...)
	}
	for i, st := range strs {
		if st.v == "" {
			continue
		}
		var units []byte
		n := len(st.v)
		if s.Unicode {
			u := utf16.Encode([]rune(st.v))
			n = len(u)
			for _, c := range u {
				units = le.AppendUint16(units, c)
			}
		} else {
			units = []byte(st.v)
		}
		if i == 0 && s.CountOver > 0 {
			n = int(s.CountOver)
		}
		b = le.AppendUint16(b, uint16(n)) //nolint:gosec // fixture strings are short
		b = append(b, units...)
	}
	for _, blk := range s.Blocks {
		b = append(b, blk...)
	}
	if !s.NoTerminal {
		b = append(b, 0, 0, 0, 0)
	}
	return append(b, s.Overlay...)
}

func fileTime(unix int64) uint64 {
	if unix == 0 {
		return 0
	}
	return uint64(unix+11644473600) * 10_000_000 //nolint:gosec // fixture times are positive
}

func idList(items [][]byte) []byte {
	le := binary.LittleEndian
	var list []byte
	for _, it := range items {
		list = le.AppendUint16(list, uint16(len(it)+2)) //nolint:gosec // tiny fixture
		list = append(list, it...)
	}
	list = append(list, 0, 0)                                       // TerminalID
	return append(le.AppendUint16(nil, uint16(len(list))), list...) //nolint:gosec // tiny fixture
}

func utf16z(s string) []byte {
	var b []byte
	for _, c := range utf16.Encode([]rune(s)) {
		b = binary.LittleEndian.AppendUint16(b, c)
	}
	return append(b, 0, 0)
}

func linkInfo(in LNKInfo) []byte {
	le := binary.LittleEndian
	hdr := 0x1c
	if in.Unicode {
		hdr = 0x24
	}
	var flags uint32
	var vol, net []byte
	if in.LocalBasePath != "" || in.Label != "" {
		flags |= 1
		labelOff := uint32(0x10)
		v := make([]byte, 0x10)
		if in.Unicode {
			labelOff = 0x14
			v = make([]byte, 0x14)
			le.PutUint32(v[0x10:], 0x14)
			v = append(v, utf16z(in.Label)...)
		} else {
			v = append(v, in.Label...)
			v = append(v, 0)
		}
		le.PutUint32(v[0:], uint32(len(v))) //nolint:gosec // tiny fixture
		le.PutUint32(v[4:], in.DriveType)
		le.PutUint32(v[8:], in.Serial)
		le.PutUint32(v[12:], labelOff)
		vol = v
	}
	if in.NetName != "" {
		flags |= 2
		n := make([]byte, 0x14)
		le.PutUint32(n[4:], 3)    // ValidDevice | ValidNetType
		le.PutUint32(n[8:], 0x14) // NetNameOffset
		n = append(n, in.NetName...)
		n = append(n, 0)
		le.PutUint32(n[12:], uint32(len(n))) //nolint:gosec // DeviceNameOffset
		n = append(n, in.DeviceName...)
		n = append(n, 0)
		le.PutUint32(n[16:], 0x00020000)    // WNNC_NET_LANMAN
		le.PutUint32(n[0:], uint32(len(n))) //nolint:gosec // tiny fixture
		net = n
	}
	b := make([]byte, hdr)
	off := func() uint32 { return uint32(len(b)) } //nolint:gosec // tiny fixture
	le.PutUint32(b[4:], uint32(hdr))               //nolint:gosec // tiny fixture
	le.PutUint32(b[8:], flags)
	if vol != nil {
		le.PutUint32(b[12:], off())
		b = append(b, vol...)
		le.PutUint32(b[16:], off())
		b = append(b, in.LocalBasePath...)
		b = append(b, 0)
	}
	if net != nil {
		le.PutUint32(b[20:], off())
		b = append(b, net...)
	}
	le.PutUint32(b[24:], off())
	b = append(b, in.Suffix...)
	b = append(b, 0)
	if in.Unicode {
		if vol != nil {
			le.PutUint32(b[28:], off())
			b = append(b, utf16z(in.LocalBasePath)...)
		}
		le.PutUint32(b[32:], off())
		b = append(b, utf16z(in.Suffix)...)
	}
	le.PutUint32(b[0:], off())
	return b
}

// LNKRoot is a root folder shell item: class 0x1F and a shell folder
// GUID ("20d04fe0-3aea-1069-a2d8-08002b30309d" is My Computer).
func LNKRoot(guid string) []byte {
	return append([]byte{0x1f, 0x50}, GUID(guid)...)
}

// LNKVolume is a volume shell item with a name ("C:\").
func LNKVolume(name string) []byte {
	b := make([]byte, 23)
	b[0] = 0x2f
	copy(b[1:], name)
	return b
}

// LNKNetwork is a network location shell item (a UNC path).
func LNKNetwork(path string) []byte {
	b := []byte{0x41, 0, 0}
	b = append(b, path...)
	return append(b, 0, 0)
}

// LNKFileEntry is a file entry shell item: the 8.3 name in the item and
// the long name, the creation and access times in a version 9
// 0xBEEF0004 extension block. modified is unix seconds.
func LNKFileEntry(long, short string, dir bool, size uint32, modified int64) []byte {
	le := binary.LittleEndian
	class := byte(0x32)
	attr := uint16(0x20)
	if dir {
		class, attr = 0x31, 0x10
	}
	b := []byte{class, 0}
	b = le.AppendUint32(b, size)
	b = le.AppendUint32(b, fatTime(modified))
	b = le.AppendUint16(b, attr)
	b = append(b, short...)
	b = append(b, 0)
	if len(b)%2 != 0 { // the extension block starts on an even offset of the item (its size field included)
		b = append(b, 0)
	}
	ext := le.AppendUint16(nil, 0) // size, set below
	ext = le.AppendUint16(ext, 9)
	ext = le.AppendUint32(ext, 0xbeef0004)
	ext = le.AppendUint32(ext, fatTime(modified-86400))
	ext = le.AppendUint32(ext, fatTime(modified+3600))
	ext = le.AppendUint16(ext, 0x2e)
	ext = le.AppendUint16(ext, 0)
	ext = le.AppendUint64(ext, 0x0001_0000_0000_1234) // MFT entry 0x1234, sequence 1
	ext = le.AppendUint64(ext, 0)
	ext = le.AppendUint16(ext, 0) // no localized name
	ext = le.AppendUint32(ext, 0)
	ext = le.AppendUint32(ext, 0)
	ext = append(ext, utf16z(long)...)
	ext = le.AppendUint16(ext, 0x14)    // the first extension block's offset
	le.PutUint16(ext, uint16(len(ext))) //nolint:gosec // tiny fixture
	return append(b, ext...)
}

// fatTime is a shell item's FAT date (low word) and time (high word).
func fatTime(unix int64) uint32 {
	t := time.Unix(unix, 0).UTC()
	d := uint32(t.Year()-1980)<<9 | uint32(t.Month())<<5 | uint32(t.Day())    //nolint:gosec // fixture dates
	tm := uint32(t.Hour())<<11 | uint32(t.Minute())<<5 | uint32(t.Second()/2) //nolint:gosec // fixture dates
	return d | tm<<16
}

// GUID is the 16 bytes of a GUID in its mixed-endian form.
func GUID(s string) []byte {
	h := strings.ReplaceAll(s, "-", "")
	raw := make([]byte, 16)
	for i := range raw {
		raw[i] = unhex(h[2*i])<<4 | unhex(h[2*i+1])
	}
	out := []byte{raw[3], raw[2], raw[1], raw[0], raw[5], raw[4], raw[7], raw[6]}
	return append(out, raw[8:]...)
}

func unhex(c byte) byte {
	switch {
	case c >= 'a':
		return c - 'a' + 10
	case c >= 'A':
		return c - 'A' + 10
	}
	return c - '0'
}

// LNKBlock is an ExtraData block: its size, its signature and data.
func LNKBlock(sig uint32, data []byte) []byte {
	le := binary.LittleEndian
	b := le.AppendUint32(nil, uint32(8+len(data))) //nolint:gosec // tiny fixture
	b = le.AppendUint32(b, sig)
	return append(b, data...)
}

// ansiUnicode is the 260-byte ANSI and 520-byte Unicode pair of the
// environment, icon environment and darwin blocks.
func ansiUnicode(ansi, unicode string) []byte {
	b := make([]byte, 260+520)
	copy(b, ansi)
	copy(b[260:], utf16z(unicode))
	return b
}

// LNKEnvironment is an EnvironmentVariableDataBlock: the target as an
// unexpanded path ("%windir%\system32\cmd.exe"), in the ANSI field too
// when ansi is set.
func LNKEnvironment(target string, ansi bool) []byte {
	a := ""
	if ansi {
		a = target
	}
	return LNKBlock(0xa0000001, ansiUnicode(a, target))
}

// LNKIconEnvironment is an IconEnvironmentDataBlock.
func LNKIconEnvironment(path string) []byte { return LNKBlock(0xa0000007, ansiUnicode(path, path)) }

// LNKDarwin is a DarwinDataBlock (an MSI application identifier).
func LNKDarwin(id string) []byte { return LNKBlock(0xa0000006, ansiUnicode(id, id)) }

// LNKTracker is a TrackerDataBlock: the machine's NetBIOS name and the
// droid volume and file IDs, the file ID a UUIDv1 made at unix time t on
// the machine with MAC address mac.
func LNKTracker(machine, volume string, mac [6]byte, t int64) []byte {
	le := binary.LittleEndian
	d := le.AppendUint32(nil, 0x58)
	d = le.AppendUint32(d, 0)
	m := make([]byte, 16)
	copy(m, machine)
	d = append(d, m...)
	ts := uint64(t+12219292800) * 10_000_000     //nolint:gosec // fixture times are positive
	file := le.AppendUint32(nil, uint32(ts))     //nolint:gosec // the low 32 bits
	file = le.AppendUint16(file, uint16(ts>>32)) //nolint:gosec // the middle 16
	file = le.AppendUint16(file, uint16(ts>>48&0x0fff)|0x1000)
	file = append(file, 0x9b, 0x75)
	file = append(file, mac[:]...)
	vol := GUID(volume)
	d = append(d, vol...)
	d = append(d, file...)
	d = append(d, vol...)
	d = append(d, file...)
	return LNKBlock(0xa0000003, d)
}

// LNKKnownFolder is a KnownFolderDataBlock.
func LNKKnownFolder(guid string, offset uint32) []byte {
	return LNKBlock(0xa000000b, binary.LittleEndian.AppendUint32(GUID(guid), offset))
}

// LNKSpecialFolder is a SpecialFolderDataBlock (a CSIDL).
func LNKSpecialFolder(csidl, offset uint32) []byte {
	le := binary.LittleEndian
	return LNKBlock(0xa0000005, le.AppendUint32(le.AppendUint32(nil, csidl), offset))
}

// LNKConsole is a ConsoleDataBlock with the font face and the fill
// attributes given (0x07 is light grey on black).
func LNKConsole(face string, fill uint16) []byte {
	le := binary.LittleEndian
	d := make([]byte, 0xcc-8)
	le.PutUint16(d[0:], fill)
	le.PutUint16(d[2:], 0xf5)
	le.PutUint16(d[4:], 120) // screen buffer 120 x 9001
	le.PutUint16(d[6:], 9001)
	le.PutUint16(d[8:], 120) // window 120 x 30
	le.PutUint16(d[10:], 30)
	le.PutUint32(d[24:], 0x00100000) // font size 0 x 16
	le.PutUint32(d[28:], 0x36)
	le.PutUint32(d[32:], 400)
	copy(d[36:], utf16z(face))
	le.PutUint32(d[100:], 25)
	le.PutUint32(d[120:], 50)
	le.PutUint32(d[124:], 4)
	return LNKBlock(0xa0000002, d)
}

// LNKConsoleFE is a ConsoleFEDataBlock (a code page).
func LNKConsoleFE(codepage uint32) []byte {
	return LNKBlock(0xa0000004, binary.LittleEndian.AppendUint32(nil, codepage))
}

// LNKShim is a ShimDataBlock.
func LNKShim(layer string) []byte {
	d := make([]byte, 0x80)
	copy(d, utf16z(layer))
	return LNKBlock(0xa0000008, d)
}

// LNKVistaIDList is a VistaAndAboveIDListDataBlock.
func LNKVistaIDList(items ...[]byte) []byte {
	return LNKBlock(0xa000000c, idList(items)[2:])
}

// LNKProperty is one property of a serialized property storage: an
// integer ID with a VT_LPWSTR value.
type LNKProperty struct {
	ID    uint32
	Value string
}

// LNKPropertyStore is a PropertyStoreDataBlock holding one storage of
// the format ID given.
func LNKPropertyStore(fmtid string, props ...LNKProperty) []byte {
	le := binary.LittleEndian
	var vals []byte
	for _, p := range props {
		s := utf16z(p.Value)
		for len(s)%4 != 0 {
			s = append(s, 0)
		}
		v := le.AppendUint32(nil, p.ID)
		v = append(v, 0)
		v = le.AppendUint16(v, 0x1f) // VT_LPWSTR
		v = le.AppendUint16(v, 0)
		v = le.AppendUint32(v, uint32(len(utf16.Encode([]rune(p.Value)))+1)) //nolint:gosec // tiny fixture
		v = append(v, s...)
		vals = le.AppendUint32(vals, uint32(len(v)+4)) //nolint:gosec // tiny fixture
		vals = append(vals, v...)
	}
	vals = le.AppendUint32(vals, 0)
	st := le.AppendUint32(nil, uint32(24+len(vals))) //nolint:gosec // tiny fixture
	st = le.AppendUint32(st, 0x53505331)
	st = append(st, GUID(fmtid)...)
	st = append(st, vals...)
	st = le.AppendUint32(st, 0)
	return LNKBlock(0xa0000009, st)
}

// The well-known values of the fixtures.
const (
	LNKMyComputer    = "20d04fe0-3aea-1069-a2d8-08002b30309d"
	LNKVolumeID      = "35dbbbfe-4ca5-4d95-ab78-0b8cddd0d4a1"
	LNKMachine       = "sbgen-host"
	LNKFolderWindows = "f38bf404-1d43-42f2-9305-67de0b28fc23"
	LNKArgsPayload   = `/c powershell -w hidden -c "sbgen marker; exit"`
	// LNKTime is LNKFull's creation time (unix seconds).
	LNKTime = 1_700_000_000
)

// LNKMAC is the fixtures' tracker MAC address.
var LNKMAC = [6]byte{0x02, 0x5b, 0x00, 0x11, 0x22, 0x33}

// LNKFull is a well-formed Unicode shortcut to C:\Windows\notepad.exe
// with every structure: a target ID list (root, volume, directory and
// file entries), a LinkInfo with a Unicode header, every StringData
// string and one of each ExtraData block. Nothing in it is odd.
func LNKFull() []byte {
	const t = LNKTime
	return LNKFrom(LNKSpec{
		Unicode: true, Flags: LNKHasExpString | LNKHasExpIcon | LNKHasDarwinID | LNKRunWithShimLayer,
		Attributes: 0x20, Created: t, Accessed: t + 60, Written: t + 120, FileSize: 360448, ShowCommand: 1,
		Hotkey: 0x0646, // Ctrl+Alt+F
		IDList: [][]byte{LNKRoot(LNKMyComputer), LNKVolume(`C:\`), LNKFileEntry("Windows", "WINDOWS", true, 0, t),
			LNKFileEntry("notepad.exe", "NOTEPAD.EXE", false, 360448, t)},
		Info: &LNKInfo{DriveType: 3, Serial: 0x1234abcd, Label: "sbgen-vol", LocalBasePath: `C:\Windows\notepad.exe`, Unicode: true},
		Name: "sbgen notepad shortcut", RelativePath: `..\..\Windows\notepad.exe`, WorkingDir: `C:\Windows`,
		Arguments: `C:\Users\Public\sbgen.txt`, IconLocation: `%SystemRoot%\notepad.exe`,
		Blocks: [][]byte{
			LNKEnvironment(`%windir%\notepad.exe`, true),
			LNKConsole("Consolas", 0x07),
			LNKConsoleFE(1252),
			LNKTracker(LNKMachine, LNKVolumeID, LNKMAC, t),
			LNKSpecialFolder(0x24, 0x22),
			LNKKnownFolder(LNKFolderWindows, 0x22),
			LNKPropertyStore("b725f130-47ef-101a-a5f1-02608c9eebac", LNKProperty{10, "notepad.exe"}),
			LNKShim("sbgen_layer"),
			LNKIconEnvironment(`%SystemRoot%\notepad.exe`),
			LNKDarwin("sbgen-darwin-id"),
			LNKVistaIDList(LNKRoot(LNKMyComputer)),
		},
	})
}

// LNKDropper is a shortcut the way droppers build them: no target ID
// list or LinkInfo, cmd.exe from an environment block, arguments padded
// with 300 0x1C characters before a command, a PDF icon, minimized, and
// the payload appended after the terminal block: a decoy PDF, then a PE
// at the returned offset.
func LNKDropper() (data []byte, peAt int) {
	pe := PE(PE32)
	overlay := PDF()
	peAt = len(overlay)
	overlay = append(overlay, pe...)
	b := LNKFrom(LNKSpec{
		Unicode: true, Flags: LNKHasExpString | LNKPreferEnvironment, ShowCommand: 7,
		Name:         "Type: PDF Document",
		Arguments:    strings.Repeat("\x1c", 300) + LNKArgsPayload,
		IconLocation: `.\invoice.pdf`,
		Blocks:       [][]byte{LNKEnvironment(`%windir%\system32\cmd.exe`, false)},
		Overlay:      overlay,
	})
	return b, len(b) - len(overlay) + peAt
}
