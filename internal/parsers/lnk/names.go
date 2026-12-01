package lnk

import (
	"fmt"
	"strconv"
	"strings"
)

// LinkFlags ([MS-SHLLINK] 2.1.1).
const (
	flagIDList       = 0x00000001
	flagLinkInfo     = 0x00000002
	flagName         = 0x00000004
	flagRelativePath = 0x00000008
	flagWorkingDir   = 0x00000010
	flagArguments    = 0x00000020
	flagIconLocation = 0x00000040
	flagUnicode      = 0x00000080
	knownFlags       = 0x07ffffff
)

var flagList = []string{
	"HasLinkTargetIDList", "HasLinkInfo", "HasName", "HasRelativePath", "HasWorkingDir", "HasArguments",
	"HasIconLocation", "IsUnicode", "ForceNoLinkInfo", "HasExpString", "RunInSeparateProcess", "Unused1",
	"HasDarwinID", "RunAsUser", "HasExpIcon", "NoPidlAlias", "Unused2", "RunWithShimLayer", "ForceNoLinkTrack",
	"EnableTargetMetadata", "DisableLinkPathTracking", "DisableKnownFolderTracking", "DisableKnownFolderAlias",
	"AllowLinkToLink", "UnaliasOnSave", "PreferEnvironmentPath", "KeepLocalIDListForUNCTarget",
}

func flagNames(f uint32) []string {
	var out []string
	for i, n := range flagList {
		if f&(1<<i) != 0 {
			out = append(out, n)
		}
	}
	return out
}

// FILE_ATTRIBUTE_* by bit.
var attrList = []string{"READONLY", "HIDDEN", "SYSTEM", "", "DIRECTORY", "ARCHIVE", "", "NORMAL", "TEMPORARY",
	"SPARSE_FILE", "REPARSE_POINT", "COMPRESSED", "OFFLINE", "NOT_CONTENT_INDEXED", "ENCRYPTED"}

func attrNames(a uint32) []string {
	var out []string
	for i, n := range attrList {
		if a&(1<<i) != 0 {
			if n == "" {
				n = fmt.Sprintf("bit %d", i)
			}
			out = append(out, n)
		}
	}
	if a>>len(attrList) != 0 {
		out = append(out, fmt.Sprintf("%#x", a>>len(attrList)<<len(attrList)))
	}
	return out
}

// showCommand is the ShowCommand as YARA-X reports it (its enum name,
// or the number it has no name for; "" past int32) and what it means.
func showCommand(v uint32) (string, string) {
	switch v {
	case 1:
		return "NORMAL", "SW_SHOWNORMAL: a normal window"
	case 3:
		return "MAXIMIZED", "SW_SHOWMAXIMIZED: maximized"
	case 7:
		return "MIN_NO_ACTIVE", "SW_SHOWMINNOACTIVE: minimized and not focused"
	}
	if v > 1<<31-1 {
		return "", "undefined: Windows shows a normal window"
	}
	return strconv.FormatUint(uint64(v), 10), "undefined: Windows shows a normal window"
}

// driveType is the DriveType as YARA-X reports it.
func driveType(v uint32) string {
	names := []string{"UNKNOWN", "NO_ROOT_DIR", "REMOVABLE", "FIXED", "REMOTE", "CDROM", "RAMDISK"}
	for i, n := range names {
		if int64(i) == int64(v) {
			return n
		}
	}
	if v > 1<<31-1 {
		return ""
	}
	return strconv.FormatUint(uint64(v), 10)
}

// hotkeyText reads a HotKeyFlags word: the key in the low byte, Shift
// (1), Ctrl (2) and Alt (4) in the high.
func hotkeyText(h uint16) string {
	if h == 0 {
		return "none"
	}
	var mods []string
	for i, m := range []string{"Shift", "Ctrl", "Alt"} {
		if h>>8&(1<<i) != 0 {
			mods = append(mods, m)
		}
	}
	k := byte(h & 0xff)
	var key string
	switch {
	case k >= '0' && k <= '9', k >= 'A' && k <= 'Z':
		key = string(rune(k))
	case k >= 0x70 && k <= 0x87:
		key = fmt.Sprintf("F%d", k-0x6f)
	case k == 0x90:
		key = "NumLock"
	case k == 0x91:
		key = "ScrollLock"
	default:
		key = fmt.Sprintf("key %#02x", k)
	}
	return strings.Join(append(mods, key), "+")
}

// yrItemType is a shell item's item_type as YARA-X classifies its class
// byte (classify_shell_item): the enum name, or the class as a number.
func yrItemType(class byte) string {
	switch class & 0x70 {
	case 0x20:
		return "VOLUME"
	case 0x30:
		return "FILE_ENTRY"
	case 0x40:
		return "NETWORK_LOCATION"
	}
	switch class {
	case 0x00:
		return "CONTROL_PANEL_CPL"
	case 0x01:
		return "CONTROL_PANEL_CATEGORY"
	case 0x1e, 0x1f:
		return "ROOT_FOLDER"
	case 0x52:
		return "COMPRESSED_FOLDER"
	case 0x61:
		return "URI"
	case 0x70, 0x71:
		return "CONTROL_PANEL"
	case 0x72:
		return "PRINTERS"
	case 0x73:
		return "COMMON_PLACES_FOLDER"
	case 0x74:
		return "USERS_FILES_FOLDER"
	}
	return strconv.Itoa(int(class))
}

// shellFolders names the shell folder CLSIDs a root folder item holds
// (libfwsi's list of shell folder identifiers). A known folder GUID is
// looked up in knownFolders as well.
var shellFolders = map[string]string{
	"20d04fe0-3aea-1069-a2d8-08002b30309d": "My Computer",
	"208d2c60-3aea-1069-a2d7-08002b30309d": "My Network Places",
	"450d8fba-ad25-11d0-98a8-0800361b1103": "My Documents",
	"645ff040-5081-101b-9f08-00aa002f954e": "Recycle Bin",
	"21ec2020-3aea-1069-a2dd-08002b30309d": "Control Panel",
	"26ee0668-a00a-44d7-9371-beb064c98683": "Control Panel (category view)",
	"59031a47-3f72-44a7-89c5-5595fe6b30ee": "Users Files",
	"871c5380-42a0-1069-a2ea-08002b30309d": "Internet Explorer",
	"031e4825-7b94-4dc3-b131-e946b44c8dd5": "Libraries",
	"679f85cb-0220-4080-b29b-5540cc05aab6": "Home (Quick access)",
	"f02c1a0d-be21-4350-88b0-7367fc96ef3c": "Network",
	"4234d49b-0245-4df3-b780-3893943456e1": "Applications",
	"2227a280-3aea-1069-a2de-08002b30309d": "Printers",
	"d20beec4-5ca8-4905-ae3b-bf251ea09b53": "Network (Vista)",
}

// moreProperties are property keys winapi's propkey.rs does not list:
// System.SID (propsys's PKEY_SID, as LECmd names it), the owner's SID a
// shortcut made by Explorer records.
var moreProperties = map[string]string{
	"46588ae2-4cbc-4338-bbfc-139326986dce/4": "System.SID",
}

// folderName names a shell folder or known folder GUID, "" when unknown.
func folderName(g string) string {
	if n := shellFolders[g]; n != "" {
		return n
	}
	return knownFolders[g]
}

// blockNames names the ExtraData block signatures ([MS-SHLLINK] 2.5).
var blockNames = map[uint32]string{
	0xa0000001: "environment",
	0xa0000002: "console",
	0xa0000003: "tracker",
	0xa0000004: "console code page",
	0xa0000005: "special folder",
	0xa0000006: "darwin",
	0xa0000007: "icon environment",
	0xa0000008: "shim",
	0xa0000009: "property store",
	0xa000000b: "known folder",
	0xa000000c: "Vista ID list",
}

// shells are the programs a decoy shortcut runs: interpreters and
// signed binaries that run what they are given.
var shells = map[string]bool{
	"cmd.exe": true, "powershell.exe": true, "pwsh.exe": true, "powershell_ise.exe": true, "mshta.exe": true,
	"wscript.exe": true, "cscript.exe": true, "rundll32.exe": true, "regsvr32.exe": true, "conhost.exe": true,
	"forfiles.exe": true, "msiexec.exe": true, "certutil.exe": true, "bitsadmin.exe": true, "cmstp.exe": true,
	"schtasks.exe": true, "wmic.exe": true, "curl.exe": true, "hh.exe": true, "msbuild.exe": true,
	"installutil.exe": true, "odbcconf.exe": true, "pcalua.exe": true, "scriptrunner.exe": true, "ftp.exe": true,
	"finger.exe": true, "explorer.exe": true, "msdt.exe": true, "regasm.exe": true, "regsvcs.exe": true,
	"bash.exe": true, "wsl.exe": true, "python.exe": true, "pythonw.exe": true, "java.exe": true, "javaw.exe": true,
	"node.exe": true, "tar.exe": true, "expand.exe": true, "extrac32.exe": true, "replace.exe": true,
}

// documentExts are the extensions of files a user opens without a
// second thought.
var documentExts = map[string]bool{
	".pdf": true, ".doc": true, ".docx": true, ".docm": true, ".xls": true, ".xlsx": true, ".xlsm": true,
	".ppt": true, ".pptx": true, ".rtf": true, ".txt": true, ".odt": true, ".ods": true, ".hwp": true, ".hwpx": true,
	".jpg": true, ".jpeg": true, ".png": true, ".gif": true, ".bmp": true, ".htm": true, ".html": true,
	".csv": true, ".mp3": true, ".mp4": true, ".avi": true, ".zip": true, ".rar": true, ".7z": true,
}

// base is a Windows path's last element, lowercased.
func base(path string) string {
	path = strings.TrimRight(strings.TrimSpace(strings.Trim(path, `"`)), `\/`)
	if i := strings.LastIndexAny(path, `\/`); i >= 0 {
		path = path[i+1:]
	}
	return strings.ToLower(path)
}

// ext is a path's extension, lowercased, with an icon index (",3") cut.
func ext(path string) string {
	b := base(path)
	if i := strings.LastIndexByte(b, ','); i > 0 {
		b = b[:i]
	}
	if i := strings.LastIndexByte(b, '.'); i >= 0 {
		return b[i:]
	}
	return ""
}

// guid formats 16 bytes in a GUID's mixed-endian layout as YARA-X does
// (Uuid::from_slice_le): lowercase, hyphenated.
func guid(b []byte) string {
	if len(b) < 16 {
		return ""
	}
	return fmt.Sprintf("%08x-%04x-%04x-%02x%02x-%x", le.Uint32(b), le.Uint16(b[4:]), le.Uint16(b[6:]), b[8], b[9], b[10:16])
}
