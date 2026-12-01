package hood

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
)

// Verdict is a string's goodware chaff verdict, as Rank reads it.
type Verdict uint8

const (
	Unscored Verdict = iota // no verdict: no chaff build, not scored yet, or no string evidence
	Unseen                  // the chaff filter has not seen it in goodware (kept)
	Chaff                   // goodware has it (exact hit or n-gram covered)
)

// Hit is a YARA-X or capa match, located by VA.
type Hit struct {
	Key  string // yara:<set>/<rule>, capa:<name> or region:const:<sha256>
	Name string // the rule's name, or the constant's ("AES S-box")
	Capa bool
	// Const marks a crypto or hashing constant:
	// an immediate in the function's code, or a table it references.
	Const bool
	VA    uint64
}

// Inputs is what Rank reads besides the neighborhoods.
type Inputs struct {
	// Verdict is a string object's chaff verdict; nil: every string is
	// Unscored.
	Verdict func(o *Obj) Verdict
	// Hits are the sample's YARA-X and capa matches. A hit in a
	// function's code belongs to it; a hit on data (a YARA-X string in
	// .rdata) belongs to every function that references the object
	// holding it.
	Hits []Hit
}

// Weights of the neighborhood score. A string goodware has not seen weighs most;
// one with no verdict yet (or without a chaff build) a little; chaff
// nothing. Strings count up to MaxScoredStrings, other imports up to
// MaxScoredImports, so a function that loads a long table of strings or
// calls every import does not bury the rest.
const (
	WUnseen          = 3.0
	WUnscored        = 1.0
	WAPI             = 4.0 // an import of interest
	WImport          = 0.5 // any other import
	WCapa            = 5.0 // a capa rule matching in or on the function
	WYara            = 3.0 // a YARA-X rule
	WConst           = 3.0 // a crypto or hashing constant
	WTable           = 1.0 // a data table it references
	MaxScoredStrings = 12
	MaxScoredImports = 4
)

// Score is one ranked neighborhood.
type Score struct {
	Hood  int // index into Set.Hoods
	Score float64
	// Strings by verdict (direct or through a table).
	Unseen, Chaff, Unscored int
	// APIs are its imports of interest ("VirtualAllocEx"), with their
	// categories in Cats ("inject", "net").
	APIs []string
	Cats []string
	// Capa and Yara are the rules hitting it, by name; Consts the crypto
	// and hashing constants it uses.
	Capa, Yara, Consts []string
}

// Why is the score's reasons, for the list: "3 rare str · inject:
// VirtualAllocEx, WriteProcessMemory · capa 2 · yara 1".
func (r Score) Why() string {
	var parts []string
	if r.Unseen > 0 {
		parts = append(parts, fmt.Sprintf("%d rare str", r.Unseen))
	}
	if r.Unscored > 0 {
		parts = append(parts, fmt.Sprintf("%d str", r.Unscored))
	}
	if len(r.APIs) > 0 {
		parts = append(parts, strings.Join(r.APIs, ", "))
	}
	if len(r.Capa) > 0 {
		parts = append(parts, "capa: "+strings.Join(r.Capa, ", "))
	}
	if len(r.Yara) > 0 {
		parts = append(parts, "yara: "+strings.Join(r.Yara, ", "))
	}
	if len(r.Consts) > 0 {
		parts = append(parts, "crypto: "+strings.Join(r.Consts, ", "))
	}
	return strings.Join(parts, " · ")
}

// Rank scores every neighborhood and returns those with a
// positive score, best first (ties by address). Thunks are left out.
func (s *Set) Rank(in Inputs) []Score {
	if s == nil {
		return nil
	}
	verdicts := make([]Verdict, len(s.Objs))
	scored := make([]bool, len(s.Objs))
	verdict := func(o int32) Verdict {
		if !scored[o] {
			scored[o] = true
			if in.Verdict != nil {
				verdicts[o] = in.Verdict(&s.Objs[o])
			}
		}
		return verdicts[o]
	}
	// Hits by hood.
	type hits struct{ capa, yara, consts []string }
	var byHood []hits
	add := func(h int, ht Hit) {
		if byHood == nil {
			byHood = make([]hits, len(s.Hoods))
		}
		l := &byHood[h].yara
		switch {
		case ht.Capa:
			l = &byHood[h].capa
		case ht.Const:
			l = &byHood[h].consts
		}
		if !slices.Contains(*l, ht.Name) {
			*l = append(*l, ht.Name)
		}
	}
	hitOf := func(i int) *hits {
		if byHood == nil || (byHood[i].capa == nil && byHood[i].yara == nil && byHood[i].consts == nil) {
			return nil
		}
		return &byHood[i]
	}
	for _, ht := range in.Hits {
		if h, ok := s.Containing(ht.VA); ok {
			add(h, ht)
			continue
		}
		if o, ok := s.ObjContaining(ht.VA); ok {
			for _, h := range s.byObj[o] {
				add(int(h), ht)
			}
		}
	}
	out := make([]Score, 0, len(s.Hoods)/4)
	for i := range s.Hoods {
		h := &s.Hoods[i]
		e := hitOf(i)
		if h.Thunk || (len(h.Members) == 0 && e == nil) {
			continue
		}
		r := Score{Hood: i}
		strs, imps := 0, 0
		for _, u := range h.Members {
			o := &s.Objs[u.Obj]
			switch o.Kind {
			case KString:
				v := verdict(u.Obj)
				switch v {
				case Unseen:
					r.Unseen++
				case Chaff:
					r.Chaff++
				default:
					r.Unscored++
				}
				if strs < MaxScoredStrings {
					switch v {
					case Unseen:
						r.Score += WUnseen
						strs++
					case Unscored:
						r.Score += WUnscored
						strs++
					}
				}
			case KImport:
				if cat, ok := Interesting(o.Name); ok {
					if !slices.Contains(r.APIs, o.Name) {
						r.APIs = append(r.APIs, o.Name)
						r.Score += WAPI
					}
					if !slices.Contains(r.Cats, cat) {
						r.Cats = append(r.Cats, cat)
					}
				} else if imps < MaxScoredImports {
					r.Score += WImport
					imps++
				}
			case KTable:
				r.Score += WTable
			}
		}
		if e != nil {
			r.Capa, r.Yara, r.Consts = e.capa, e.yara, e.consts
			r.Score += WCapa*float64(len(e.capa)) + WYara*float64(len(e.yara)) + WConst*float64(len(e.consts))
		}
		if r.Score > 0 {
			out = append(out, r)
		}
	}
	slices.SortFunc(out, func(a, b Score) int {
		return cmp.Or(cmp.Compare(b.Score, a.Score), cmp.Compare(s.Hoods[a.Hood].Func.Start, s.Hoods[b.Hood].Func.Start))
	})
	return out
}

// interesting are the imports of interest, by category. A name
// matches with or without its A/W suffix.
var interesting = map[string]string{}

func init() {
	for cat, names := range map[string]string{
		"inject": "VirtualAlloc VirtualAllocEx VirtualProtect VirtualProtectEx WriteProcessMemory ReadProcessMemory " +
			"CreateRemoteThread CreateRemoteThreadEx NtCreateThreadEx RtlCreateUserThread QueueUserAPC NtQueueApcThread " +
			"SetThreadContext GetThreadContext Wow64SetThreadContext ResumeThread SuspendThread NtUnmapViewOfSection " +
			"ZwUnmapViewOfSection NtMapViewOfSection MapViewOfFile NtWriteVirtualMemory NtAllocateVirtualMemory " +
			"mprotect ptrace process_vm_writev",
		"exec": "CreateProcess CreateProcessAsUser CreateProcessWithToken WinExec ShellExecute ShellExecuteEx " +
			"system execve execv execvp popen posix_spawn",
		"net": "InternetOpen InternetOpenUrl InternetConnect InternetReadFile InternetWriteFile HttpOpenRequest " +
			"HttpSendRequest HttpAddRequestHeaders URLDownloadToFile URLDownloadToCacheFile WinHttpOpen WinHttpConnect " +
			"WinHttpOpenRequest WinHttpSendRequest WinHttpReadData WSAStartup WSASocket WSAConnect socket connect " +
			"send recv sendto recvfrom gethostbyname getaddrinfo inet_addr DnsQuery_ curl_easy_perform",
		"crypto": "CryptAcquireContext CryptCreateHash CryptHashData CryptDeriveKey CryptEncrypt CryptDecrypt " +
			"CryptGenKey CryptImportKey CryptExportKey CryptStringToBinary CryptBinaryToString CryptProtectData " +
			"CryptUnprotectData BCryptOpenAlgorithmProvider BCryptEncrypt BCryptDecrypt BCryptGenerateSymmetricKey " +
			"EVP_EncryptInit_ex EVP_DecryptInit_ex",
		"persist": "RegSetValue RegSetValueEx RegCreateKey RegCreateKeyEx CreateService StartService " +
			"OpenSCManager ChangeServiceConfig SetWindowsHookEx",
		"anti": "IsDebuggerPresent CheckRemoteDebuggerPresent NtQueryInformationProcess NtSetInformationThread " +
			"OutputDebugString",
		"resolve": "GetProcAddress LoadLibrary LoadLibraryEx LdrLoadDll LdrGetProcedureAddress dlopen dlsym",
		"token":   "AdjustTokenPrivileges OpenProcessToken LookupPrivilegeValue ImpersonateLoggedOnUser DuplicateTokenEx",
		"process": "OpenProcess CreateToolhelp32Snapshot Process32First Process32Next Module32First " +
			"EnumProcesses TerminateProcess",
		"spy": "GetAsyncKeyState GetKeyState GetKeyboardState GetClipboardData BitBlt GetForegroundWindow",
	} {
		for _, n := range strings.Fields(names) {
			interesting[n] = cat
		}
	}
}

// Interesting reports whether name is an import of interest, and its
// category ("inject", "net", "crypto", …).
func Interesting(name string) (string, bool) {
	if c, ok := interesting[name]; ok {
		return c, true
	}
	if n := len(name); n > 1 && (name[n-1] == 'A' || name[n-1] == 'W') {
		if c, ok := interesting[name[:n-1]]; ok {
			return c, true
		}
	}
	if strings.HasPrefix(name, "DnsQuery_") {
		return "net", true
	}
	return "", false
}
