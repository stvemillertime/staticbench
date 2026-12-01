package dotnet

import (
	"bytes"
	"fmt"
	"strings"
	"unicode/utf8"

	"staticbench/internal/parsers/obj"
)

// This file is the metadata as YARA-X 1.25.0's dotnet module reads it
// (lib/src/modules/dotnet/parser.rs), which is not always as the file is
// laid out. A feature mirrors a dotnet.* path only when this reading holds
// its value; what the file has and YARA-X does not read keeps its
// sb.dotnet.* key, and what YARA-X reads that the file does not say (a
// name out of a table it has misplaced) is mirrored from here, so its
// bytes are known. YARA-X's rules, where they are not the file's:
//
//   - it reads at most 15,000 rows of a table (MAX_ROWS_PER_TABLE) and
//     skips the rest, so the next table is where the file has it and the
//     index widths come from the declared counts (1.23.0 read the next
//     table where row 15,001 is, with widths from the capped counts);
//   - the four bytes of the extra-data flag (heap sizes 0x40) are not
//     skipped;
//   - of two streams with one name it reads the last, and one whose bytes
//     are not all in the file is no stream;
//   - a coded index is two bytes when its largest table has up to
//     2^(16-tag bits) rows (the file's rule is fewer than), and the
//     HasCustomAttribute index does not count DeclSecurity;
//   - a row with a coded index tag no table has, or a Constant of an
//     unknown type, ends the walk: that table and every later one are
//     not read. So does a table that runs past the stream;
//   - the CLR header's size field must be 72 and the version string
//     UTF-8, or the file is not .NET to it at all;
//   - a class is a TypeDef with a name that is not "<Module>"; its
//     methods are MethodDef rows from its list to the list of the next
//     TypeDef that does not start before it (no MethodPtr), and none
//     when that range is not inside the table or its list starts before
//     where an earlier class's methods ended;
//   - a method is listed only when its signature reads to the end: fewer
//     than 1,000 parameters, every type in it known, a generic parameter
//     one its GenericParam rows name, a class one with a name, and no
//     type's text longer than 16 KiB (MAX_TYPE_NAME_LEN). A class whose
//     full name is longer has none;
//   - the text of every signature it reads, and 64 bytes for each
//     parameter, come out of 32 MiB for the file
//     (MAX_METHOD_SIG_BYTES): once that is spent no method is listed.

// yrMaxRows is YARA-X's MAX_ROWS_PER_TABLE.
const yrMaxRows = 15000

// yrMaxDepth, yrMaxParams and yrMaxDims are its MAX_RECURSION, MAX_PARAMS
// and MAX_ARRAY_DIMENSION; yrMaxTypeName, yrMaxSigBytes and
// yrParamOverhead its MAX_TYPE_NAME_LEN, MAX_METHOD_SIG_BYTES and
// PARAM_OVERHEAD_BYTES.
const (
	yrMaxDepth      = 16
	yrMaxParams     = 1000
	yrMaxDims       = 50
	yrMaxTypeName   = 16 << 10
	yrMaxSigBytes   = 32 << 20
	yrParamOverhead = 64
)

// yrSigBudget bounds the types read for one method's signature, and
// yrWorkBudget those of one file. They are this reader's own: YARA-X's
// bounds are on the text it writes, which lets a made-up file ask for
// some hundred million types. Past either, no later method is mirrored
// (yrReader.gaveUp), so the mirror lists fewer methods than YARA-X and
// never one it does not.
const (
	yrSigBudget  = 1 << 14
	yrWorkBudget = 1 << 22
)

// cHasCustomAttributeYR is YARA-X's HAS_CUSTOM_ATTRIBUTE: no table at tag
// 8, where the file's rule has DeclSecurity.
var cHasCustomAttributeYR = []int{TMethodDef, TField, TTypeRef, TTypeDef, TParam, TInterfaceImpl, TMemberRef, TModule, -1, TProperty, TEvent, TStandAloneSig, TModuleRef, TTypeSpec, TAssembly, TAssemblyRef, TFile, TExportedType, TManifestResource, TGenericParam, TGenericParamConstraint, TMethodSpec}

func tagBits(n int) int {
	bits := 0
	for 1<<bits < n {
		bits++
	}
	return bits
}

// yrType reports whether b is an element type YARA-X knows (its Type
// enum).
func yrType(b byte) bool {
	switch {
	case b <= 0x16, b == 0x18, b == 0x19, b >= 0x1b && b <= 0x21, b == 0x40, b == 0x41, b == 0x45:
		return true
	}
	return false
}

// YARAX is the metadata as YARA-X reads it: m itself when that is how the
// file is laid out, else a second layout over the same bytes, and in a
// few words why it is another.
func (m *Metadata) YARAX() (v *Metadata, why string) {
	v = &Metadata{}
	*v = *m
	v.Problems = nil
	v.Tables, v.Strings, v.US, v.GUID, v.Blob = m.yr.tables, m.yr.strings, m.yr.us, m.yr.guid, m.yr.blob
	v.Declared, v.Rows = [64]uint32{}, [64]uint32{}
	v.rowSize, v.tableAt = [numTables]int{}, [numTables]int{}
	for i := range numTables {
		v.colAt[i], v.colW[i] = make([]int, len(schema[i])), make([]int, len(schema[i]))
	}
	if m.clrCb != 72 || !utf8.ValidString(m.Version) {
		// parse_cli_header and parse_metadata_root: not .NET to YARA-X.
		v.yrNone = true
		v.Tables, v.Strings, v.US, v.GUID, v.Blob = Heap{}, Heap{}, Heap{}, Heap{}, Heap{}
		v.layoutYARAX()
		return v, "its module does not take the file for .NET (a CLR header that is not 72 bytes, or a version string that is not UTF-8)"
	}
	stop := v.layoutYARAX()

	same := v.Rows == m.Rows && v.rowSize == m.rowSize
	for _, h := range [][2]Heap{{v.Tables, m.Tables}, {v.Strings, m.Strings}, {v.US, m.US}, {v.GUID, m.GUID}, {v.Blob, m.Blob}} {
		same = same && h[0].Off == h[1].Off && len(h[0].B) == len(h[1].B)
	}
	for i := range numTables {
		same = same && (v.Rows[i] == 0 || v.tableAt[i] == m.tableAt[i])
	}
	if same {
		return m, ""
	}
	var reasons []string
	if m.yr.dup {
		reasons = append(reasons, "it reads the last of two streams with one name")
	}
	if m.extraData {
		reasons = append(reasons, "it does not skip the extra data after the row counts")
	}
	for i := range numTables {
		if m.Declared[i] > yrMaxRows {
			reasons = append(reasons, fmt.Sprintf("it reads %d of %s's %d rows", yrMaxRows, TableNames[i], m.Declared[i]))
			break
		}
	}
	if stop != "" && len(reasons) == 0 {
		reasons = append(reasons, stop)
	}
	if len(reasons) == 0 {
		reasons = append(reasons, "its index widths are not the file's")
	}
	return v, strings.Join(reasons, "; ")
}

// layoutYARAX is YARA-X's parse_tilde_stream: the counts, the widths and
// each table's place, up to the table the walk ends at. It says why the
// walk ended early ("" when it did not).
func (v *Metadata) layoutYARAX() (stop string) {
	t := v.Tables.B
	if len(t) < 24 {
		return "it finds no tables stream"
	}
	heaps := t[6]
	v.strW, v.guidW, v.blobW = 2, 2, 2
	if heaps&1 != 0 {
		v.strW = 4
	}
	if heaps&2 != 0 {
		v.guidW = 4
	}
	if heaps&4 != 0 {
		v.blobW = 4
	}
	valid := le.Uint64(t[8:])
	p := 24
	var rows [64]uint32
	for i := range 64 {
		if valid>>i&1 == 0 {
			continue
		}
		if p+4 > len(t) {
			return "the row counts run past the stream"
		}
		rows[i] = le.Uint32(t[p:])
		p += 4
	}
	v.Declared = rows
	for i := range numTables {
		w := 0
		for c, col := range schema[i] {
			v.colAt[i][c] = w
			n := v.widthYARAX(col)
			v.colW[i][c] = n
			w += n
		}
		v.rowSize[i] = w
	}
	for i := range numTables {
		// parse_table: the first yrMaxRows rows are read, the rest skipped.
		n := int64(rows[i]) * int64(v.rowSize[i])
		if n > int64(len(t)-p) {
			return fmt.Sprintf("%s runs past the stream as it reads it", TableNames[i])
		}
		v.tableAt[i] = p
		v.Rows[i] = min(rows[i], yrMaxRows)
		if !v.rowsYARAX(i) {
			v.Rows[i] = 0
			return fmt.Sprintf("a %s row it cannot read ends its walk of the tables", TableNames[i])
		}
		p += int(n)
	}
	return ""
}

// widthYARAX is a column's width by YARA-X's rules. v.Declared holds the
// counts the stream declares.
func (v *Metadata) widthYARAX(c column) int {
	switch {
	case c.fixed != 0:
		return c.fixed
	case c.heap == 's':
		return v.strW
	case c.heap == 'g':
		return v.guidW
	case c.heap == 'b':
		return v.blobW
	case c.coded != nil:
		ts := c.coded
		if &ts[0] == &cHasCustomAttribute[0] {
			ts = cHasCustomAttributeYR
		}
		var most uint32
		for _, t := range ts {
			if t >= 0 {
				most = max(most, v.Declared[t])
			}
		}
		if most <= 1<<(16-tagBits(len(ts))) {
			return 2
		}
		return 4
	}
	if v.Declared[c.table] > 65535 {
		return 4
	}
	return 2
}

// rowsYARAX reports whether YARA-X reads every row of table t: no coded
// index with a tag past its tables, no Constant of an unknown type.
func (v *Metadata) rowsYARAX(t int) bool {
	var check []int
	for c, col := range schema[t] {
		if col.coded != nil && len(col.coded) != 1<<tagBits(len(col.coded)) {
			check = append(check, c)
		}
	}
	if len(check) == 0 && t != TConstant {
		return true
	}
	for i := uint32(1); i <= v.Rows[t]; i++ {
		r, _ := v.Row(t, i)
		if r == nil {
			return false
		}
		if t == TConstant && !yrType(r[0]) {
			return false
		}
		for _, c := range check {
			n := len(schema[t][c].coded)
			if int(v.col(t, r, c)&(1<<tagBits(n)-1)) >= n {
				return false
			}
		}
	}
	return true
}

// strYARAX is YARA-X's get_string: the #Strings entry at i, which must
// end in a NUL inside the stream and be UTF-8. some is false when it
// reads none. A name longer than MaxName is one (some is true), but is
// not kept: its Name has no text and is not OK.
func (v *Metadata) strYARAX(i uint32) (n Name, some bool) {
	if uint64(i) >= uint64(len(v.Strings.B)) {
		return Name{Off: -1}, false
	}
	b := v.Strings.B[i:]
	end := bytes.IndexByte(b, 0)
	if end < 0 || !utf8.Valid(b[:end]) {
		return Name{Off: -1}, false
	}
	n = Name{Off: v.Strings.Off + int64(i), Len: int64(end)}
	if end <= MaxName {
		n.S, n.OK = string(b[:end]), true
	}
	return n, true
}

// YRClass is one of YARA-X's dotnet.classes.
type YRClass struct {
	Row       uint32 // its TypeDef row in the reading
	Name      Name
	Namespace Name
	// FullName is its dotnet.classes.fullname ("" when YARA-X gives it
	// none, or one too long to keep).
	FullName string
	Methods  []YRMethod
}

// YRMethod is one of a class's dotnet.classes.methods.
type YRMethod struct {
	Row  uint32 // its MethodDef row in the reading
	Name Name
}

// YRFacts is what YARA-X's dotnet module reports of the paths the parser
// mirrors, each with the bytes YARA-X read it from.
type YRFacts struct {
	Module     Name // OK when there is a name
	HasAsm     bool
	AsmRow     obj.Range
	AsmName    Name
	Culture    Name
	Version    [4]uint16
	Refs       []AssemblyRef
	ModuleRefs []Name
	Resources  []Name
	Classes    []YRClass
	GUIDs      []obj.Range
}

// yrReader reads the rows of a YARA-X layout.
type yrReader struct {
	v        *Metadata
	names    []Name // each TypeDef's name; hasName where YARA-X has one
	hasName  []bool
	ns       []Name
	flags    []uint32
	encl     map[uint32]uint32 // nested TypeDef -> enclosing, 0-based
	full     []string          // each TypeDef's full name
	fullLen  []int             // its length in bytes, as YARA-X writes it
	fullOK   []bool            // YARA-X has one (when there is room for it)
	fullLong []bool            // ... but it holds a name too long to keep
	classGP  map[uint32][]int  // the lengths of the generic parameters' names, by TypeDef (0-based)
	methodGP map[uint32][]int
	sigBytes int  // what is left of yrMaxSigBytes
	work     int  // types read so far, against yrWorkBudget
	gaveUp   bool // a budget of this reader's own ran out: no later method is mirrored
}

// plainLen is the length of YARA-X's plain_name of the #Strings entry n:
// the name up to its last backtick. It is read from the stream, since a
// name too long to keep has no text.
func (v *Metadata) plainLen(n Name) int {
	rel := n.Off - v.Strings.Off
	if rel < 0 || n.Len < 0 || rel+n.Len > int64(len(v.Strings.B)) {
		return 0
	}
	b := v.Strings.B[rel : rel+n.Len]
	if i := bytes.LastIndexByte(b, '`'); i >= 0 {
		return i
	}
	return len(b)
}

// index0 is YARA-X's 0-based index of a 1-based one (0 stays 0).
func index0(i uint32) uint32 {
	if i == 0 {
		return 0
	}
	return i - 1
}

// YARAXFacts reads v, a layout YARAX gave, as YARA-X's module does.
func YARAXFacts(v *Metadata) *YRFacts {
	y := &YRFacts{}
	if r, _ := v.Row(TModule, 1); r != nil {
		if n, some := v.strYARAX(v.col(TModule, r, 1)); some {
			y.Module = n
		}
	}
	if r, off := v.Row(TAssembly, 1); r != nil {
		y.HasAsm = true
		y.AsmRow = obj.Range{Offset: off, Length: int64(len(r))}
		for i := range 4 {
			y.Version[i] = uint16(v.col(TAssembly, r, 1+i)) //nolint:gosec // a u16 column
		}
		y.AsmName, _ = v.strYARAX(v.col(TAssembly, r, 7))
		y.Culture, _ = v.strYARAX(v.col(TAssembly, r, 8))
	}
	for i := uint32(1); i <= v.Rows[TAssemblyRef]; i++ {
		r, off := v.Row(TAssemblyRef, i)
		ar := AssemblyRef{At: obj.Range{Offset: off, Length: int64(len(r))}}
		ar.Name, _ = v.strYARAX(v.col(TAssemblyRef, r, 6))
		if b, boff, ok := v.BlobAt(v.col(TAssemblyRef, r, 5)); ok && len(b) > 0 {
			ar.Token, ar.TokenAt = b, obj.Range{Offset: boff, Length: int64(len(b))}
		}
		y.Refs = append(y.Refs, ar)
	}
	for i := uint32(1); i <= v.Rows[TModuleRef]; i++ {
		if n, some := v.strYARAX(v.Col(TModuleRef, i, 0)); some {
			y.ModuleRefs = append(y.ModuleRefs, n)
		}
	}
	for i := uint32(1); i <= v.Rows[TManifestResource]; i++ {
		if n, some := v.strYARAX(v.Col(TManifestResource, i, 2)); some {
			y.Resources = append(y.Resources, n)
		}
	}
	for i := range min(len(v.GUID.B)/16, 16) {
		y.GUIDs = append(y.GUIDs, obj.Range{Offset: v.GUID.Off + int64(16*i), Length: 16})
	}
	(&yrReader{v: v, sigBytes: yrMaxSigBytes}).classes(y)
	return y
}

// classes is YARA-X's parse_user_types.
func (rd *yrReader) classes(y *YRFacts) {
	v := rd.v
	nt, nm := v.Rows[TTypeDef], v.Rows[TMethodDef]
	if nt == 0 {
		return
	}
	rd.names, rd.hasName, rd.ns = make([]Name, nt), make([]bool, nt), make([]Name, nt)
	rd.flags = make([]uint32, nt)
	lists := make([]uint32, nt)
	for i := range nt {
		r, _ := v.Row(TTypeDef, i+1)
		rd.flags[i] = v.col(TTypeDef, r, 0)
		if n, some := v.strYARAX(v.col(TTypeDef, r, 1)); some && n.Len > 0 {
			rd.names[i], rd.hasName[i] = n, true
		}
		if n, some := v.strYARAX(v.col(TTypeDef, r, 2)); some && n.Len > 0 {
			rd.ns[i] = n
		} else {
			rd.ns[i] = Name{Off: -1}
		}
		lists[i] = index0(v.col(TTypeDef, r, 5))
	}
	rd.encl = map[uint32]uint32{}
	for i := uint32(1); i <= v.Rows[TNestedClass]; i++ {
		nested, enc := index0(v.Col(TNestedClass, i, 0)), index0(v.Col(TNestedClass, i, 1))
		if _, seen := rd.encl[nested]; !seen && nested != enc {
			rd.encl[nested] = enc
		}
	}
	rd.classGP, rd.methodGP = map[uint32][]int{}, map[uint32][]int{}
	for i := uint32(1); i <= v.Rows[TGenericParam]; i++ {
		r, _ := v.Row(TGenericParam, i)
		n, some := v.strYARAX(v.col(TGenericParam, r, 3))
		if !some {
			continue
		}
		owner := v.col(TGenericParam, r, 2)
		if owner&1 == 0 {
			rd.classGP[index0(owner>>1)] = append(rd.classGP[index0(owner>>1)], int(n.Len))
		} else {
			rd.methodGP[index0(owner>>1)] = append(rd.methodGP[index0(owner>>1)], int(n.Len))
		}
	}
	rd.full, rd.fullLen = make([]string, nt), make([]int, nt)
	rd.fullOK, rd.fullLong = make([]bool, nt), make([]bool, nt)
	for i := range nt {
		rd.full[i], rd.fullLen[i], rd.fullOK[i], rd.fullLong[i] = rd.fullName(i)
	}
	// iter_user_types: a class's methods run from its list to the list of
	// the next TypeDef that does not start before it. A list that starts
	// before where an earlier class's methods ended has none, so no
	// MethodDef row is read for two classes.
	var highest uint32
	last := false // the methods to the end of the table are taken
	for i := range nt {
		if !rd.hasName[i] || rd.names[i].S == "<Module>" {
			continue
		}
		c := YRClass{Row: i + 1, Name: rd.names[i], Namespace: rd.ns[i]}
		if rd.fullOK[i] && !rd.fullLong[i] && rd.fullLen[i] <= yrMaxTypeName {
			c.FullName = rd.full[i]
		}
		if from := lists[i]; !last && from >= highest {
			to := nm
			last = true
			for j := i + 1; j < nt; j++ {
				if lists[j] >= from {
					to, highest, last = lists[j], lists[j], false
					break
				}
			}
			if from <= nm && to <= nm {
				for k := from; k < to; k++ {
					if n, ok := rd.method(k, rd.classGP[i]); ok {
						c.Methods = append(c.Methods, YRMethod{Row: k + 1, Name: n})
					}
				}
			}
		}
		y.Classes = append(y.Classes, c)
	}
}

// fullName is YARA-X's write_type_full_name of TypeDef i (0-based): the
// name and n, its length in bytes (known when long says the text is not
// kept). YARA-X writes it only where it fits in what is left of
// yrMaxTypeName, which is the caller's to check.
func (rd *yrReader) fullName(i uint32) (full string, n int, ok, long bool) {
	var parts []string
	count := 0 // parts and the namespaces past the sixteenth, which it drops
	add := func(nm Name, s string, size int) {
		if count < yrMaxDepth {
			long = long || !nm.OK
			parts = append(parts, s)
			n += size
		}
		count++
	}
	for {
		if int(i) >= len(rd.names) || count >= yrMaxDepth || !rd.hasName[i] {
			return "", 0, false, false
		}
		add(rd.names[i], plain(rd.names[i].S), rd.v.plainLen(rd.names[i]))
		if rd.ns[i].Off >= 0 {
			add(rd.ns[i], rd.ns[i].S, int(rd.ns[i].Len))
		}
		if rd.flags[i]&7 < 2 {
			break
		}
		enc, nested := rd.encl[i]
		if !nested {
			break
		}
		i = enc
	}
	for a, b := 0, len(parts)-1; a < b; a, b = a+1, b-1 {
		parts[a], parts[b] = parts[b], parts[a]
	}
	return strings.Join(parts, "."), n + len(parts) - 1, true, long
}

// method is YARA-X's convert_method_def of MethodDef k (0-based) in a
// class whose generic parameters' names have the lengths classGP: its
// name, when YARA-X lists it. The text of each type it reads comes out of
// rd.sigBytes, whether the type read to its end or not.
func (rd *yrReader) method(k uint32, classGP []int) (Name, bool) {
	v := rd.v
	if rd.gaveUp || rd.sigBytes == 0 {
		return Name{}, false
	}
	r, _ := v.Row(TMethodDef, k+1)
	if r == nil {
		return Name{}, false
	}
	name, some := v.strYARAX(v.col(TMethodDef, r, 3))
	if !some {
		return Name{}, false
	}
	sig, _, ok := v.BlobAt(v.col(TMethodDef, r, 4))
	if !ok || len(sig) == 0 {
		return Name{}, false
	}
	p := uint64(1)
	if sig[0]&0x10 != 0 {
		_, n, ok := CompressedUint(sig, p)
		if !ok {
			return Name{}, false
		}
		p += n
	}
	params, n, ok := CompressedUint(sig, p)
	if !ok || params >= yrMaxParams {
		return Name{}, false
	}
	s := &yrSig{rd: rd, classGP: classGP, methodGP: rd.methodGP[k], budget: yrSigBudget}
	rest, ok := s.typ(sig[p+n:]) // the return type
	if !rd.spend(s.out) || !ok {
		return Name{}, false
	}
	for range params {
		if rd.sigBytes == 0 {
			return Name{}, false
		}
		s.out = 0
		rest, ok = s.typ(rest)
		if !rd.spend(yrParamOverhead+s.out) || !ok {
			return Name{}, false
		}
	}
	return name, !rd.gaveUp
}

// spend takes n bytes out of rd.sigBytes and reports whether it had them.
func (rd *yrReader) spend(n int) bool {
	had := n <= rd.sigBytes
	rd.sigBytes = max(rd.sigBytes-n, 0)
	return had && !rd.gaveUp
}

// yrSig reads one signature's types as YARA-X's parse_type_spec does,
// for whether it reads them and how long their text is, not for the text.
type yrSig struct {
	rd                *yrReader
	classGP, methodGP []int
	depth             int
	budget            int
	out               int // the bytes YARA-X has written of the type's text
}

// push is YARA-X's BoundedString.push_str of n bytes: all of them, or
// none when they do not fit.
func (s *yrSig) push(n int) bool {
	if s.out+n > yrMaxTypeName {
		return false
	}
	s.out += n
	return true
}

// pushInt is push of x in decimal. Rust writes the sign and the digits
// one after the other.
func (s *yrSig) pushInt(x int32) bool {
	v := int64(x)
	if v < 0 {
		if !s.push(1) {
			return false
		}
		v = -v
	}
	n := 1
	for ; v >= 10; v /= 10 {
		n++
	}
	return s.push(n)
}

// sint is YARA-X's var_sint: a compressed signed integer, as a lower
// bound is written.
func (s *yrSig) sint(b []byte) (int32, []byte, bool) {
	v, n, ok := CompressedUint(b, 0)
	if !ok {
		return 0, nil, false
	}
	x := int32(v >> 1) //nolint:gosec // at most 29 bits
	if v&1 != 0 {
		switch n {
		case 1:
			x -= 0x40
		case 2:
			x -= 0x2000
		default:
			x -= 0x10000000
		}
	}
	return x, b[n:], true
}

// yrPrimitive is the length of the word YARA-X writes for an element
// type that is one: void, bool, char, sbyte, byte, short, ushort, int,
// uint, long, ulong, float, double, string, TypedReference, IntPtr,
// UintPtr, object.
var yrPrimitive = [0x21]int{
	0x01: 4, 0x02: 4, 0x03: 4, 0x04: 5, 0x05: 4, 0x06: 5, 0x07: 6, 0x08: 3, 0x09: 4,
	0x0a: 4, 0x0b: 5, 0x0c: 5, 0x0d: 6, 0x0e: 6, 0x16: 14, 0x18: 6, 0x19: 7, 0x1c: 6,
}

func (s *yrSig) uint(b []byte) (uint32, []byte, bool) {
	v, n, ok := CompressedUint(b, 0)
	if !ok {
		return 0, nil, false
	}
	return v, b[n:], true
}

// typ reads one type at the start of b and returns what follows it.
func (s *yrSig) typ(b []byte) ([]byte, bool) {
	if s.rd.gaveUp || s.depth == yrMaxDepth || s.out >= yrMaxTypeName || len(b) == 0 || !yrType(b[0]) {
		return nil, false
	}
	if s.budget--; s.budget < 0 {
		s.rd.gaveUp = true
		return nil, false
	}
	if s.rd.work++; s.rd.work > yrWorkBudget {
		s.rd.gaveUp = true
		return nil, false
	}
	t, b := b[0], b[1:]
	s.depth++
	var ok bool
	switch t {
	case 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x16, 0x18, 0x19, 0x1c:
		// void, the primitives, string, TypedReference, IntPtr, UIntPtr, object
		ok = s.push(yrPrimitive[t])
	case 0x0f: // Ptr: "Ptr<" T ">"
		if ok = s.push(4); ok {
			if b, ok = s.typ(b); ok {
				ok = s.push(1)
			}
		}
	case 0x10: // ByRef: "ref " T
		if ok = s.push(4); ok {
			b, ok = s.typ(b)
		}
	case 0x1d: // SzArray: T "[]"
		if b, ok = s.typ(b); ok {
			ok = s.push(2)
		}
	case 0x11, 0x12: // ValueType, Class
		var c uint32
		if c, b, ok = s.uint(b); ok {
			ok = s.named(c)
		}
	case 0x13, 0x1e: // Var, MVar: the generic parameter's name
		var i uint32
		if i, b, ok = s.uint(b); ok {
			gp := s.classGP
			if t == 0x1e {
				gp = s.methodGP
			}
			ok = int64(i) < int64(len(gp)) && s.push(gp[i])
		}
	case 0x14: // Array: the type, the rank, the sizes, the lower bounds
		if b, ok = s.typ(b); !ok {
			break
		}
		var rank, n uint32
		if rank, b, ok = s.uint(b); !ok || rank > yrMaxDims {
			return nil, false
		}
		if n, b, ok = s.uint(b); !ok || n > yrMaxDims {
			return nil, false
		}
		sizes := make([]int32, n)
		for i := range sizes {
			var u uint32
			if u, b, ok = s.uint(b); !ok {
				return nil, false
			}
			sizes[i] = int32(u) //nolint:gosec // at most 29 bits
		}
		if n, b, ok = s.uint(b); !ok || n > yrMaxDims {
			return nil, false
		}
		lows := make([]int32, n)
		for i := range lows {
			if lows[i], b, ok = s.sint(b); !ok {
				return nil, false
			}
		}
		ok = s.arrayText(int(rank), sizes, lows)
	case 0x15: // GenericInst: T "<" T "," T ... ">"
		if b, ok = s.typ(b); !ok {
			break
		}
		var n uint32
		if n, b, ok = s.uint(b); !ok || n >= yrMaxParams {
			return nil, false
		}
		ok = s.push(1)
		for i := uint32(1); ok && i <= n; i++ {
			if b, ok = s.typ(b); ok && i < n {
				ok = s.push(1)
			}
		}
		ok = ok && s.push(1)
	case 0x1b: // FnPtr: flags, the count; "FnPtr<" T "(" T ", " T ... ")>"
		if len(b) == 0 {
			return nil, false
		}
		var n uint32
		if n, b, ok = s.uint(b[1:]); !ok || n >= yrMaxParams {
			return nil, false
		}
		if ok = s.push(6); ok {
			if b, ok = s.typ(b); ok {
				ok = s.push(1)
			}
		}
		for i := uint32(1); ok && i <= n; i++ {
			if b, ok = s.typ(b); ok && i < n {
				ok = s.push(2)
			}
		}
		ok = ok && s.push(2)
	case 0x1f, 0x20: // CModReqd, CModOpt
		if _, b, ok = s.uint(b); ok {
			b, ok = s.typ(b)
		}
	default: // End, Internal, Modifier, Sentinel, Pinned
		ok = false
	}
	if !ok {
		return nil, false
	}
	s.depth--
	return b, true
}

// arrayText is the text YARA-X writes after an array's type: "[", for
// each dimension its size, its bounds or nothing, commas between, "]".
func (s *yrSig) arrayText(rank int, sizes, lows []int32) bool {
	if !s.push(1) {
		return false
	}
	for i := range rank {
		ok := true
		switch hasLow, hasSize := i < len(lows), i < len(sizes); {
		case hasSize && (!hasLow || lows[i] == 0): // "3"
			ok = s.pushInt(sizes[i])
		case hasLow && hasSize: // "1...3", or nothing for a size under one
			if sizes[i] >= 1 {
				ok = s.pushInt(lows[i]) && s.push(3) && s.pushInt(lows[i]+sizes[i]-1)
			}
		case hasLow: // "1..."
			ok = s.pushInt(lows[i]) && s.push(3)
		}
		if ok && i+1 != rank {
			ok = s.push(1)
		}
		if !ok {
			return false
		}
	}
	return s.push(1)
}

// named reports whether YARA-X writes a name for the TypeDefOrRef c
// (write_type_def_or_ref_fullname), and counts its text.
func (s *yrSig) named(c uint32) bool {
	v := s.rd.v
	i := index0(c >> 2)
	switch c & 3 {
	case 0: // TypeDef
		return int(i) < len(s.rd.fullOK) && s.rd.fullOK[i] && s.push(s.rd.fullLen[i])
	case 1: // TypeRef: its name, after its namespace and a dot when it has one
		r, _ := v.Row(TTypeRef, i+1)
		if r == nil {
			return false
		}
		name, some := v.strYARAX(v.col(TTypeRef, r, 1))
		if !some {
			return false
		}
		n := v.plainLen(name)
		if ns, some := v.strYARAX(v.col(TTypeRef, r, 2)); some {
			n += int(ns.Len) + 1
		}
		return s.push(n)
	case 2: // TypeSpec
		r, _ := v.Row(TTypeSpec, i+1)
		if r == nil {
			return false
		}
		sig, _, ok := v.BlobAt(v.col(TTypeSpec, r, 0))
		if !ok {
			return false
		}
		_, ok = s.typ(sig)
		return ok
	}
	return false
}

// TypelibYARAX is YARA-X's dotnet.typelib of the reading v
// (parse_typelib) and where its text is in #Blob: the value of the first
// custom attribute of the assembly whose constructor is a MemberRef of a
// TypeRef named GuidAttribute, whatever that value is. The parser's own
// (Typelib) wants a GUID, and knows a GuidAttribute of this module too.
func (v *Metadata) TypelibYARAX() (string, int64, bool) {
	for i := uint32(1); i <= v.Rows[TCustomAttribute]; i++ {
		r, _ := v.Row(TCustomAttribute, i)
		parent, typ := v.col(TCustomAttribute, r, 0), v.col(TCustomAttribute, r, 1)
		if cHasCustomAttributeYR[parent&31] != TAssembly || typ&7 != 3 { // a MemberRef
			continue
		}
		class := v.Col(TMemberRef, index0(typ>>3)+1, 0)
		if mr, _ := v.Row(TMemberRef, index0(typ>>3)+1); mr == nil || class&7 != 1 { // of a TypeRef
			continue
		}
		tr, _ := v.Row(TTypeRef, index0(class>>3)+1)
		if tr == nil {
			continue
		}
		if n, some := v.strYARAX(v.col(TTypeRef, tr, 1)); !some || n.S != "GuidAttribute" {
			continue
		}
		b, off, ok := v.BlobAt(v.col(TCustomAttribute, r, 2))
		if !ok || len(b) < 3 || 3+int(b[2]) > len(b) || !utf8.Valid(b[3:3+int(b[2])]) {
			return "", 0, false
		}
		return string(b[3 : 3+int(b[2])]), off + 3, true
	}
	return "", 0, false
}
