package adapters

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strconv"
	"strings"

	"staticbench/internal/buffer"
	"staticbench/internal/engine"
	"staticbench/internal/engine/yarax"
	"staticbench/internal/engine/yarax/modschema"
	"staticbench/internal/evidence"
	"staticbench/internal/format"
	"staticbench/internal/parsers"
	"staticbench/internal/parsers/obj"
	"staticbench/internal/similarity"
)

// FeaturesConfig is the features adapter's Config(): bump it whenever the
// flattening, the merge rules or the native parsers change what is
// emitted, so cached results are recomputed.
//
// features/4: layout paths dropped.
// features/5: bytes leaves read by their class (modschema.BytesClass):
// UTF-16 names decoded, blobs as lowercase hex. A
// corpus analyze reruns the slot, and its posting diff unposts the old
// raw-byte keys.
// features/6: the native LNK parser's sb.lnk.* features, and spans on
// the lnk.* ones it mirrors.
// features/7: the native .NET parser (internal/parsers/dotnet): sb.dotnet.*
// features, the dotnet.* values it mirrors located at their bytes.
// features/8: every exact value of a timestamp kept on its month key's
// evidence (Meta "times"), which analyze writes to the stamp table; the
// native OLE and LNK parsers' times to the FILETIME's 100 ns.
// features/9: places for the YARA-X values that had none: the PE header's
// and each section header's other fields and the Rich header's tools and
// length (native mirrors), and pe.signatures.* in the certificate table
// (sigplace.go). No key changes: cached results are recomputed for the
// spans.
// features/10: places for pe.version_info, pe.pdb_path, pe.resources.id
// and .length, pe.resource_timestamp and pe.resource_version.* (native
// mirrors). No key changes.
// features/11: places for pe.export_details.ordinal, imports by ordinal
// (pe.import_details.functions.ordinal, and their name and pe.imports
// rows) and pe.delayed_import_details.* (native mirrors). The parser
// names an import by ordinal as YARA-X does (ws2_32.dll, wsock32.dll and
// oleaut32.dll ordinals by their functions), so for a file with one,
// sb.pe.imports=<dll>!ord<N> is no longer a row beside YARA-X's, and
// pe.imphash, which is the parser's, is now the hash YARA-X and pefile
// give: its old key is unposted by the next analyze pass.
// features/12: a .NET value mirrors a dotnet.* path only when YARA-X's
// reading of the metadata holds it (parsers/dotnet/yarax.go), so no
// sb.dotnet.* row says "yara-x differs" for a value YARA-X was never
// going to read: it is the parser's row, with no mirror. What only
// YARA-X reads (names out of a table it misplaces) gets its place. The
// CLR directory is read past a lowered NumberOfRvaAndSizes and metadata
// cut by the end of the file is read as far as it goes, so such files
// gain their sb.dotnet.* keys. A section name with a NUL inside mirrors
// YARA-X's eight bytes; a section with no name mirrors nothing. Keys
// that lose the mark keep their text (feature:sb.dotnet.…); none is
// renamed.
// features/13: the PE resource rows (pe.resources.*, pe.version_info,
// pe.resource_timestamp, pe.resource_version.*) mirror only what YARA-X
// reads where its RVA map puts the resource directory (parsers/pe/
// yarax.go): in a file whose .rsrc does not start on its file alignment
// they are the parser's own rows, unmarked, and a tree YARA-X reads
// elsewhere gets its places. A version block is read where YARA-X reads
// it. The resource walk is YARA-X's (32-bit IDs, a language only at the
// language level, pe.resources.language_string). An import, export, PDB
// path, entry point or overlay row mirrors only what YARA-X reads too.
// A time field's unmirrored sb.* row keeps its month as its key.
const FeaturesConfig = "features/13"

// MaxValuesPerPath caps the distinct values one feature path contributes
// for one buffer (a symbol table, a dex string pool). The cap is reported
// as a partial gap naming the paths.
const MaxValuesPerPath = obj.MaxFeatures

// yaraFormats are the formats YARA-X's feature modules handle (dotnet
// runs inside PE); nativeFormats those the native parsers do: the object
// files, the documents and containers (sb.ole,
// sb.pdf, sb.rtf, sb.zip with sb.jar and sb.apk) and any buffer no
// format claims (sb.raw), and the shell links (sb.lnk,
// beside YARA-X's lnk module). moduleFormats is both.
var (
	yaraFormats   = []string{format.PE, format.ELF, format.MachO, format.MachOFat, format.DEX, format.LNK}
	nativeFormats = []string{format.PE, format.ELF, format.MachO, format.MachOFat, format.OLE, format.PDF, format.RTF, format.Zip, format.LNK, format.Unknown}
	moduleFormats = union(yaraFormats, nativeFormats)
)

// union is a's formats, then b's that a does not have.
func union(a, b []string) []string {
	out := slices.Clone(a)
	for _, f := range b {
		if !slices.Contains(out, f) {
			out = append(out, f)
		}
	}
	return out
}

// Features is the module-features adapter (slot "features"). It flattens
// YARA-X module output into one KindFeature Evidence per distinct
// (path, value) leaf and merges the native parsers' sb.* features into it.
//
// One fact gives one key. A parser feature that mirrors a YARA-X path
// (obj.Feature.Mirror) is keyed by that path, not by its sb.* path: it adds
// its spans (the file locations YARA-X does not report) and Meta["sb"] to
// the YARA-X evidence with the same key. When YARA-X ran the module but
// reports a different value, YARA-X wins and the parser's value keeps its
// sb.* key with Meta["mirror"] and Meta["yara-x"] = "differs", so drift is
// visible without inventing a pe.* fact. When YARA-X produced no output
// for the module (not available, or it rejected the file), mirrored values
// are keyed by the mirror path with Source "sb.<fmt>", so a fact's key does
// not depend on whether yr is installed. Features with no mirror keep
// their sb.* keys. The parsers' regions are emitted too.
//
// Derived paths: pe.imports ("dll!func", "dll!ord<N>") is built from
// pe.import_details, and pe.imphash comes from sb.pe.imphash, since it is
// a YARA-X function rather than module output. macho.file.* (the per-slice
// array of a universal binary) is folded into macho.*, so a slice and the
// same thin binary share keys. pe.version_info (a map) gives one key per
// entry, "pe.version_info=<Name>=<value>"; its duplicate
// pe.version_info_list is dropped. A module whose is_<module> flag is false
// (dotnet on a native PE) contributes nothing.
//
// The similarity hashes (internal/similarity: section sha256 and TLSH,
// authentihash, icon dHash, telfhash, the .NET MVID and typelib GUID,
// the Go build ID and, when FeatureOptions asks, ssdeep) are computed
// here from the buffer and the object-file parse and merged the same
// way, so each is feature Evidence like any parser value.
type Features struct {
	mo  yarax.ModuleOutput // nil: native parsers only
	opt FeatureOptions
}

// FeatureOptions are the features adapter's settings: what config.toml
// says about the optional hashes. The TUI and `corpus analyze` must be
// given the same ones, since Config() carries them.
type FeatureOptions struct {
	Similarity similarity.Options
}

// NewFeatures uses mo for YARA-X module output; nil runs the native
// parsers alone and reports a partial gap. At most one FeatureOptions is
// read.
func NewFeatures(mo yarax.ModuleOutput, opts ...FeatureOptions) *Features {
	f := &Features{mo: mo}
	if len(opts) > 0 {
		f.opt = opts[0]
	}
	return f
}

// Options are the options the adapter runs with.
func (f *Features) Options() FeatureOptions { return f.opt }

// Modules reports whether the adapter reads YARA-X's module outputs
// (false: the native parsers alone).
func (f *Features) Modules() bool { return f.mo != nil }

// Info implements engine.Engine.
func (f *Features) Info() engine.Info {
	if f.mo == nil {
		return engine.Info{Slot: SlotFeatures, Name: "native", Version: yarax.Version, Cover: engine.Coverage{Formats: nativeFormats}}
	}
	return engine.Info{Slot: SlotFeatures, Name: ModuleEngineName, Version: yarax.Version, Cover: engine.Coverage{Formats: moduleFormats}}
}

// ModuleEngineName is the features slot's engine over YARA-X's modules,
// whichever path gives their outputs: the C API fork or yr dump give the
// same Tree (TestCAPIMatchesDump, every gen fixture and malformed
// variant), so they are one engine to the index and the result cache. It
// keeps the name the yr dump adapter had, so an index and a cache made by
// the stock build stay current under the fork's
// ("yarax-capi" would have made every corpus sample's features run look
// stale, 562 k samples on the real home). `staticbench version` says
// which path a binary has.
const ModuleEngineName = "yarax-dump"

// Config implements engine.Engine.
func (f *Features) Config() string {
	if f.opt.Similarity.SSDeep {
		return FeaturesConfig + "+ssdeep"
	}
	return FeaturesConfig
}

// Run implements engine.Engine. A YARA-X failure is reported after the
// native features are emitted, so the run is not cached and reruns on the
// next open.
func (f *Features) Run(ctx context.Context, buf *evidence.Buffer, hints engine.Hints, emit engine.Emit) error {
	var outs []yarax.Output
	var yerr error
	fi := buf.Format
	if fi.Format == "" {
		fi = format.Sniff(buf.Data)
	}
	// No YARA-X module reads a document, an archive or a raw buffer:
	// those are the native parsers' alone, with no dump to wait for.
	if f.mo != nil && slices.Contains(yaraFormats, fi.Format) {
		outs, yerr = f.mo.Outputs(ctx, yarax.Input{Data: buf.Data, Path: hints.Path})
		if yerr != nil && ctx.Err() != nil {
			return ctx.Err()
		}
	}
	file, perr := parsers.Any(buf.Data)
	var fe *buffer.FaultError
	if errors.As(perr, &fe) {
		return perr
	}
	// The similarity hashes read an object file's parse; a document or a
	// raw buffer has only the whole-file ones.
	var objFile *obj.File
	if file != nil && !file.Document() {
		objFile = file
	}
	sim, err := similarity.Features(ctx, buf.Data, objFile, f.opt.Similarity)
	if err != nil {
		return err // cancelled, or a truncated mapping
	}
	res, err := BuildFeatures(buf, outs, file, sim.Features...)
	if err != nil {
		return err
	}
	var gaps []string
	if f.mo == nil {
		gaps = append(gaps, modulesOff)
	}
	if len(res.Capped) > 0 {
		gaps = append(gaps, "capped at "+strconv.Itoa(MaxValuesPerPath)+" values: "+strings.Join(res.Capped, ", "))
	}
	if len(sim.Capped) > 0 {
		gaps = append(gaps, "hashed the first "+strconv.Itoa(similarity.MaxSections)+" sections: "+strings.Join(sim.Capped, ", "))
	}
	if res.Skipped > 0 {
		gaps = append(gaps, strconv.Itoa(res.Skipped)+" values too long for a key: "+strings.Join(res.SkippedPaths, ", "))
	}
	all := slices.Concat(res.Features, res.Regions)
	for len(all) > 0 {
		n := min(len(all), engine.ReplayBatch)
		if err := emit(engine.Batch{Evidence: all[:n]}); err != nil {
			return err
		}
		all = all[n:]
	}
	if len(gaps) > 0 {
		g := evidence.Gap{Engine: SlotFeatures, Reason: evidence.GapPartial, Detail: strings.Join(gaps, "; ")}
		if err := emit(engine.Batch{Gap: &g}); err != nil {
			return err
		}
	}
	if yerr != nil {
		return fmt.Errorf(modulesErrPrefix+"%w", yerr)
	}
	return nil
}

// FeatureResult is what BuildFeatures produces.
type FeatureResult struct {
	Features []evidence.Evidence // KindFeature, in YARA-X then parser order
	Regions  []evidence.Evidence // KindRegion from the parsers
	Capped   []string            // paths cut at MaxValuesPerPath
	Skipped  int                 // values whose key would be invalid (over 4096 bytes)
	// SkippedPaths are the paths of the Skipped values, sorted.
	SkippedPaths []string
}

// BuildFeatures merges module outputs, a parsed file (either may be
// empty or nil) and extra features computed outside the parsers (the
// similarity hashes) into evidence for buf, as Features documents. It is
// pure apart from hashing regions under buffer.Guard.
func BuildFeatures(buf *evidence.Buffer, outs []yarax.Output, file *obj.File, extra ...obj.Feature) (FeatureResult, error) {
	b := &featBuilder{id: buf.ID, data: buf.Data, idx: map[string]int{}, perPath: map[string]int{}, capped: map[string]bool{}, skippedPaths: map[string]bool{}}
	ran := map[string]bool{} // modules with YARA-X output
	for _, o := range outs {
		if v, ok := o.Tree["is_"+o.Module].(bool); ok && !v {
			continue
		}
		ran[o.Module] = true
		b.flatten(o.Module, o.Module, o.Tree)
		if o.Module == "pe" {
			b.peImports(o.Tree)
		}
	}
	var regions []evidence.Evidence
	// native reads a mirrored bytes value's raw bytes from the mapping.
	if err := buffer.Guard(func() {
		if file != nil {
			b.native(file.Features, ran)
		}
		b.native(extra, ran)
		if file != nil && ran["pe"] {
			b.signaturePlaces(file)
		}
	}); err != nil {
		return FeatureResult{}, err
	}
	if file != nil {
		var err error
		if regions, err = file.RegionEvidence(buf.ID, buf.Data); err != nil {
			return FeatureResult{}, err
		}
	}
	res := FeatureResult{Features: b.out, Regions: regions, Skipped: b.skipped,
		Capped: slices.Sorted(maps.Keys(b.capped)), SkippedPaths: slices.Sorted(maps.Keys(b.skippedPaths))}
	return res, nil
}

// layoutPaths are the feature paths that only say where something sits
// in the file or in memory (an import's RVA, a section's file offset, a
// symbol's address) and are not emitted (Nov 21
// 2026). Their values are the linker's layout, not the sample's
// behaviour: what sits there is a key of its own (pe.imports, a section's
// name and size, a symbol's name). On the real index they were 3.2 M of
// 8.0 M feature keys. The Structure view still shows every location,
// from the parse.
var layoutPaths = map[string]bool{
	// PE
	"pe.import_details.functions.rva":         true,
	"pe.delayed_import_details.functions.rva": true,
	"pe.export_details.rva":                   true,
	"pe.export_details.offset":                true,
	"pe.resources.rva":                        true,
	"pe.resources.offset":                     true,
	"pe.data_directories.virtual_address":     true,
	"pe.sections.virtual_address":             true,
	"pe.sections.raw_data_offset":             true,
	"pe.sections.pointer_to_relocations":      true,
	"pe.sections.pointer_to_line_numbers":     true,
	"pe.pointer_to_symbol_table":              true,
	"pe.overlay.offset":                       true,
	"pe.rich_signature.offset":                true,
	// The Rich header's bytes, as stored and decoded:
	// the header is one fact, and it was
	// listed four times with the same counts. sb.pe.rich.hash is the
	// md5 of clear_data and writes its condition; raw_data is
	// clear_data under pe.rich_signature.key, which stays. The bytes
	// are the Rich region's.
	"pe.rich_signature.clear_data": true,
	"pe.rich_signature.raw_data":   true,
	// ELF
	"elf.sections.address":          true,
	"elf.sections.offset":           true,
	"elf.segments.offset":           true,
	"elf.segments.virtual_address":  true,
	"elf.segments.physical_address": true,
	"elf.sh_offset":                 true,
	"elf.ph_offset":                 true,
	"elf.dynsym.value":              true,
	"elf.symtab.value":              true,
	"elf.dynamic.val":               true,
	// Mach-O
	"macho.segments.fileoff":            true,
	"macho.segments.vmaddr":             true,
	"macho.segments.sections.addr":      true,
	"macho.segments.sections.offset":    true,
	"macho.segments.sections.reloff":    true,
	"macho.fat_arch.offset":             true,
	"macho.symtab.nlists.n_strx":        true,
	"macho.symtab.nlists.n_value":       true,
	"macho.symtab.symoff":               true,
	"macho.symtab.stroff":               true,
	"macho.dyld_info.bind_off":          true,
	"macho.dyld_info.export_off":        true,
	"macho.dyld_info.lazy_bind_off":     true,
	"macho.dyld_info.rebase_off":        true,
	"macho.dyld_info.weak_bind_off":     true,
	"macho.dysymtab.extrefsymoff":       true,
	"macho.dysymtab.extreloff":          true,
	"macho.dysymtab.indirectsymoff":     true,
	"macho.dysymtab.locreloff":          true,
	"macho.dysymtab.modtaboff":          true,
	"macho.dysymtab.tocoff":             true,
	"macho.code_signature_data.dataoff": true,
	// .NET and LNK
	"dotnet.streams.offset":   true,
	"dotnet.resources.offset": true,
	"dotnet.field_offsets":    true,
	"lnk.overlay_offset":      true,
	// The native parsers' overlay offsets
	"sb.pe.overlay.offset":    true,
	"sb.elf.overlay.offset":   true,
	"sb.macho.overlay.offset": true,
	"sb.ole.overlay.offset":   true,
	"sb.pdf.overlay.offset":   true,
	"sb.rtf.overlay.offset":   true,
	"sb.zip.overlay.offset":   true,
	"sb.lnk.overlay.offset":   true,
}

// LayoutPath reports whether path is one the features adapter drops: a
// location, or the Rich header's two blobs.
func LayoutPath(path string) bool { return layoutPaths[path] }

type featBuilder struct {
	id      evidence.BufferID
	data    []byte // the buffer, for a mirrored bytes value's raw bytes
	out     []evidence.Evidence
	idx     map[string]int // key -> out index
	perPath map[string]int
	capped  map[string]bool
	skipped int
	// skippedPaths are the paths of the skipped values.
	skippedPaths map[string]bool
}

// FoldPath maps YARA-X's per-slice Mach-O paths onto the thin ones.
func FoldPath(p string) string {
	if rest, ok := strings.CutPrefix(p, "macho.file."); ok {
		return "macho." + rest
	}
	return p
}

// add records one leaf; it returns the evidence index, or -1 when the
// value was dropped. The value is normalized with normPath's rule (the
// mirror path for an sb.* feature that mirrors one).
func (b *featBuilder) add(path, normPath, value, source string) int {
	if layoutPaths[path] || layoutPaths[normPath] { // a parser value mirroring one too
		return -1
	}
	norm := evidence.NormalizeFeatureValue(normPath, value)
	k, err := evidence.FeatureKey(path, norm)
	if err != nil {
		b.skipped++
		b.skippedPaths[path] = true
		return -1
	}
	key := k.String()
	// A timestamp's key holds only its month: every exact value under
	// it is kept on the evidence (features/8), for the time pivots.
	at, timed := int64(0), false
	if _, ok := evidence.StampPathID(normPath); ok {
		if n, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64); err == nil {
			at, timed = n, true
		}
	}
	if i, ok := b.idx[key]; ok {
		if timed {
			b.out[i].AddTime(at)
		}
		return i
	}
	if b.perPath[path] >= MaxValuesPerPath {
		b.capped[path] = true
		return -1
	}
	b.perPath[path]++
	e := evidence.New(k, source, value)
	e.Meta = map[string]string{"path": path}
	if timed {
		e.AddTime(at)
	}
	b.idx[key] = len(b.out)
	b.out = append(b.out, e)
	return len(b.out) - 1
}

// flatten walks a module Tree in sorted key order, eliding array indexes.
func (b *featBuilder) flatten(module, path string, v any) {
	switch x := v.(type) {
	case yarax.Tree:
		if path == "pe.version_info" {
			for _, k := range sortedKeys(x) {
				if s, ok := leafString(x[k]); ok {
					b.add(path, path, k+"="+s, module)
				}
			}
			return
		}
		for _, k := range sortedKeys(x) {
			if path == "pe" && k == "version_info_list" {
				continue
			}
			b.flatten(module, FoldPath(path+"."+k), x[k])
		}
	case []any:
		for _, e := range x {
			b.flatten(module, path, e)
		}
	case []byte:
		b.addBytes(module, path, x)
	default:
		if s, ok := leafString(v); ok && s != "" {
			b.add(path, path, s, module)
		}
	}
}

// addBytes records a bytes leaf by its class (modschema.BytesClass):
// UTF-16 text decoded, a blob as lowercase hex, text as it is.
// Meta["bytes"] says which reading a value had, and Meta["raw"] holds the
// bytes as hex when the key's value does not give them back
// (modschema.RawBytes): an unpaired surrogate, an odd byte, trimmed
// spaces. The detection cart writes the raw bytes, which is what YARA-X
// compares.
func (b *featBuilder) addBytes(module, path string, raw []byte) {
	s := modschema.BytesValue(path, raw)
	if s == "" {
		return
	}
	i := b.add(path, path, s, module)
	if i < 0 {
		return
	}
	e := &b.out[i]
	switch modschema.ClassOf(path) {
	case modschema.BytesUTF16:
		e.Meta["bytes"] = "utf-16le"
	case modschema.BytesBinary:
		e.Meta["bytes"] = "hex"
	}
	if _, has := e.Meta["raw"]; has {
		return
	}
	norm := evidence.NormalizeFeatureValue(path, s)
	if !bytes.Equal(modschema.RawBytes(path, norm), raw) {
		e.Meta["raw"] = hex.EncodeToString(raw)
	}
}

func sortedKeys(t yarax.Tree) []string {
	ks := make([]string, 0, len(t))
	for k := range t {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

// leafString formats a Tree leaf the way the parsers' mirrored values are
// formatted: raw strings and bytes, decimal integers, true/false. A bytes
// leaf of a module field goes through addBytes instead.
func leafString(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case []byte:
		return string(x), true
	case int64:
		return strconv.FormatInt(x, 10), true
	case bool:
		return strconv.FormatBool(x), true
	case float64:
		return strconv.FormatFloat(x, 'g', -1, 64), true
	}
	return "", false
}

// peImports derives pe.imports from pe.import_details.
func (b *featBuilder) peImports(t yarax.Tree) {
	dets, _ := t["import_details"].([]any)
	for _, d := range dets {
		dt, _ := d.(yarax.Tree)
		lib, _ := dt["library_name"].(string)
		fns, _ := dt["functions"].([]any)
		for _, fn := range fns {
			ft, _ := fn.(yarax.Tree)
			name, ok := ft["name"].(string)
			if !ok {
				ord, _ := ft["ordinal"].(int64)
				name = "ord" + strconv.FormatInt(ord, 10)
			}
			if i := b.add("pe.imports", "pe.imports", lib+"!"+name, "pe"); i >= 0 {
				b.out[i].Meta["derived"] = "pe.import_details"
			}
		}
	}
}

// native merges sb.* features: the parser's, or the similarity hashes.
func (b *featBuilder) native(feats []obj.Feature, ran map[string]bool) {
	for _, ft := range feats {
		src := pseudoModule(ft.Path) // "sb.pe"; "sb.jar" for a feature of a ZIP that is a JAR
		mirror := FoldPath(ft.Mirror)
		module, _, _ := strings.Cut(mirror, ".")
		var i int
		switch {
		case mirror == "":
			i = b.add(ft.Path, ft.Path, ft.Value, src)
		case ran[module] && mirror != "pe.imphash":
			norm := evidence.NormalizeFeatureValue(mirror, ft.Value)
			if k, err := evidence.FeatureKey(mirror, norm); err == nil {
				if j, ok := b.idx[k.String()]; ok {
					i = j
					break
				}
			}
			// YARA-X ran and says otherwise: keep the parser's view apart.
			if i = b.add(ft.Path, mirror, ft.Value, src); i >= 0 {
				b.out[i].Meta["mirror"] = mirror
				b.out[i].Meta["yara-x"] = "differs"
			}
		default:
			i = b.add(mirror, mirror, ft.Value, src)
		}
		if i < 0 {
			continue
		}
		e := &b.out[i]
		if ft.Mirror != "" && e.Meta["sb"] == "" {
			e.Meta["sb"] = ft.Path
		}
		if ft.Len > 0 && e.Meta["length"] == "" { // the value was cut (obj.Clip)
			e.Meta["length"] = strconv.Itoa(ft.Len)
		}
		if mirror != "" && e.Meta["bytes"] == "" && len(ft.Spans) > 0 {
			b.nativeBytes(e, mirror, ft)
		}
		for _, s := range ft.Spans {
			sp := evidence.Span{BufferID: b.id, Offset: s.Offset, Length: s.Length, Label: s.Label}
			if !slices.Contains(e.Spans, sp) {
				e.Spans = append(e.Spans, sp)
			}
		}
	}
}

// nativeBytes gives a parser's value of a bytes field that YARA-X did
// not report (the module did not run) what addBytes gives YARA-X's:
// Meta["bytes"], and Meta["raw"] from the value's first span when the
// key's value does not give its bytes back (a trimmed space), so the
// cart's condition compares what YARA-X will hold.
func (b *featBuilder) nativeBytes(e *evidence.Evidence, mirror string, ft obj.Feature) {
	var enc string
	switch modschema.ClassOf(mirror) {
	case modschema.BytesUTF16:
		enc = "utf-16le"
	case modschema.BytesBinary:
		enc = "hex"
	default:
		return
	}
	e.Meta["bytes"] = enc
	sp := ft.Spans[0]
	raw, ok := obj.Bytes(b.data, obj.U64(sp.Offset), obj.U64(sp.Length))
	if !ok || modschema.BytesValue(mirror, raw) != ft.Value {
		return // the span is not the value's bytes (a row, a header)
	}
	if _, has := e.Meta["raw"]; !has && !bytes.Equal(modschema.RawBytes(mirror, evidence.NormalizeFeatureValue(mirror, ft.Value)), raw) {
		e.Meta["raw"] = hex.EncodeToString(raw)
	}
}

// pseudoModule is the first two segments of an sb.* path.
func pseudoModule(path string) string {
	if i := strings.IndexByte(path, '.'); i >= 0 {
		if j := strings.IndexByte(path[i+1:], '.'); j >= 0 {
			return path[:i+1+j]
		}
	}
	return path
}
