package tui

import (
	"fmt"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/disasm"
	"staticbench/internal/parsers/obj"
	"staticbench/internal/tui/views"
	"staticbench/internal/tui/views/dis"
	"staticbench/testdata/gen"
)

// Hand-assembled, inert code for the .text of each fixture. The bytes
// are only decoded, never run.
var (
	codeX64 = []byte{
		0x55,             // push rbp
		0x48, 0x89, 0xe5, // mov rbp, rsp
		0x48, 0x8d, 0x0d, 0x00, 0x00, 0x00, 0x00, // lea rcx, [rip+0]
		0x85, 0xc0, // test eax, eax
		0x74, 0x02, // jz +2 (to pop rbp... skips xor)
		0x31, 0xc0, // xor eax, eax
		0x5d, // pop rbp
		0xc3, // ret
	}
	codeX86 = []byte{
		0x55,       // push ebp
		0x89, 0xe5, // mov ebp, esp
		0xa1, 0x00, 0x30, 0x40, 0x00, // mov eax, [0x403000]
		0x74, 0x02, // jz +2
		0x31, 0xc0, // xor eax, eax
		0x5d, // pop ebp
		0xc3, // ret
	}
	codeARM64 = []byte{
		0xfd, 0x7b, 0xbf, 0xa9, // stp x29, x30, [sp,#-16]!
		0xfd, 0x03, 0x00, 0x91, // mov x29, sp
		0x40, 0x00, 0x00, 0xb4, // cbz x0, +8
		0x02, 0x00, 0x00, 0x94, // bl +8
		0xfd, 0x7b, 0xc1, 0xa8, // ldp x29, x30, [sp],#16
		0xc0, 0x03, 0x5f, 0xd6, // ret
	}
)

// listed is ln as the Dis view draws it: the mnemonic padded to its
// column, then the operands.
func listed(ln disasm.Line) string {
	return strings.TrimRight(fmt.Sprintf("%-6s %s", ln.Mnemonic, ln.OperandText()), " ")
}

func disView(t *testing.T, a *App) *dis.View {
	t.Helper()
	v, ok := a.Panel(PanelCenter).view().(*dis.View)
	if !ok {
		t.Fatalf("center view is %s, not Dis", a.Panel(PanelCenter).view().Name())
	}
	return v
}

// textSection is the file's code section: .text or __text, in the first
// slice that has one.
func textSection(t *testing.T, f *obj.File) obj.Section {
	t.Helper()
	for _, g := range append([]*obj.File{f}, f.Slices...) {
		for _, s := range g.Sections {
			if s.Name == ".text" || s.Name == "__text" {
				return s
			}
		}
	}
	t.Fatal("no text section")
	return obj.Section{}
}

// disasmText selects the code section in Hex (as goto sec: does) and
// presses g d.
func disasmText(t *testing.T, a *App, codeLen int) *dis.View {
	t.Helper()
	s := textSection(t, a.file)
	a.cmdJump(Args{HasOffset: true, Offset: s.Offset, Length: int64(codeLen)})
	a.focus = PanelCenter
	pressDrain(a, "g", "d")
	return disView(t, a)
}

// The decoders: x86, x64 and ARM64 code renders through
// one code path, the registry picking the decoder from the parse.
var (
	codePPC64BE = []byte{0x7c, 0x08, 0x02, 0xa6, 0x48, 0x00, 0x00, 0x09, 0x60, 0x00, 0x00, 0x00, 0x4e, 0x80, 0x00, 0x20} // mflr r0; bl .+8; nop; blr
	codePPC64LE = []byte{0xa6, 0x02, 0x08, 0x7c, 0x09, 0x00, 0x00, 0x48, 0x00, 0x00, 0x00, 0x60, 0x20, 0x00, 0x80, 0x4e}
	textsPPC    = []string{"mflr r0", "bl ", "nop", "blr"}
	codeRISCV   = []byte{0x13, 0x01, 0x01, 0xff, 0xef, 0x00, 0x80, 0x00, 0x01, 0x00, 0x82, 0x80}                                     // addi sp,sp,-16; jal .+8; c.nop; c.jr ra
	codeS390X   = []byte{0xeb, 0x6f, 0xf0, 0x30, 0x00, 0x24, 0xc0, 0xe5, 0x00, 0x00, 0x00, 0x08, 0xa7, 0xf4, 0x00, 0x02, 0x07, 0xfe} // stmg; brasl .+16; j .+4; br %r14
)

func TestDisOneCodePath(t *testing.T) {
	for _, c := range []struct {
		name  string
		data  []byte
		code  []byte
		arch  string
		texts []string
	}{
		{"pe32-x86", gen.PE(gen.PE32, gen.X86, gen.Section(".text", codeX86)), codeX86, "x86",
			[]string{"push ebp", "mov ebp, esp", "mov eax, dword ptr [0x403000]", "jz ", "xor eax, eax", "pop ebp", "ret"}},
		{"pe64-x64", gen.PE(gen.PE64, gen.X86_64, gen.Section(".text", codeX64)), codeX64, "x86_64",
			[]string{"push rbp", "mov rbp, rsp", "lea rcx, [rip]", "test eax, eax", "jz ", "xor eax, eax", "pop rbp", "ret"}},
		{"elf64-arm64", gen.ELF(gen.ELF64, gen.AArch64, gen.Section(".text", codeARM64)), codeARM64, "arm64",
			[]string{"stp x29, x30, [sp,#-16]!", "mov x29, sp", "cbz x0, ", "bl ", "ldp x29, x30, [sp],#16", "ret"}},
		{"macho-arm64", gen.MachO(gen.ARM64, gen.Section(".text", codeARM64)), codeARM64, "arm64",
			[]string{"stp x29, x30, [sp,#-16]!", "mov x29, sp", "cbz x0, ", "bl ", "ldp x29, x30, [sp],#16", "ret"}},
		// The extra decoders, through the same view.
		{"elf64-ppc64", gen.ELF(gen.ELF64, gen.PPC64, gen.Section(".text", codePPC64BE)), codePPC64BE, "ppc64", textsPPC},
		{"elf64-ppc64le", gen.ELF(gen.ELF64, gen.PPC64LE, gen.Section(".text", codePPC64LE)), codePPC64LE, "ppc64le", textsPPC},
		{"elf64-riscv64", gen.ELF(gen.ELF64, gen.RISCV64, gen.Section(".text", codeRISCV)), codeRISCV, "riscv64",
			[]string{"addi x2, x2, -16", "jal ", "nop", "ret"}},
		{"elf64-s390x", gen.ELF(gen.ELF64, gen.S390X, gen.Section(".text", codeS390X)), codeS390X, "s390x",
			[]string{"stmg %r6, %r15, 48(%r15)", "brasl %r14, ", "j ", "br %r14"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := newSampleApp(t, c.data, 160, 48, nil)
			v := disasmText(t, a, len(c.code))
			l := v.Listing()
			if l == nil {
				t.Fatalf("no listing: %q (status %q)", v.Message(), a.Status())
			}
			if l.Arch != c.arch || len(l.Lines) != len(c.texts) {
				t.Fatalf("%s listing with %d lines: %+v", l.Arch, len(l.Lines), l.Lines)
			}
			frame := strings.Join(plain(a), "\n")
			for i, want := range c.texts {
				ln := l.Lines[i]
				if !strings.HasPrefix(ln.Text(), want) {
					t.Errorf("line %d: %q, want %q", i, ln.Text(), want)
				}
				if !ln.Mapped {
					t.Errorf("line %d not mapped", i)
				}
				if row := listed(ln); !strings.Contains(frame, row) {
					t.Errorf("frame lacks %q", row)
				}
			}
			// The listing's VAs are the parse's: the first line is the
			// section's address.
			s := textSection(t, a.file)
			if l.Lines[0].Addr != s.Addr || l.Lines[0].Off != s.Offset {
				t.Errorf("first line %#x @%#x, section %#x @%#x", l.Lines[0].Addr, l.Lines[0].Off, s.Addr, s.Offset)
			}
			if !strings.Contains(a.Status(), "instructions") {
				t.Errorf("status %q", a.Status())
			}
		})
	}
}

// g b follows a branch inside the listing; a click on the target does
// the same; Enter goes to the instruction's bytes in Hex.
func TestDisFollow(t *testing.T) {
	data := gen.PE(gen.PE64, gen.X86_64, gen.Section(".text", codeX64))
	a := newSampleApp(t, data, 160, 48, nil)
	v := disasmText(t, a, len(codeX64))
	const jz = 4 // push, mov, lea, test, jz
	for range jz {
		pressDrain(a, "j")
	}
	ln, _ := v.Cursor()
	if ln.Flow != disasm.CondJump {
		t.Fatalf("cursor on %q", ln.Text())
	}
	target := ln.Target
	pressDrain(a, "g", "b")
	if cur, _ := v.Cursor(); cur.Addr != target || cur.Text() != "pop rbp" {
		t.Fatalf("g b landed on %q at %#x, want %#x", cur.Text(), cur.Addr, target)
	}

	// Click the jz's target operand.
	pressDrain(a, "k", "k")
	needle := listed(ln)
	x, y := -1, -1
	for i, l := range plain(a) {
		if j := strings.Index(l, needle); j >= 0 {
			op := strings.LastIndex(needle, " ") + 1
			x, y = len([]rune(l[:j]))+op+1, i
		}
	}
	if y < 0 {
		t.Fatalf("no row %q on screen", needle)
	}
	clickDrain(a, x, y, tea.MouseLeft)
	if cur, _ := v.Cursor(); cur.Addr != target {
		t.Errorf("click on the target left the cursor on %q", cur.Text())
	}

	// Enter: the instruction's bytes in Hex.
	pressDrain(a, "enter")
	cur, _ := v.Cursor()
	if got := a.Hex().Cursor(); int64(got) != cur.Off {
		t.Errorf("hex cursor %#x, want %#x", got, cur.Off)
	}
	if a.Panel(PanelCenter).view().Name() != "Hex" {
		t.Errorf("Enter left the center on %s", a.Panel(PanelCenter).view().Name())
	}
}

// The instruction's context menu offers the Dis commands; the hex bytes
// menu offers Disassemble selection.
func TestDisMenus(t *testing.T) {
	data := gen.PE(gen.PE64, gen.X86_64, gen.Section(".text", codeX64))
	a := newSampleApp(t, data, 160, 48, nil)
	a.focus = PanelCenter
	press(a, "g", "m")
	if f := strings.Join(plain(a), "\n"); !strings.Contains(f, "Disassemble selection") {
		t.Errorf("bytes menu lacks Disassemble selection:\n%s", f)
	}
	press(a, "esc")
	disasmText(t, a, len(codeX64))
	for range 4 {
		pressDrain(a, "j")
	}
	press(a, "g", "m")
	f := strings.Join(plain(a), "\n")
	for _, item := range []string{"Follow branch target", "Disassemble from here", "Jump to bytes"} {
		if !strings.Contains(f, item) {
			t.Errorf("instruction menu lacks %q:\n%s", item, f)
		}
	}
	press(a, "esc")
	if !strings.Contains(a.Panel(PanelCenter).view().(views.Describer).Where(), "x86_64 0x") {
		t.Errorf("where %q", a.Panel(PanelCenter).view().(views.Describer).Where())
	}
}

// A fat Mach-O decodes each slice with its own decoder and space.
func TestDisFat(t *testing.T) {
	data := gen.Fat(gen.MachO(gen.X86_64, gen.Section(".text", codeX64)), gen.MachO(gen.ARM64, gen.Section(".text", codeARM64)))
	a := newSampleApp(t, data, 160, 48, nil)
	for i, want := range []string{"x86_64", "arm64"} {
		var s obj.Section
		for _, sec := range a.file.Slices[i].Sections {
			if sec.Name == "__text" {
				s = sec
			}
		}
		a.cmdJump(Args{HasOffset: true, Offset: s.Offset, Length: 8})
		a.focus = PanelCenter
		pressDrain(a, "g", "d")
		l := disView(t, a).Listing()
		if l == nil || l.Arch != want || l.Lines[0].Addr != s.Addr {
			t.Errorf("slice %d: %+v", i, l)
		}
		pressDrain(a, "1")
	}
}

// No decoder: the status says why and the Dis tab is not shown.
func TestDisNoDecoder(t *testing.T) {
	a := newSampleApp(t, gen.ELF(gen.ELF32, gen.ARM), 98, 22, nil)
	a.focus = PanelCenter
	pressDrain(a, "g", "d")
	if !strings.Contains(a.Status(), "no decoder for arm") {
		t.Errorf("status %q", a.Status())
	}
	if a.panels[PanelCenter].view() == views.View(a.dis.view) {
		t.Error("the Dis tab was shown")
	}
}

func TestGoldenDis(t *testing.T) {
	data := gen.PE(gen.PE64, gen.X86_64, gen.DLL, gen.Section(".text", codeX64))
	for _, sz := range goldenSizes {
		a := newSampleApp(t, data, sz[0], sz[1], nil)
		disasmText(t, a, len(codeX64))
		pressDrain(a, "j", "j")
		checkGolden(t, "dis", sz[0], sz[1], a.Render())
	}
}
