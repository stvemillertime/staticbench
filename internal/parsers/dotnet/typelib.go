package dotnet

// maxAttrs bounds the CustomAttribute rows read for the typelib.
const maxAttrs = 1 << 20

// Typelib is the assembly's GuidAttribute value (the typelib GUID a
// project's AssemblyInfo carries, YARA-X's dotnet.typelib) and where its
// text is in #Blob.
func (m *Metadata) Typelib() (string, int64, bool) {
	for i := uint32(1); i <= min(m.Rows[TCustomAttribute], maxAttrs); i++ {
		parent, prow := m.Coded(TCustomAttribute, 0, m.Col(TCustomAttribute, i, 0))
		if parent != TAssembly || prow == 0 {
			continue
		}
		t, row := m.Coded(TCustomAttribute, 1, m.Col(TCustomAttribute, i, 1))
		if !m.isGUIDAttribute(t, row) {
			continue
		}
		if s, off, ok := m.guidBlob(m.Col(TCustomAttribute, i, 2)); ok {
			return s, off, true
		}
	}
	return "", 0, false
}

// isGUIDAttribute reports whether a CustomAttributeType (its table and
// row) is a constructor of a type named GuidAttribute: a MemberRef on a
// TypeRef, or a MethodDef of a TypeDef in this module (mscorlib's own).
func (m *Metadata) isGUIDAttribute(t int, row uint32) bool {
	const want = "GuidAttribute"
	switch t {
	case TMemberRef:
		class, crow := m.Coded(TMemberRef, 0, m.Col(TMemberRef, row, 0))
		return class == TTypeRef && m.StrCol(TTypeRef, crow, 1).S == want
	case TMethodDef:
		if row == 0 || row > m.Rows[TMethodDef] {
			return false
		}
		owner := uint32(0)
		for i := uint32(1); i <= m.Rows[TTypeDef]; i++ {
			if m.Col(TTypeDef, i, 5) > row {
				break
			}
			owner = i
		}
		return owner != 0 && m.StrCol(TTypeDef, owner, 1).S == want
	}
	return false
}

// guidBlob reads a custom attribute value that is one GUID string: the
// 01 00 prolog, a length of 36 and the text.
func (m *Metadata) guidBlob(i uint32) (string, int64, bool) {
	v, off, ok := m.BlobAt(i)
	if !ok || len(v) < 3+36 || v[0] != 1 || v[1] != 0 || v[2] != 36 {
		return "", 0, false
	}
	s := string(v[3 : 3+36])
	if !isGUID(s) {
		return "", 0, false
	}
	// As written, not lower-cased: it is YARA-X's dotnet.typelib value.
	return s, off + 3, true
}

func isGUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
				return false
			}
		}
	}
	return true
}
