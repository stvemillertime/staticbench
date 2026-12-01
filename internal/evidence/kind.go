package evidence

import "fmt"

// Kind is the presentation category of an Evidence.
//
// Kind integers are persisted in index.db (evidence_key.kind) and the names
// are part of the --json contract. Both are frozen: append only, never
// renumber or rename. TestKindNumbersFrozen pins them.
type Kind uint8

const (
	KindYaraRule Kind = iota // 0 "yara_rule"
	KindCapaRule             // 1 "capa_rule"
	KindFeature              // 2 "feature"
	KindString               // 3 "string"
	KindRegion               // 4 "region"

	numKinds
)

var kindNames = [numKinds]string{
	KindYaraRule: "yara_rule",
	KindCapaRule: "capa_rule",
	KindFeature:  "feature",
	KindString:   "string",
	KindRegion:   "region",
}

// keyPrefix is the evidence key scheme for each kind.
var keyPrefix = [numKinds]string{
	KindYaraRule: "yara:",
	KindCapaRule: "capa:",
	KindFeature:  "feature:",
	KindString:   "string:",
	KindRegion:   "region:",
}

// KeyPrefix is the start of every key of kind k ("yara:"), "" for an
// undefined kind.
func (k Kind) KeyPrefix() string {
	if !k.Valid() {
		return ""
	}
	return keyPrefix[k]
}

// Valid reports whether k is a defined Kind.
func (k Kind) Valid() bool { return k < numKinds }

// String returns the JSON/profile name, or "kind(N)" for an undefined value.
func (k Kind) String() string {
	if !k.Valid() {
		return fmt.Sprintf("kind(%d)", uint8(k))
	}
	return kindNames[k]
}

// ParseKind is the inverse of Kind.String for defined kinds.
func ParseKind(s string) (Kind, error) {
	for i, n := range kindNames {
		if n == s {
			return Kind(i), nil
		}
	}
	return 0, fmt.Errorf("evidence: unknown kind %q", s)
}

func (k Kind) MarshalText() ([]byte, error) {
	if !k.Valid() {
		return nil, fmt.Errorf("evidence: cannot marshal undefined kind %d", uint8(k))
	}
	return []byte(kindNames[k]), nil
}

func (k *Kind) UnmarshalText(b []byte) error {
	v, err := ParseKind(string(b))
	if err != nil {
		return err
	}
	*k = v
	return nil
}
