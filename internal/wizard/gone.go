package wizard

// oldType reads a schema.toml written when samples had families: its field
// type "family" was free text that nothing checked, which is a string.
func oldType(t FieldType) FieldType {
	if t == "family" {
		return TypeString
	}
	return t
}
