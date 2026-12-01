package plugin

// oldRole reads a grid of a plugin written when samples had families: the
// role "fam" coloured a count staticbench no longer has, and its cells
// are drawn as plain text.
func oldRole(role string) string {
	if role == "fam" {
		return "text"
	}
	return role
}
