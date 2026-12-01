Task: help write a staticbench plugin.

A parser is an engine plugin: it reads a format through buffer.read and
emits feature:plugin.<name>.<path>=<value> keys; a transform is a recipe
step; a view draws rows of cells with theme roles. Start from the scaffold
and the contract the host gives you after the packet, and answer with
drafted_plugins: one plugin, its name, kind and every file it needs
(plugin.toml, main.go, go.mod), each a path relative to its folder.

The host writes the files only under plugins/_drafts/<name>/, reads the
plugin.toml back and sends you what is wrong once. It never builds a draft,
never starts it and never switches it on: the analyst reads it, builds it
and installs it. Keep to the standard library, and say in "why" what the
plugin does and what it was written from.
