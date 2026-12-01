Task: say what this byte range is.

Decide first whether it is code, data, or encoded data. For code, disassemble
it and say what it does. For data, say what structure it has. For encoded or
encrypted data, look for the key and the routine that uses it (nearby strings,
the evidence that overlaps it, the code that references it), and try a recipe
with run_transform when you have a candidate; cite the decoded buffer in
decoded_artifacts. Suggest rule fragments only for bytes that would be stable
across builds.
