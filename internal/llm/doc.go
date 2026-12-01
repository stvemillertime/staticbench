// Package llm is the byte-analysis agent's core:
// what can be asked about (subjects and their
// content keys), the packet sent up front, the fenced data blocks sample
// content travels in, the prompts (embedded, with the analyst's edited
// copies over them) on a fixed core that cannot be edited, the answer schema
// and its check, the bounded loop with its read-only tools, and the
// llm-injection-text signal.
//
// The loop is staticbench's; only the model call is a Provider. Nothing
// here reaches the network: a Provider is handed a Request and returns a
// Response (the plugin kind `llm` carries it to a model;
// internal/llm/llmtest is a scripted one for tests).
//
// Sample bytes and strings are attacker-controlled. They only ever enter a
// request inside a fenced block (Fence) whose boundary is random per
// request, the tools read and never write, and only an answer that passes
// the schema check is returned: text outside it is dropped.
package llm
