// Command fakewasm is the wasm transform that tests run (internal/
// plugin/plugintest builds it with GOOS=wasip1 GOARCH=wasm). It is a
// WASI command as docs/PLUGINS.md describes one: the input on standard
// input, the output on standard output, the parameters as JSON in
// argument 1. It never opens a sample: it has no file system to open
// one in.
//
// Every byte is XORed with params.key. The string params.op makes it do
// something else: "fail" writes a line on standard error and exits with
// status 3, "spin" never finishes, "hog" allocates until it cannot,
// "flood" writes without end, "open" tries to read a file, "time"
// writes the year it believes it is, and "args" writes its arguments.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
)

var hoard [][]byte

func main() {
	var p struct {
		Key  uint8  `json:"key"`
		Op   string `json:"op"`
		Salt []byte `json:"salt"`
	}
	if len(os.Args) > 1 {
		if err := json.Unmarshal([]byte(os.Args[1]), &p); err != nil {
			fmt.Fprintln(os.Stderr, "fakewasm: params:", err)
			os.Exit(2)
		}
	}
	switch p.Op {
	case "fail":
		fmt.Fprintln(os.Stderr, "fakewasm: looking at the input")
		fmt.Fprintln(os.Stderr, "these bytes are not in my format")
		os.Exit(3)
	case "spin":
		for {
			p.Key++
		}
	case "hog":
		for {
			b := make([]byte, 4<<20)
			for i := range b {
				b[i] = byte(i)
			}
			hoard = append(hoard, b)
		}
	case "flood":
		chunk := []byte(strings.Repeat("A", 64<<10))
		for {
			if _, err := os.Stdout.Write(chunk); err != nil {
				os.Exit(0)
			}
		}
	case "open":
		_, err := os.ReadFile("/etc/passwd")
		_, err2 := os.ReadDir(".")
		fmt.Fprintf(os.Stdout, "file: %v; dir: %v; env: %d", err != nil, err2 != nil, len(os.Environ()))
		return
	case "time":
		_, _ = os.Stdout.WriteString(strconv.Itoa(time.Now().Year()))
		return
	case "args":
		_, _ = os.Stdout.WriteString(strings.Join(os.Args, "\n"))
		return
	}
	in, err := io.ReadAll(os.Stdin)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fakewasm: reading the input:", err)
		os.Exit(2)
	}
	for i := range in {
		in[i] ^= p.Key
	}
	_, _ = os.Stdout.Write(append(in, p.Salt...))
}
