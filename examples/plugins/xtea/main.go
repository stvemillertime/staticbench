// xtea is a staticbench transform plugin as a WebAssembly module: the recipe
// step plugin.xtea(key=…, rounds?, big_endian?), which decrypts XTEA in ECB
// mode.
//
//	GOOS=wasip1 GOARCH=wasm go build -o xtea.wasm
//
// A module is a WASI command and speaks no JSON-RPC: the step's input is
// standard input, the output is standard output, the parameters are one line
// of JSON in argument 1, and a refusal is a line on standard error and an
// exit status that is not 0. It is given no file, socket, variable or clock.
//
// It was written from docs/PLUGINS.md and uses the standard library alone.
package main

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"os"
)

const delta uint32 = 0x9e3779b9

func main() {
	if err := run(os.Args, os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err) // the last line is what the analyst sees
		os.Exit(1)
	}
}

func run(args []string, in io.Reader, out io.Writer) error {
	// A bytes parameter arrives as Base64, which is what []byte decodes from.
	p := struct {
		Key       []byte `json:"key"`
		Rounds    uint32 `json:"rounds"`
		BigEndian bool   `json:"big_endian"`
	}{Rounds: 32}
	if len(args) > 1 {
		if err := json.Unmarshal([]byte(args[1]), &p); err != nil {
			return fmt.Errorf("the parameters do not read: %w", err)
		}
	}
	if len(p.Key) != 16 {
		return fmt.Errorf("the key is %d bytes and XTEA's is 16", len(p.Key))
	}
	if p.Rounds < 1 || p.Rounds > 255 {
		return fmt.Errorf("rounds = %d: 1 to 255", p.Rounds)
	}
	data, err := io.ReadAll(in)
	if err != nil {
		return err
	}
	if len(data)%8 != 0 {
		return fmt.Errorf("the input is %d bytes and XTEA works on blocks of 8: slice it to a multiple of 8 first", len(data))
	}
	var order binary.ByteOrder = binary.LittleEndian
	if p.BigEndian {
		order = binary.BigEndian
	}
	var k [4]uint32
	for i := range k {
		k[i] = order.Uint32(p.Key[4*i:])
	}
	for b := 0; b+8 <= len(data); b += 8 {
		v0, v1 := order.Uint32(data[b:]), order.Uint32(data[b+4:])
		sum := delta * p.Rounds
		for i := uint32(0); i < p.Rounds; i++ {
			v1 -= ((v0<<4 ^ v0>>5) + v0) ^ (sum + k[(sum>>11)&3])
			sum -= delta
			v0 -= ((v1<<4 ^ v1>>5) + v1) ^ (sum + k[sum&3])
		}
		order.PutUint32(data[b:], v0)
		order.PutUint32(data[b+4:], v1)
	}
	w := bufio.NewWriter(out)
	if _, err := w.Write(data); err != nil {
		return err
	}
	return w.Flush()
}
