# arm64asm from golang.org/x/arch v0.33.0, patched for staticbench

This is `golang.org/x/arch/arm64/arm64asm` at v0.33.0 (BSD-3-Clause,
`LICENSE`), its non-test Go files unchanged but for one patch in
`decode.go` (`grep -n "staticbench patch" decode.go`). staticbench imports
it as `staticbench/third_party/arm64asm` through a `replace` in its
`go.mod`; the rest of x/arch (x86asm, ppc64asm, riscv64asm, s390xasm) is
upstream's.

Upstream's `Decode` sets `decoderCover[i] = true`, a package-level
coverage slice for its own tests, on every instruction it decodes. Two
goroutines decoding ARM64 at once (samplediff decodes sections in
parallel; the code scanners and the classifier run in jobs) race on it
(`TestMovedARM64` under `-race`). The write
was always `true`, so no result was wrong, but the program was undefined
under the Go memory model. Serializing `Decode` behind a mutex was
measured and refused: contended, it decoded 15.6 MB/s on 16 cores where
the unlocked decoder does 232 MB/s. The patch removes the slice and its
write.

Upstream issue: to be filed.
When an upstream release drops the write, delete this folder, the
`replace` and the `require`, and import `golang.org/x/arch/arm64/arm64asm`
again (`TestRVCONC001OneARM64Decoder` names the path to change).

To move to a new upstream version: copy its non-test `.go` files and
`LICENSE` here and remove the `decoderCover` lines again.
