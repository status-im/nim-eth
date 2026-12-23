# eth
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

## Keccak-256, with the permutation structured in the style of XKCP's
## `KeccakP-1600-opt64.c`:
## https://github.com/XKCP/XKCP/blob/master/lib/low/KeccakP-1600/plain-64bits/KeccakP-1600-opt64.c
##
## XKCP is the eXtended Keccak Code Package, maintained by the Keccak team:
## https://github.com/XKCP/XKCP
##
## Lanes are indexed `x + 5*y`. A round reads one 25-lane state and writes the
## other, so nothing is written back mid-round and the 24 rotations are
## independent of each other rather than forming a serial chain. Rounds
## alternate `a -> e -> a`, and 24 being even leaves the result in `a`.
##
## The templates take lane indices and rotation offsets as arguments so they
## remain compile-time literals: `d[s mod 5]` folds to a constant index and each
## rotation folds to an immediate. Written as loops over runtime `x`/`y` the
## offsets would become table lookups instead.
##
## Little-endian only, matching nim-eth's `keccak.c`, whose `CRYPTO_load_u64_le`
## does no byte swapping despite the name.

{.push raises: [], gcsafe, checks: off.}

static:
  doAssert cpuEndian == littleEndian,
    "keccak_xkcp absorbs input and squeezes the digest in native lane order, " &
    "so a big-endian build would silently compute the wrong hash. Byte-swap " &
    "the lane loads in `update`/`keccak256Xkcp` and the output copy in " &
    "`finish` before enabling this on such a target."

const
  RATE_BYTES = 200 - (512 div 8)
    ## Keccak-256 block size

  ROUND_CONSTANTS: array[24, uint64] = [
    0x0000000000000001'u64, 0x0000000000008082'u64, 0x800000000000808a'u64,
    0x8000000080008000'u64, 0x000000000000808b'u64, 0x0000000080000001'u64,
    0x8000000080008081'u64, 0x8000000000008009'u64, 0x000000000000008a'u64,
    0x0000000000000088'u64, 0x0000000080008009'u64, 0x000000008000000a'u64,
    0x000000008000808b'u64, 0x800000000000008b'u64, 0x8000000000008089'u64,
    0x8000000000008003'u64, 0x8000000000008002'u64, 0x8000000000000080'u64,
    0x000000000000800a'u64, 0x800000008000000a'u64, 0x8000000080008081'u64,
    0x8000000000008080'u64, 0x0000000080000001'u64, 0x8000000080008008'u64,
  ]

template rotl64(v, s: untyped): uint64 =
  ## `s` is a literal at every call site. Lane 0 has an offset of 0, where a
  ## shift by 64 would be undefined.
  when s == 0: v
  else: (v shl s) or (v shr (64 - s))

template theta1(c, a: untyped) =
  ## Column parities.
  c[0] = a[0] xor a[5] xor a[10] xor a[15] xor a[20]
  c[1] = a[1] xor a[6] xor a[11] xor a[16] xor a[21]
  c[2] = a[2] xor a[7] xor a[12] xor a[17] xor a[22]
  c[3] = a[3] xor a[8] xor a[13] xor a[18] xor a[23]
  c[4] = a[4] xor a[9] xor a[14] xor a[19] xor a[24]

template theta2(d, c: untyped) =
  ## Value each lane in column x gets mixed with.
  d[0] = c[4] xor rotl64(c[1], 1)
  d[1] = c[0] xor rotl64(c[2], 1)
  d[2] = c[1] xor rotl64(c[3], 1)
  d[3] = c[2] xor rotl64(c[4], 1)
  d[4] = c[3] xor rotl64(c[0], 1)

template pichi(dst, src, d, b: untyped,
               o, s0, r0, s1, r1, s2, r2, s3, r3, s4, r4: untyped) =
  ## One output row: rho and pi rotate five source lanes into `b`, with theta's
  ## diffusion folded in, then chi combines them into `dst[o .. o+4]`.
  b[0] = rotl64(src[s0] xor d[s0 mod 5], r0)
  b[1] = rotl64(src[s1] xor d[s1 mod 5], r1)
  b[2] = rotl64(src[s2] xor d[s2 mod 5], r2)
  b[3] = rotl64(src[s3] xor d[s3 mod 5], r3)
  b[4] = rotl64(src[s4] xor d[s4 mod 5], r4)
  dst[o] = b[0] xor (not(b[1]) and b[2])
  dst[o + 1] = b[1] xor (not(b[2]) and b[3])
  dst[o + 2] = b[2] xor (not(b[3]) and b[4])
  dst[o + 3] = b[3] xor (not(b[4]) and b[0])
  dst[o + 4] = b[4] xor (not(b[0]) and b[1])

template keccakRound(src, dst, c, d: untyped, rc: uint64) =
  theta1(c, src)
  theta2(d, c)

  # `c` is dead once `d` is built, so it doubles as the per-row scratch.
  # Each row lists its five source lanes paired with their rho offsets.
  pichi(dst, src, d, c,  0,  0,  0,  6, 44, 12, 43, 18, 21, 24, 14)
  pichi(dst, src, d, c,  5,  3, 28,  9, 20, 10,  3, 16, 45, 22, 61)
  pichi(dst, src, d, c, 10,  1,  1,  7,  6, 13, 25, 19,  8, 20, 18)
  pichi(dst, src, d, c, 15,  4, 27,  5, 36, 11, 10, 17, 15, 23, 56)
  pichi(dst, src, d, c, 20,  2, 62,  8, 55, 14, 39, 15, 41, 21,  2)

  dst[0] = dst[0] xor rc

template keccakRounds(state: var array[25, uint64]) =
  ## The 24 rounds, in 64-bit code
  var
    a {.noinit.}: array[25, uint64]
    e {.noinit.}: array[25, uint64]
    c {.noinit.}: array[5, uint64]
    d {.noinit.}: array[5, uint64]

  a = state

  var r = 0
  while r < 24:
    keccakRound(a, e, c, d, ROUND_CONSTANTS[r])
    keccakRound(e, a, c, d, ROUND_CONSTANTS[r + 1])
    r += 2

  state = a

func keccakFPlain(state: var array[25, uint64]) =
  ## `keccakF` in plain 64-bit code
  keccakRounds(state)

const
  keccakSha3* {.booldefine.} = true
    ## `keccakF` and `keccakFx2` with ARM64's SHA3 instructions,
    ## on CPUs that have them.
    ## `-d:keccakSha3=false`: plain code, as on other targets.
  useSha3 = keccakSha3 and defined(arm64) and (defined(macosx) or defined(linux))

when useSha3:
  import ./keccak_arm64_sha3

  when defined(linux):
    func getauxval(kind: culong): culong {.importc, header: "<sys/auxv.h>".}

func hasSha3*(): bool =
  ## Whether `keccakF` and `keccakFx2` use ARM64's SHA3 instructions on this CPU
  # Checked here because `keccak_arm64_sha3` is compiled for SHA3: nothing in it
  # runs on other CPUs.
  when not useSha3:
    false # no SHA3 code in this build
  elif defined(macosx):
    true # every Apple silicon Mac
  else:
    (getauxval(16) and (1 shl 17)) != 0 # AT_HWCAP: HWCAP_SHA3

const
  keccakBmi2* {.booldefine.} = true
    ## `keccakF` with BMI1 and BMI2, on x86-64 CPUs that have them
    ## (checked on the first call). `-d:keccakBmi2=false`: plain code.
  keccakAvx512* {.booldefine.} = true
    ## `keccakFx4` with AVX-512, on x86-64 CPUs that have it
    ## (checked on the first call). `-d:keccakAvx512=false`: never AVX-512.
  keccakAvx2* {.booldefine.} = true
    ## `keccakFx4` with AVX2, on x86-64 CPUs that have it (checked on the first call).
    ## `-d:keccakAvx2=false`: never AVX2.
  x86Gcc = defined(amd64) and (defined(gcc) or defined(clang))
  useBmi2 = keccakBmi2 and x86Gcc
  useAvx512 = keccakAvx512 and x86Gcc
  useAvx2 = keccakAvx2 and x86Gcc

when useBmi2:
  func hasBmi2(): bool =
    ## Whether this CPU runs BMI1 and BMI2.
    ## GCC and Clang detect the CPU before `main`: this reads their result.
    var supported: cint
    {.emit: [
      supported,
      " = __builtin_cpu_supports(\"bmi\") && __builtin_cpu_supports(\"bmi2\");",
    ].}

    supported != 0

  func keccakFBmi2(
      state: var array[25, uint64]
  ) {.codegenDecl: "__attribute__((target(\"bmi,bmi2\"))) $# $#$#".} =
    ## `keccakFPlain`, compiled for BMI1 and BMI2:
    ## - ANDN: chi's `not b and c` in one instruction
    ## - RORX: rotations that leave their source intact, so fewer copies
    ##
    ## Builds that already target them, as with `-march=native`, gain nothing.
    keccakRounds(state)

when useAvx512:
  import ./keccak_x86_avx512

when useAvx2:
  import ./keccak_x86_avx2

# Choosing the code for this CPU
# ----------------------------------------------------------------------
#
# Each permutation is called through a pointer. It starts at a `select`
# function, which checks the CPU, points it at the right version, and calls
# that: only the first call checks.
#
# Threads may race on that first call: each stores the same pointer, in one
# aligned word, so any of them may win.

type
  PermuteX1 = proc(state: var array[25, uint64]) {.nimcall, noSideEffect, gcsafe, raises: [].}
  PermuteX2 = proc(a, b: var array[25, uint64]) {.nimcall, noSideEffect, gcsafe, raises: [].}
  PermuteX4 = proc(a, b, c, d: var array[25, uint64]) {.nimcall, noSideEffect, gcsafe, raises: [].}

func selectKeccakF(state: var array[25, uint64])
func selectKeccakFx2(a, b: var array[25, uint64])
func selectKeccakFx4(a, b, c, d: var array[25, uint64])

var
  keccakFImpl: PermuteX1 = selectKeccakF
  keccakFx2Impl: PermuteX2 = selectKeccakFx2
  keccakFx4Impl: PermuteX4 = selectKeccakFx4

func keccakF*(state: var array[25, uint64]) {.inline.} =
  ## The Keccak-f[1600] permutation, in place.
  ## - Lane `x + 5*y` holds A[x, y].
  ## - A sponge XORs input bytes `8*i ..< 8*i + 8` into lane `i`, little-endian.
  ## - x86-64 with BMI1 and BMI2: plain 64-bit code, compiled for them.
  ## - ARM64 with SHA3: `keccakFx2`'s NEON code, with the state passed twice:
  ##   about 1.2x faster than plain code on the Apple M4.
  ## - Elsewhere: plain 64-bit code.
  {.cast(noSideEffect).}: # the pointer only ever changes to an equivalent
    keccakFImpl(state)

func keccakFx2*(a, b: var array[25, uint64]) {.inline.} =
  ## `keccakF` of two states: the same as `keccakF(a)` and `keccakF(b)`.
  ## - ARM64 CPUs with SHA3: both at once,
  ##   in NEON registers, for about twice the throughput.
  ## - Elsewhere: one `keccakF` after the other.
  ## - `a` and `b` may be the same state: it is then permuted once,
  ##   so an odd number of states can pass the last one twice.
  {.cast(noSideEffect).}:
    keccakFx2Impl(a, b)

func keccakFx4*(a, b, c, d: var array[25, uint64]) {.inline.} =
  ## `keccakF` of four states: the same as `keccakF` on each.
  ## - x86-64 with AVX-512: all four at once, with its one-instruction
  ##   rotations and three-input logic.
  ## - x86-64 with AVX2: all four at once, in 256-bit registers.
  ## - Elsewhere: `keccakFx2(a, b)`, then `keccakFx2(c, d)`.
  ##   ARM64 with SHA3 permutes each pair at once.
  ## - States may repeat: each distinct one is permuted once,
  ##   so three states can pass the last one twice.
  {.cast(noSideEffect).}:
    keccakFx4Impl(a, b, c, d)

when useSha3:
  func keccakFSha3(state: var array[25, uint64]) =
    keccakFx2Sha3(state, state)

func keccakFx2Generic(a, b: var array[25, uint64]) =
  ## `keccakFx2`, one state after the other
  keccakF(a)
  if b.addr != a.addr:
    keccakF(b)

func keccakFx4Generic(a, b, c, d: var array[25, uint64]) =
  ## `keccakFx4`, one pair after the other
  keccakFx2(a, b)

  # Skip states the first pair permuted, as the x86 paths do
  let
    newC = c.addr != a.addr and c.addr != b.addr
    newD = d.addr != a.addr and d.addr != b.addr
  if newC and newD:
    keccakFx2(c, d)
  elif newC:
    keccakFx2(c, c)
  elif newD:
    keccakFx2(d, d)

func selectKeccakF(state: var array[25, uint64]) =
  # No AVX2 or AVX-512 path for one state. Spread over 256-bit registers, the state
  # needs a shuffle or a blend in most steps, and AVX2 has no rotation:
  # - AMD Ryzen (Zen 1): OpenSSL's one-state AVX2 code takes 17 cycles a byte,
  #   against 8.8 for its plain code. Zen issues two AVX2 instructions a cycle,
  #   and runs VPBLENDD on one port only.
  # - Intel Core Ultra 7 255H: a port of that code ran 1.3-1.4x slower than
  #   plain code on P-cores, 2.5x on E-cores.
  # - AMD EPYC Genoa (Zen 4): XKCP's one-state AVX-512 code made hashes 8-11%
  #   slower than plain code did.
  # Both are for four states at once: `keccakFx4`.
  var impl: PermuteX1 = keccakFPlain
  when useBmi2:
    if hasBmi2():
      impl = keccakFBmi2
  when useSha3:
    if hasSha3():
      impl = keccakFSha3

  {.cast(noSideEffect).}:
    keccakFImpl = impl
  impl(state)

func selectKeccakFx2(a, b: var array[25, uint64]) =
  var impl: PermuteX2 = keccakFx2Generic
  when useSha3:
    if hasSha3():
      impl = keccakFx2Sha3

  {.cast(noSideEffect).}:
    keccakFx2Impl = impl
  impl(a, b)

func selectKeccakFx4(a, b, c, d: var array[25, uint64]) =
  var impl: PermuteX4 = keccakFx4Generic
  when useAvx2:
    if hasAvx2():
      impl = keccakFx4Avx2
  when useAvx512: # last: preferred over AVX2
    if hasAvx512():
      impl = keccakFx4Avx512

  {.cast(noSideEffect).}:
    keccakFx4Impl = impl
  impl(a, b, c, d)

type
  KeccakXkcpCtx* = object
    state: array[25, uint64]
    absorbOffset: int

  KeccakCtx* = KeccakXkcpCtx
    ## The name `keccak.nim` imports a backend under

func init*(h: var KeccakXkcpCtx) {.inline.} =
  h.state.reset()
  h.absorbOffset = 0

template clear*(h: var KeccakXkcpCtx) =
  init(h)

func update*(h: var KeccakXkcpCtx, data: openArray[byte]) =
  if data.len == 0:
    return

  let stateBytes = cast[ptr UncheckedArray[byte]](addr h.state[0])
  var
    pos = 0
    remaining = data.len

  if h.absorbOffset != 0:
    let firstBlockLen = RATE_BYTES - h.absorbOffset
    for i in 0 ..< min(firstBlockLen, remaining):
      stateBytes[h.absorbOffset + i] = stateBytes[h.absorbOffset + i] xor data[i]
    if firstBlockLen > remaining:
      h.absorbOffset += remaining
      return
    keccakF(h.state)
    pos += firstBlockLen
    remaining -= firstBlockLen

  while remaining >= RATE_BYTES:
    for i in 0 ..< RATE_BYTES div 8:
      var v: uint64
      copyMem(addr v, addr data[pos + 8 * i], 8)
      h.state[i] = h.state[i] xor v
    keccakF(h.state)
    pos += RATE_BYTES
    remaining -= RATE_BYTES

  for i in 0 ..< remaining:
    stateBytes[i] = stateBytes[i] xor data[pos + i]
  h.absorbOffset = remaining

func update*(h: var KeccakXkcpCtx, data: openArray[char]) {.inline.} =
  h.update(data.toOpenArrayByte(0, data.high))

func finish*(h: var KeccakXkcpCtx, output: var openArray[byte]) =
  doAssert output.len >= 32, "output must have room for the 32-byte digest"

  let stateBytes = cast[ptr UncheckedArray[byte]](addr h.state[0])
  stateBytes[h.absorbOffset] = stateBytes[h.absorbOffset] xor 0x01'u8
  stateBytes[RATE_BYTES - 1] = stateBytes[RATE_BYTES - 1] xor 0x80'u8
  keccakF(h.state)
  copyMem(addr output[0], addr h.state[0], 32)

func keccak256Xkcp*(input: openArray[byte], output: var array[32, byte]) =
  var state: array[25, uint64]
  let stateBytes = cast[ptr UncheckedArray[byte]](addr state[0])
  var
    pos = 0
    remaining = input.len

  while remaining >= RATE_BYTES:
    for i in 0 ..< RATE_BYTES div 8:
      var v: uint64
      copyMem(addr v, addr input[pos + 8 * i], 8)
      state[i] = state[i] xor v
    keccakF(state)
    pos += RATE_BYTES
    remaining -= RATE_BYTES

  for i in 0 ..< remaining:
    stateBytes[i] = stateBytes[i] xor input[pos + i]
  stateBytes[remaining] = stateBytes[remaining] xor 0x01'u8
  stateBytes[RATE_BYTES - 1] = stateBytes[RATE_BYTES - 1] xor 0x80'u8
  keccakF(state)
  copyMem(addr output[0], addr state[0], 32)

template keccak256*(input: openArray[byte], output: var array[32, byte]) =
  keccak256Xkcp(input, output)
