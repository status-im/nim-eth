# eth
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

## Keccak-f[1600] on four states at once, with AVX2.
##
## How:
## - A 256-bit register holds four 64-bit lanes: lane i of each state.
## - The rounds are `keccakF`'s: one output row at a time, alternating between
##   two states, so that about 16 values are live, as many as AVX2 has registers.
## - AVX2 has no 64-bit rotation: a rotation is two shifts and an OR.
## - Loading and storing transpose 4x4 blocks of lanes: callers keep their
##   states as `array[25, uint64]`.
## - `keccak_x86_avx512` shares the loading, the storing and the constants.
##
## Where: x86-64 with AVX2 (Intel since Haswell, AMD since Zen).
## - `hasAvx2` checks the CPU at run time.
## - Only `keccakFx4Avx2` is compiled for AVX2, through `target("avx2")`:
##   the rest of the program still runs on any x86-64.

{.push raises: [], gcsafe, checks: off.}

static:
  doAssert defined(amd64)

func hasAvx2*(): bool =
  ## Whether this CPU runs AVX2, with an OS that saves its registers.
  ## GCC and Clang detect the CPU before `main`: this reads their result.
  var supported: cint
  {.emit: [supported, " = __builtin_cpu_supports(\"avx2\");"].}

  supported != 0

# AVX2 intrinsics, from <immintrin.h>
# ----------------------------------------------------------------------
#
# Inlined into `keccakFx4Avx2` only, which is compiled for AVX2.

{.pragma: avx2, importc, cdecl, header: "<immintrin.h>".}

type M256* {.importc: "__m256i", header: "<immintrin.h>", bycopy.} = object
  ## Four 64-bit lanes

func loadu(p: ptr M256): M256 {.avx2, importc: "_mm256_loadu_si256".}
func storeu(p: ptr M256, v: M256) {.avx2, importc: "_mm256_storeu_si256".}
func `xor`*(a, b: M256): M256 {.avx2, importc: "_mm256_xor_si256".}
func `or`(a, b: M256): M256 {.avx2, importc: "_mm256_or_si256".}
func andnot(a, b: M256): M256 {.avx2, importc: "_mm256_andnot_si256".}
  ## (not a) and b
func slli(a: M256, n: cint): M256 {.avx2, importc: "_mm256_slli_epi64".}
func srli(a: M256, n: cint): M256 {.avx2, importc: "_mm256_srli_epi64".}
func broadcast*(x: uint64): M256 {.avx2, importc: "_mm256_set1_epi64x".}
func setLanes(e3, e2, e1, e0: uint64): M256 {.avx2, importc: "_mm256_set_epi64x".}
  ## [e0, e1, e2, e3], e0 lowest
func unpackLo(a, b: M256): M256 {.avx2, importc: "_mm256_unpacklo_epi64".}
  ## [a0, b0, a2, b2]
func unpackHi(a, b: M256): M256 {.avx2, importc: "_mm256_unpackhi_epi64".}
  ## [a1, b1, a3, b3]
func permute2x128(
  a, b: M256, imm: cint
): M256 {.avx2, importc: "_mm256_permute2x128_si256".}
  ## `imm` must be a constant of the C code

# Constants
# ----------------------------------------------------------------------

const RoundConstants*: array[24, uint64] = [
  0x0000000000000001'u64, 0x0000000000008082'u64, 0x800000000000808a'u64,
  0x8000000080008000'u64, 0x000000000000808b'u64, 0x0000000080000001'u64,
  0x8000000080008081'u64, 0x8000000000008009'u64, 0x000000000000008a'u64,
  0x0000000000000088'u64, 0x0000000080008009'u64, 0x000000008000000a'u64,
  0x000000008000808b'u64, 0x800000000000008b'u64, 0x8000000000008089'u64,
  0x8000000000008003'u64, 0x8000000000008002'u64, 0x8000000000000080'u64,
  0x000000000000800a'u64, 0x800000008000000a'u64, 0x8000000080008081'u64,
  0x8000000000008080'u64, 0x0000000080000001'u64, 0x8000000080008008'u64,
]

# The round
# ----------------------------------------------------------------------
#
# `keccak_xkcp`'s templates, over vectors of four lanes.

template rotl(v: M256, s: static int): M256 =
  when s == 0:
    v
  else:
    slli(v, cint(s)) or srli(v, cint(64 - s))

template theta1(c, a: untyped) =
  ## Column parities
  c[0] = a[0] xor a[5] xor a[10] xor a[15] xor a[20]
  c[1] = a[1] xor a[6] xor a[11] xor a[16] xor a[21]
  c[2] = a[2] xor a[7] xor a[12] xor a[17] xor a[22]
  c[3] = a[3] xor a[8] xor a[13] xor a[18] xor a[23]
  c[4] = a[4] xor a[9] xor a[14] xor a[19] xor a[24]

template theta2(d, c: untyped) =
  ## What each lane of column x is mixed with
  d[0] = c[4] xor rotl(c[1], 1)
  d[1] = c[0] xor rotl(c[2], 1)
  d[2] = c[1] xor rotl(c[3], 1)
  d[3] = c[2] xor rotl(c[4], 1)
  d[4] = c[3] xor rotl(c[0], 1)

template pichi(dst, src, d, b: untyped,
               o, s0, r0, s1, r1, s2, r2, s3, r3, s4, r4: static int) =
  ## One output row: rho and pi rotate five source lanes into `b`, with theta's
  ## D applied, then chi combines them into `dst[o .. o+4]`.
  b[0] = rotl(src[s0] xor d[s0 mod 5], r0)
  b[1] = rotl(src[s1] xor d[s1 mod 5], r1)
  b[2] = rotl(src[s2] xor d[s2 mod 5], r2)
  b[3] = rotl(src[s3] xor d[s3 mod 5], r3)
  b[4] = rotl(src[s4] xor d[s4 mod 5], r4)
  dst[o] = b[0] xor andnot(b[1], b[2])
  dst[o + 1] = b[1] xor andnot(b[2], b[3])
  dst[o + 2] = b[2] xor andnot(b[3], b[4])
  dst[o + 3] = b[3] xor andnot(b[4], b[0])
  dst[o + 4] = b[4] xor andnot(b[0], b[1])

template keccakRound(src, dst, c, d: untyped, rc: uint64) =
  theta1(c, src)
  theta2(d, c)

  # `c` is dead once `d` is built: it is the rows' scratch.
  # Each row lists its five source lanes, each with its rho offset.
  pichi(dst, src, d, c, 0, 0, 0, 6, 44, 12, 43, 18, 21, 24, 14)
  pichi(dst, src, d, c, 5, 3, 28, 9, 20, 10, 3, 16, 45, 22, 61)
  pichi(dst, src, d, c, 10, 1, 1, 7, 6, 13, 25, 19, 8, 20, 18)
  pichi(dst, src, d, c, 15, 4, 27, 5, 36, 11, 10, 17, 15, 23, 56)
  pichi(dst, src, d, c, 20, 2, 62, 8, 55, 14, 39, 15, 41, 21, 2)

  dst[0] = dst[0] xor broadcast(rc)

# Loading and storing
# ----------------------------------------------------------------------

template transpose(r0, r1, r2, r3: M256): (M256, M256, M256, M256) =
  ## Rows of four lanes into columns: its own inverse
  let
    t0 = unpackLo(r0, r1)
    t1 = unpackHi(r0, r1)
    t2 = unpackLo(r2, r3)
    t3 = unpackHi(r2, r3)

  (
    permute2x128(t0, t2, 0x20),
    permute2x128(t1, t3, 0x20),
    permute2x128(t0, t2, 0x31),
    permute2x128(t1, t3, 0x31),
  )

template lanes(state: var array[25, uint64], i: int): ptr M256 =
  ## Lanes i ..< i + 4 of `state`
  cast[ptr M256](state[i].addr)

template loadStates*(a, s0, s1, s2, s3: untyped) =
  ## Lane i of the four states into `a[i]`: lanes in groups of four,
  ## transposed, then the last lane
  for i in countup(0, 20, 4):
    (a[i], a[i + 1], a[i + 2], a[i + 3]) = transpose(
      loadu(lanes(s0, i)), loadu(lanes(s1, i)), loadu(lanes(s2, i)), loadu(lanes(s3, i))
    )
  a[24] = setLanes(s3[24], s2[24], s1[24], s0[24])

template storeStates*(a, s0, s1, s2, s3: untyped) =
  ## `loadStates` undone: `a[i]` back into lane i of the four states
  for i in countup(0, 20, 4):
    let (r0, r1, r2, r3) = transpose(a[i], a[i + 1], a[i + 2], a[i + 3])
    storeu(lanes(s0, i), r0)
    storeu(lanes(s1, i), r1)
    storeu(lanes(s2, i), r2)
    storeu(lanes(s3, i), r3)

  var last {.noinit.}: array[4, uint64]
  storeu(cast[ptr M256](last[0].addr), a[24])
  (s0[24], s1[24], s2[24], s3[24]) = (last[0], last[1], last[2], last[3])

# The permutation
# ----------------------------------------------------------------------

func keccakFx4Avx2*(
    s0, s1, s2, s3: var array[25, uint64]
) {.codegenDecl: "__attribute__((target(\"avx2\"))) $# $#$#".} =
  ## The 24 rounds of Keccak-f[1600] on four states at once, in place.
  ## - Lane `x + 5*y` holds A[x, y], as in `keccakF`.
  ## - Every state is loaded before any is stored: a state passed twice
  ##   comes out permuted once.
  ## - Needs AVX2: see `hasAvx2`.
  var
    a {.noinit.}: array[25, M256] # lane i of the four states
    e {.noinit.}: array[25, M256]
    c {.noinit.}: array[5, M256]
    d {.noinit.}: array[5, M256]

  loadStates(a, s0, s1, s2, s3)

  var r = 0
  while r < 24:
    keccakRound(a, e, c, d, RoundConstants[r])
    keccakRound(e, a, c, d, RoundConstants[r + 1])
    r += 2

  storeStates(a, s0, s1, s2, s3)
