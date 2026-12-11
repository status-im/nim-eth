# eth
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

## Keccak-f[1600] on four states at once, with AVX-512.
##
## How:
## - As in `keccak_x86_avx2`, whose loading and storing it shares: a 256-bit
##   register holds lane i of the four states.
## - AVX-512VL brings two instructions to 256-bit registers:
##   - VPROLQ, a 64-bit rotation: one instruction, not AVX2's three
##   - VPTERNLOGQ, any bitwise function of three inputs: theta's five-way XOR
##     in two, chi's `a xor (not b and c)` in one
## - About half of AVX2's instructions a round, and twice its registers.
##
## Where: x86-64 with AVX-512F and AVX-512VL: AMD since Zen 4, Intel Xeons
## since Skylake-SP, Intel laptops and desktops from Ice Lake to Rocket Lake.
## - `hasAvx512` checks the CPU at run time.
## - Only `keccakFx4Avx512` is compiled for AVX-512, through `target(...)`:
##   the rest of the program still runs on any x86-64. Builds that turn
##   AVX-512 off, like nimbus's `-mno-avx512f`, still get it here.

{.push raises: [], gcsafe, checks: off.}

static:
  doAssert defined(amd64)

import
  ./keccak_x86_avx2

func hasAvx512*(): bool =
  ## Whether this CPU runs AVX-512F and AVX-512VL, with an OS that saves their
  ## registers. GCC and Clang detect the CPU before `main`: this reads their result.
  var supported: cint
  {.emit: [
    supported,
    " = __builtin_cpu_supports(\"avx512f\") && __builtin_cpu_supports(\"avx512vl\");",
  ].}

  supported != 0

# AVX-512VL intrinsics, from <immintrin.h>
# ----------------------------------------------------------------------
#
# Inlined into `keccakFx4Avx512` only, which is compiled for AVX-512.

{.pragma: avx512, importc, cdecl, header: "<immintrin.h>".}

func rol(a: M256, n: cint): M256 {.avx512, importc: "_mm256_rol_epi64".}
  ## Each lane rotated left by `n`, a constant of the C code
func ternlog(
  a, b, c: M256, table: cint
): M256 {.avx512, importc: "_mm256_ternarylogic_epi64".}
  ## Bit by bit: bit `4a + 2b + c` of `table`, a constant of the C code

const
  Xor3 = 0x96 # a xor b xor c
  Chi = 0xD2 # a xor (not b and c)

# The round
# ----------------------------------------------------------------------
#
# `keccak_x86_avx2`'s, with fewer instructions.

template rotl(v: M256, s: static int): M256 =
  when s == 0:
    v
  else:
    rol(v, cint(s))

template xor3(a, b, c: M256): M256 =
  ternlog(a, b, c, cint(Xor3))

template theta1(c, a: untyped) =
  ## Column parities
  c[0] = xor3(xor3(a[0], a[5], a[10]), a[15], a[20])
  c[1] = xor3(xor3(a[1], a[6], a[11]), a[16], a[21])
  c[2] = xor3(xor3(a[2], a[7], a[12]), a[17], a[22])
  c[3] = xor3(xor3(a[3], a[8], a[13]), a[18], a[23])
  c[4] = xor3(xor3(a[4], a[9], a[14]), a[19], a[24])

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
  dst[o] = ternlog(b[0], b[1], b[2], cint(Chi))
  dst[o + 1] = ternlog(b[1], b[2], b[3], cint(Chi))
  dst[o + 2] = ternlog(b[2], b[3], b[4], cint(Chi))
  dst[o + 3] = ternlog(b[3], b[4], b[0], cint(Chi))
  dst[o + 4] = ternlog(b[4], b[0], b[1], cint(Chi))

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

# The permutation
# ----------------------------------------------------------------------

func keccakFx4Avx512*(
    s0, s1, s2, s3: var array[25, uint64]
) {.codegenDecl: "__attribute__((target(\"avx2,avx512f,avx512vl\"))) $# $#$#".} =
  ## The 24 rounds of Keccak-f[1600] on four states at once, in place.
  ## - Lane `x + 5*y` holds A[x, y], as in `keccakF`.
  ## - Every state is loaded before any is stored: a state passed twice
  ##   comes out permuted once.
  ## - Needs AVX-512F and AVX-512VL: see `hasAvx512`.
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
