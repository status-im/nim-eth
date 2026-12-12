# eth
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

## Keccak-f[1600] with AVX-512: one state, or four at once.
##
## AVX-512 brings two instructions Keccak wants:
## - VPROLQ / VPROLVQ, a 64-bit rotation: one instruction, not AVX2's three
## - VPTERNLOGQ, any bitwise function of three inputs: theta's five-way XOR
##   in two, chi's `a xor (not b and c)` in one
##
## One state, `keccakFAvx512`:
## - XKCP's `KeccakP-1600-AVX512.c`, by Ronny Van Keer (public domain, CC0):
##   https://github.com/XKCP/XKCP/blob/master/lib/low/KeccakP-1600/AVX512/KeccakP-1600-AVX512.c
## - A 512-bit register holds one row y of the state: lanes x = 0..4 in its
##   first five slots. Pi is register shuffles; about 40 instructions a round.
##
## Four states, `keccakFx4Avx512`:
## - As in `keccak_x86_avx2`, whose loading and storing it shares: a 256-bit
##   register holds lane i of the four states.
## - About half of AVX2's instructions a round, and twice its registers.
##
## Where: x86-64 with AVX-512F and AVX-512VL: AMD since Zen 4, Intel Xeons
## since Skylake-SP, Intel laptops and desktops from Ice Lake to Rocket Lake.
## Intel's later laptops and desktops have none.
## - `hasAvx512` checks the CPU at run time.
## - On Xeons before Ice Lake, 512-bit instructions lower the core's clock
##   for a while after; `-d:keccakAvx512=false` avoids them.
## - Only the two permutations are compiled for AVX-512, through `target(...)`:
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

# AVX-512 intrinsics, from <immintrin.h>
# ----------------------------------------------------------------------
#
# Inlined into the two permutations only, which are compiled for AVX-512.
# Arguments named `imm` must be constants of the C code.

{.pragma: avx512, importc, cdecl, header: "<immintrin.h>".}

type M512 {.importc: "__m512i", header: "<immintrin.h>", bycopy.} = object
  ## Eight 64-bit lanes

# 256-bit, for four states (AVX-512VL)
func rol(a: M256, imm: cint): M256 {.avx512, importc: "_mm256_rol_epi64".}
  ## Each lane rotated left by `imm`
func ternlog(
  a, b, c: M256, imm: cint
): M256 {.avx512, importc: "_mm256_ternarylogic_epi64".}
  ## Bit by bit: bit `4a + 2b + c` of `imm`

# 512-bit, for one state (AVX-512F)
func loadLanes(
  k: uint8, p: pointer
): M512 {.avx512, importc: "_mm512_maskz_loadu_epi64".}
  ## Lane i from `p` where bit i of `k` is set; zero elsewhere
func storeLanes(
  p: pointer, k: uint8, v: M512
) {.avx512, importc: "_mm512_mask_storeu_epi64".}
  ## Lane i to `p` where bit i of `k` is set
func `xor`(a, b: M512): M512 {.avx512, importc: "_mm512_xor_si512".}
func ternlog(
  a, b, c: M512, imm: cint
): M512 {.avx512, importc: "_mm512_ternarylogic_epi64".}
  ## Bit by bit: bit `4a + 2b + c` of `imm`
func rol(a: M512, imm: cint): M512 {.avx512, importc: "_mm512_rol_epi64".}
  ## Each lane rotated left by `imm`
func rolv(a, n: M512): M512 {.avx512, importc: "_mm512_rolv_epi64".}
  ## Lane i rotated left by lane i of `n`
func permute(idx, a: M512): M512 {.avx512, importc: "_mm512_permutexvar_epi64".}
  ## Lane i is lane `idx[i]` of `a`
func permute2(
  a, idx, b: M512
): M512 {.avx512, importc: "_mm512_permutex2var_epi64".}
  ## Lane i is lane `idx[i]` of `a`, or lane `idx[i] - 8` of `b`
func unpackLo(a, b: M512): M512 {.avx512, importc: "_mm512_unpacklo_epi64".}
  ## [a0, b0, a2, b2, a4, b4, a6, b6]
func unpackHi(a, b: M512): M512 {.avx512, importc: "_mm512_unpackhi_epi64".}
  ## [a1, b1, a3, b3, a5, b5, a7, b7]
func blend(k: uint8, a, b: M512): M512 {.avx512, importc: "_mm512_mask_blend_epi64".}
  ## Lane i from `b` where bit i of `k` is set, else from `a`
func maskedSet(k: uint8, x: uint64): M512 {.avx512, importc: "_mm512_maskz_set1_epi64".}
  ## `x` in the lanes where `k` has a bit set; zero elsewhere
func lanes8(
  e0, e1, e2, e3, e4, e5, e6, e7: int64
): M512 {.avx512, importc: "_mm512_setr_epi64".}
  ## [e0, e1, ..., e7], e0 lowest

const
  Xor3 = 0x96 # a xor b xor c
  Chi = 0xD2 # a xor (not b and c)
  Row = 0x1F'u8 # the five lanes of a row

# One state
# ----------------------------------------------------------------------

func keccakFAvx512*(
    s: var array[25, uint64]
) {.codegenDecl: "__attribute__((target(\"avx512f\"))) $# $#$#".} =
  ## The 24 rounds of Keccak-f[1600] on one state, in place.
  ## - Lane `x + 5*y` holds A[x, y], as in `keccakF`.
  ## - Needs AVX-512F: see `hasAvx512`.
  let
    # Theta: lane x gets C[x - 1] and C[x + 1]
    thetaPrev = lanes8(4, 0, 1, 2, 3, 5, 6, 7)
    thetaNext = lanes8(1, 2, 3, 4, 0, 5, 6, 7)

    # Rho: each row's rotations
    rho0 = lanes8(0, 1, 62, 28, 27, 0, 0, 0)
    rho1 = lanes8(36, 44, 6, 55, 20, 0, 0, 0)
    rho2 = lanes8(3, 10, 43, 25, 39, 0, 0, 0)
    rho3 = lanes8(41, 45, 15, 21, 8, 0, 0, 0)
    rho4 = lanes8(18, 2, 61, 56, 14, 0, 0, 0)

    # Pi, first half: inside each row
    pi1Row0 = lanes8(0, 3, 1, 4, 2, 5, 6, 7)
    pi1Row1 = lanes8(1, 4, 2, 0, 3, 5, 6, 7)
    pi1Row2 = lanes8(2, 0, 3, 1, 4, 5, 6, 7)
    pi1Row3 = lanes8(3, 1, 4, 2, 0, 5, 6, 7)
    pi1Row4 = lanes8(4, 2, 0, 3, 1, 5, 6, 7)

    # Pi, second half: across rows, after chi
    pi2Lo = lanes8(0, 1, 2, 3, 4, 5, 0 + 8, 2 + 8)
    pi2Hi = lanes8(0, 1, 2, 3, 4, 5, 1 + 8, 3 + 8)
    pi2Rows01 = lanes8(0, 1, 0 + 8, 1 + 8, 6, 5, 6, 7)
    pi2Rows23 = lanes8(2, 3, 2 + 8, 3 + 8, 7, 5, 6, 7)
    pi2Row4 = lanes8(4, 5, 4 + 8, 5 + 8, 4, 5, 6, 7)

  # One row per register; lanes 5..7 are junk, never stored
  var
    r0 = loadLanes(Row, s[0].addr)
    r1 = loadLanes(Row, s[5].addr)
    r2 = loadLanes(Row, s[10].addr)
    r3 = loadLanes(Row, s[15].addr)
    r4 = loadLanes(Row, s[20].addr)

  for r in 0 ..< 24:
    # Theta: column parities, then each lane mixed with its neighbours'
    let
      c = ternlog(ternlog(r0, r1, r2, cint(Xor3)), r3, r4, cint(Xor3))
      cPrev = permute(thetaPrev, c)
      cNext = rol(permute(thetaNext, c), cint(1))

    # Rho, then pi inside each row
    let
      b0 = permute(pi1Row0, rolv(ternlog(r0, cNext, cPrev, cint(Xor3)), rho0))
      b1 = permute(pi1Row1, rolv(ternlog(r1, cNext, cPrev, cint(Xor3)), rho1))
      b2 = permute(pi1Row2, rolv(ternlog(r2, cNext, cPrev, cint(Xor3)), rho2))
      b3 = permute(pi1Row3, rolv(ternlog(r3, cNext, cPrev, cint(Xor3)), rho3))
      b4 = permute(pi1Row4, rolv(ternlog(r4, cNext, cPrev, cint(Xor3)), rho4))

    # Chi, and iota on lane 0
    let
      x0 = ternlog(b0, b1, b2, cint(Chi)) xor maskedSet(1, RoundConstants[r])
      x1 = ternlog(b1, b2, b3, cint(Chi))
      x2 = ternlog(b2, b3, b4, cint(Chi))
      x3 = ternlog(b3, b4, b0, cint(Chi))
      x4 = ternlog(b4, b0, b1, cint(Chi))

    # Pi across rows
    let
      lo = permute2(unpackLo(x0, x1), pi2Lo, x4)
      lo23 = unpackLo(x2, x3)
      hi = permute2(unpackHi(x0, x1), pi2Hi, x4)
      hi23 = unpackHi(x2, x3)

    r0 = permute2(lo, pi2Rows01, lo23)
    r1 = permute2(hi, pi2Rows01, hi23)
    r2 = permute2(lo, pi2Rows23, lo23)
    r3 = permute2(hi, pi2Rows23, hi23)
    r4 = blend(0x10, permute2(lo, pi2Row4, lo23), x4)

  storeLanes(s[0].addr, Row, r0)
  storeLanes(s[5].addr, Row, r1)
  storeLanes(s[10].addr, Row, r2)
  storeLanes(s[15].addr, Row, r3)
  storeLanes(s[20].addr, Row, r4)

# Four states
# ----------------------------------------------------------------------
#
# `keccak_x86_avx2`'s round, with fewer instructions.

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
