# eth
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

## Keccak-f[1600] on two states at once, with ARM64's SHA3 instructions.
## Adapted from Constantine's `keccak_arm64_sha3.nim` (MIT or Apache-2.0).
##
## How:
## - A NEON register holds two 64-bit lanes: lane i of both states.
## - The SHA3 extension (FEAT_SHA3) fuses a round's operations:
##   - EOR3, a xor b xor c: theta's column parities
##   - RAX1, a xor rotl(b, 1): theta's D
##   - XAR, rotr(a xor b, n): theta's D applied, then rho's rotation
##   - BCAX, a xor (b and not c): chi
## - A round of both states: about 66 instructions, 33 per state.
##   The scalar permutation needs about 100 per state.
## - All 25 lanes stay in the 32 NEON registers.
##
## Where: CPUs with FEAT_SHA3, as `keccak_xkcp`'s `hasSha3` checks: every Apple
## silicon Mac (Apple cores since the A13), and Linux CPUs like Graviton 3.
## Speed on Apple M4 Pro: about 63 ns per permutation, against 145 ns one at a time.

{.push raises: [], gcsafe, checks: off.}

static:
  doAssert defined(arm64)

{.localPassC: "-march=armv8.2-a+sha3".}

# NEON and SHA3 intrinsics, from <arm_neon.h>
# ----------------------------------------------------------------------

{.pragma: neon, importc, cdecl, header: "<arm_neon.h>".}

type
  uint64x1_t {.importc, bycopy.} = object
  uint64x2_t {.importc, bycopy.} = object

func vld1_u64(data: pointer): uint64x1_t {.neon.}
func vld1q_u64(data: pointer): uint64x2_t {.neon.}
func vst1_u64(dst: pointer, src: uint64x1_t) {.neon.}
func vst1q_u64(dst: pointer, src: uint64x2_t) {.neon.}
func vcombine_u64(low, high: uint64x1_t): uint64x2_t {.neon.}
func vget_low_u64(a: uint64x2_t): uint64x1_t {.neon.}
func vget_high_u64(a: uint64x2_t): uint64x1_t {.neon.}
func vzip1q_u64(a, b: uint64x2_t): uint64x2_t {.neon.} ## [a0, b0]
func vzip2q_u64(a, b: uint64x2_t): uint64x2_t {.neon.} ## [a1, b1]
func vdupq_n_u64(a: uint64): uint64x2_t {.neon.}
func veorq_u64(a, b: uint64x2_t): uint64x2_t {.neon.}
func veor3q_u64(a, b, c: uint64x2_t): uint64x2_t {.neon.} ## a xor b xor c
func vrax1q_u64(a, b: uint64x2_t): uint64x2_t {.neon.} ## a xor rotl(b, 1)
func vbcaxq_u64(a, b, c: uint64x2_t): uint64x2_t {.neon.} ## a xor (b and not c)
func vxarq_u64(a, b: uint64x2_t, imm6: cint): uint64x2_t {.neon.}
  ## rotr(a xor b, imm6). `imm6` must be a constant of the C code.

# The permutation
# ----------------------------------------------------------------------

const RoundConstants: array[24, uint64] = [
  0x0000000000000001'u64, 0x0000000000008082'u64, 0x800000000000808a'u64,
  0x8000000080008000'u64, 0x000000000000808b'u64, 0x0000000080000001'u64,
  0x8000000080008081'u64, 0x8000000000008009'u64, 0x000000000000008a'u64,
  0x0000000000000088'u64, 0x0000000080008009'u64, 0x000000008000000a'u64,
  0x000000008000808b'u64, 0x800000000000008b'u64, 0x8000000000008089'u64,
  0x8000000000008003'u64, 0x8000000000008002'u64, 0x8000000000000080'u64,
  0x000000000000800a'u64, 0x800000008000000a'u64, 0x8000000080008081'u64,
  0x8000000000008080'u64, 0x0000000080000001'u64, 0x8000000080008008'u64,
]

template xorRotl(a, d: uint64x2_t, r: static int): uint64x2_t =
  ## rotl(a xor d, r): one XAR, a rotation right by 64 - r
  when r == 0:
    veorq_u64(a, d)
  else:
    vxarq_u64(a, d, cint(64 - r))

template piRow(B, A, D: untyped, o: static int,
               s0, r0, s1, r1, s2, r2, s3, r3, s4, r4: static int) =
  ## Row `o div 5` of B, before chi: the five lanes pi sends there,
  ## each with theta's D applied and rotated by its rho.
  ## The same (source lane, rotation) table as `keccak_xkcp`'s rounds.
  B[o + 0] = xorRotl(A[s0], D[s0 mod 5], r0)
  B[o + 1] = xorRotl(A[s1], D[s1 mod 5], r1)
  B[o + 2] = xorRotl(A[s2], D[s2 mod 5], r2)
  B[o + 3] = xorRotl(A[s3], D[s3 mod 5], r3)
  B[o + 4] = xorRotl(A[s4], D[s4 mod 5], r4)

func keccakFx2Sha3*(a, b: var array[25, uint64]) =
  ## The 24 rounds of Keccak-f[1600] on `a` and on `b` at once, in place.
  ## - Lane `x + 5*y` holds A[x, y], as in `keccakF`.
  ## - `a` and `b` may be the same state: it is then permuted once,
  ##   as both are loaded before either is stored.
  var
    A {.noinit.}: array[25, uint64x2_t] # the state: lane i of `a` and of `b`
    B {.noinit.}: array[25, uint64x2_t] # the lanes after theta, rho and pi
    C {.noinit.}: array[5, uint64x2_t] # theta's column parities
    D {.noinit.}: array[5, uint64x2_t] # theta's D

  # Load: two lanes of each state, zipped into the registers of those lanes
  for k in 0 ..< 12:
    let
      lanesA = vld1q_u64(a[2 * k].addr)
      lanesB = vld1q_u64(b[2 * k].addr)
    A[2 * k] = vzip1q_u64(lanesA, lanesB)
    A[2 * k + 1] = vzip2q_u64(lanesA, lanesB)
  A[24] = vcombine_u64(vld1_u64(a[24].addr), vld1_u64(b[24].addr))

  for round in 0 ..< 24:
    # theta: the column parities, then D[x] = C[x-1] xor rotl(C[x+1], 1)
    for x in 0 ..< 5:
      C[x] = veor3q_u64(veor3q_u64(A[x], A[x + 5], A[x + 10]), A[x + 15], A[x + 20])
    for x in 0 ..< 5:
      D[x] = vrax1q_u64(C[(x + 4) mod 5], C[(x + 1) mod 5])

    # theta's D, rho and pi
    piRow(B, A, D, 0,  0, 0,  6, 44, 12, 43, 18, 21, 24, 14)
    piRow(B, A, D, 5,  3, 28,  9, 20, 10, 3, 16, 45, 22, 61)
    piRow(B, A, D, 10, 1, 1,  7, 6, 13, 25, 19, 8, 20, 18)
    piRow(B, A, D, 15, 4, 27,  5, 36, 11, 10, 17, 15, 23, 56)
    piRow(B, A, D, 20, 2, 62,  8, 55, 14, 39, 15, 41, 21, 2)

    # chi: A[x, y] = B[x, y] xor (not B[x+1, y] and B[x+2, y])
    for y in 0 ..< 5:
      for x in 0 ..< 5:
        A[5 * y + x] =
          vbcaxq_u64(B[5 * y + x], B[5 * y + (x + 2) mod 5], B[5 * y + (x + 1) mod 5])

    # iota
    A[0] = veorq_u64(A[0], vdupq_n_u64(RoundConstants[round]))

  # Store: unzipped back, two lanes of each state
  for k in 0 ..< 12:
    vst1q_u64(a[2 * k].addr, vzip1q_u64(A[2 * k], A[2 * k + 1]))
    vst1q_u64(b[2 * k].addr, vzip2q_u64(A[2 * k], A[2 * k + 1]))
  vst1_u64(a[24].addr, vget_low_u64(A[24]))
  vst1_u64(b[24].addr, vget_high_u64(A[24]))
