# eth
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [].}
{.used.}

## Tests for `eth/keccak`.
##
## Two kinds of evidence:
##
## * the Keccak Team's published known-answer vectors, which check the
##   implementation against the specification;
## * differential fuzzing against nimcrypto, an unrelated implementation, which
##   covers inputs no fixed vector set reaches.
##
## Both run over the one-shot, the incremental context and
## `eth/common/hashes.keccak256`, so a bug confined to one entry point cannot
## hide behind the others.
##
## `-d:keccakFuzzRounds=N` raises the fuzz count; `-d:keccakFuzzSeed=N` (decimal,
## not hex - `{.intdefine.}` rejects `0x...`) changes the sample. The seed is
## fixed by default so failures reproduce.

import
  std/[os, random, strformat, strutils],
  unittest2,
  stew/byteutils,
  nimcrypto/keccak as ncrypto,
  ../../eth/common/hashes

# `{.all.}` for `keccakFPlain`, the reference for the other versions:
# `keccakF` is one of them on most CPUs
import ../../eth/keccak/keccak_xkcp {.all.}

# `{.all.}` for MAX_CACHED_INPUT_LEN, which the fuzz length distribution below
# straddles deliberately. It is private to the module, and `{.all.}` neither
# accepts an `as` alias nor combines with the list above, hence the separate
# statement and the `keccak.` qualification at the one ambiguous use.
import ../../eth/keccak/keccak {.all.}

const
  keccakFuzzSeed {.intdefine.} = 0x5EED
  keccakFuzzRounds {.intdefine.} = 50_000
  x86Simd = defined(amd64) and (defined(gcc) or defined(clang))

when x86Simd:
  # `keccakFx4` picks one; the tests call each the CPU has
  import
    ../../eth/keccak/keccak_x86_avx2,
    ../../eth/keccak/keccak_x86_avx512

template checkFx4(fx4: untyped, seed: int) =
  ## `fx4` against plain code: random states, and the last of three passed twice
  var rng = initRand(seed)
  for _ in 0 ..< 1000:
    var states: array[4, array[25, uint64]]
    for k in 0 ..< 4:
      for i in 0 ..< 25:
        states[k][i] = rng.next()
    var expected = states
    for k in 0 ..< 4:
      keccakFPlain(expected[k])

    var four = states
    fx4(four[0], four[1], four[2], four[3])
    check four == expected

    var three = states
    fx4(three[0], three[1], three[2], three[2])
    check three[0 .. 2] == expected[0 .. 2]

func hashXkcp(data: openArray[byte]): array[32, byte] =
  keccak256Xkcp(data, result)

func hashEthHashes(data: openArray[byte]): array[32, byte] =
  keccak256(data).data

func hashNimcrypto(data: openArray[byte]): array[32, byte] =
  var c: ncrypto.keccak256
  c.init()
  c.update(data)
  c.finish().data

func hashStream(data: openArray[byte], chunks: openArray[int]): array[32, byte] =
  ## Feed `data` through the incremental context in the given chunk sizes.
  var
    ctx: keccak.Keccak256
    pos = 0
  ctx.init()
  for c in chunks:
    let n = min(c, data.len - pos)
    if n > 0:
      ctx.update(data.toOpenArray(pos, pos + n - 1))
      pos += n
  if pos < data.len:
    ctx.update(data.toOpenArray(pos, data.high))
  ctx.finish().data

func randomChunks(rng: var Rand, total: int): seq[int] =
  ## A random partition of `total`, with zero-length updates mixed in - those
  ## must be no-ops.
  var remaining = total
  while remaining > 0:
    let n = rng.rand(0 .. remaining)
    result.add(n)
    remaining -= n
    if rng.rand(0 .. 3) == 0:
      result.add(0)

const katVectors = staticRead(
  currentSourcePath.parentDir / "ShortMsgKAT_256.txt")

iterator katEntries(): (seq[byte], string) {.raises: [ValueError].} =
  ## The vector file has already been filtered to byte-aligned entries; `Len`
  ## is retained in bits for fidelity with the original.
  var msgHex = ""
  for rawLine in katVectors.splitLines():
    let line = rawLine.strip()
    if line.startsWith("Msg = "):
      msgHex = line[6 .. ^1]
    elif line.startsWith("MD = "):
      yield (hexToSeqByte(msgHex), line[5 .. ^1].toLowerAscii())

suite "Keccak256":
  test "Keccak Team known-answer vectors":
    var count = 0
    for (msg, expected) in katEntries():
      # every entry point must reproduce the published digest
      check hashXkcp(msg).toHex == expected
      check hashEthHashes(msg).toHex == expected
      check hashStream(msg, [1, 7, 64, 136]).toHex == expected
      check hashNimcrypto(msg).toHex == expected
      inc count
    # guard against a parse bug silently reducing this to nothing
    check count == 256

  test "digest of the empty input":
    check hashXkcp([]).toHex ==
      "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    check EMPTY_KECCAK256_HASH == keccak256(default(array[0, byte]))

  test "every length 0..600 agrees across implementations":
    var data = newSeq[byte](600)
    for i in 0 ..< data.len:
      data[i] = byte((i * 31 + 7) and 0xff)
    for n in 0 .. 600:
      let got = hashXkcp(data.toOpenArray(0, n - 1))
      check got == hashNimcrypto(data.toOpenArray(0, n - 1))
      check got == hashEthHashes(data.toOpenArray(0, n - 1))

  test "incremental updates match a single update":
    var data = newSeq[byte](500)
    for i in 0 ..< data.len:
      data[i] = byte((i * 13 + 1) and 0xff)
    let want = hashXkcp(data)
    # boundaries around the 136-byte rate, plus degenerate splits
    for chunks in [@[1], @[135], @[136], @[137], @[0, 136, 0, 136, 0],
                   @[135, 1, 135, 1], @[499, 1], @[1, 499], @[250, 250]]:
      check hashStream(data, chunks) == want

  test &"fuzz: {keccakFuzzRounds} random inputs agree across implementations":
    var
      rng = initRand(keccakFuzzSeed)
      mismatches = 0
      belowBound = 0 # <= MAX_CACHED_INPUT_LEN: the cache can serve these
      aboveBound = 0 # >  MAX_CACHED_INPUT_LEN: always hashed directly
    for round in 0 ..< keccakFuzzRounds:
      # Deliberately split across the cache cut-off, weighting the cut-off
      # itself and the 136-byte rate boundaries.
      let n =
        case rng.rand(0 .. 9)
        of 0 .. 2: rng.rand(0 .. MAX_CACHED_INPUT_LEN)
        of 3: rng.rand(0 .. 20)
        of 4: rng.rand(MAX_CACHED_INPUT_LEN - 3 .. MAX_CACHED_INPUT_LEN + 3)
        of 5: rng.rand(MAX_CACHED_INPUT_LEN + 1 .. 200)
        of 6: rng.rand(133 .. 139)
        of 7: rng.rand(269 .. 275)
        of 8: rng.rand(MAX_CACHED_INPUT_LEN + 1 .. 1200)
        else: rng.rand(0 .. 400)

      if n <= MAX_CACHED_INPUT_LEN: inc belowBound else: inc aboveBound

      var data = newSeq[byte](n)
      for i in 0 ..< n:
        data[i] = byte(rng.rand(0 .. 255))

      let
        oneShot = hashXkcp(data)
        stream = hashStream(data, randomChunks(rng, n))
        eth = hashEthHashes(data)
        nimc = hashNimcrypto(data)

      if oneShot != nimc or oneShot != eth or oneShot != stream:
        inc mismatches
        if mismatches <= 3:
          checkpoint(&"round {round}, len {n}: input {data.toHex}")
          checkpoint(&"  one-shot  {oneShot.toHex}")
          checkpoint(&"  stream    {stream.toHex}")
          checkpoint(&"  eth       {eth.toHex}")
          checkpoint(&"  nimcrypto {nimc.toHex}")
    check mismatches == 0
    # both sides of the cache boundary must actually have been exercised
    check belowBound > keccakFuzzRounds div 10
    check aboveBound > keccakFuzzRounds div 10

  test "repeated hashing of one input is stable":
    # Would catch a memoised digest going stale or being returned torn.
    var rng = initRand(keccakFuzzSeed + 1)
    for _ in 0 ..< 200:
      let n = rng.rand(0 .. 120)
      var data = newSeq[byte](n)
      for i in 0 ..< n:
        data[i] = byte(rng.rand(0 .. 255))
      let first = hashEthHashes(data)
      check first == hashNimcrypto(data)
      for _ in 0 ..< 10:
        check hashEthHashes(data) == first

  test "many distinct inputs stay distinct under cache eviction":
    var rng = initRand(keccakFuzzSeed + 2)
    for _ in 0 ..< 40_000:
      var data = newSeq[byte](32)
      for i in 0 ..< 32:
        data[i] = byte(rng.rand(0 .. 255))
      check hashEthHashes(data) == hashNimcrypto(data)

suite "Keccak-f[1600] permutation":
  test "the permutation of the zero state is the Keccak Team's known answer":
    # KeccakF-1600-IntermediateValues.txt, lane x + 5y holding A[x, y]
    const expected = [
      0xf1258f7940e1dde7'u64, 0x84d5ccf933c0478a'u64, 0xd598261ea65aa9ee'u64,
      0xbd1547306f80494d'u64, 0x8b284e056253d057'u64, 0xff97a42d7f8e6fd4'u64,
      0x90fee5a0a44647c4'u64, 0x8c5bda0cd6192e76'u64, 0xad30a6f71b19059c'u64,
      0x30935ab7d08ffc64'u64, 0xeb5aa93f2317d635'u64, 0xa9a6e6260d712103'u64,
      0x81a57c16dbcf555f'u64, 0x43b831cd0347c826'u64, 0x01f22f1a11a5569f'u64,
      0x05e5635a21d9ae61'u64, 0x64befef28cc970f2'u64, 0x613670957bc46611'u64,
      0xb87c5a554fd00ecb'u64, 0x8c3ee88a1ccf32c8'u64, 0x940c7922ae3a2614'u64,
      0x1841f924a2c509e4'u64, 0x16f53526e70465c2'u64, 0x75f644e97f30a13b'u64,
      0xeaf1ff7b5ceca249'u64,
    ]
    var s: array[25, uint64]
    keccakF(s)
    check s == expected
    var a, b: array[25, uint64]
    keccakFx2(a, b)
    check a == expected
    check b == expected
    var c, d, e, f: array[25, uint64]
    keccakFx4(c, d, e, f)
    check [c, d, e, f] == [expected, expected, expected, expected]

  test "keccakFx2 permutes both states as keccakF does":
    var rng = initRand(keccakFuzzSeed + 3)
    for _ in 0 ..< 1000:
      var a, b: array[25, uint64]
      for i in 0 ..< 25:
        a[i] = rng.next()
        b[i] = rng.next()
      var
        expectedA = a
        expectedB = b
      keccakF(expectedA)
      keccakF(expectedB)
      keccakFx2(a, b)
      check a == expectedA
      check b == expectedB

  test "keccakFx2 permutes the same state, passed twice, once":
    var s, expected: array[25, uint64]
    for i in 0 ..< 25:
      s[i] = uint64(i) * 0x9E3779B97F4A7C15'u64
    expected = s
    keccakF(expected)
    keccakFx2(s, s)
    check s == expected

  test "keccakFx4 permutes the four states as keccakF does":
    var rng = initRand(keccakFuzzSeed + 4)
    for _ in 0 ..< 1000:
      var states: array[4, array[25, uint64]]
      for k in 0 ..< 4:
        for i in 0 ..< 25:
          states[k][i] = rng.next()
      var expected = states
      for k in 0 ..< 4:
        keccakF(expected[k])
      keccakFx4(states[0], states[1], states[2], states[3])
      check states == expected

  test "keccakFx4 permutes each distinct state once, however they repeat":
    # All 256 ways to pick its four arguments from four states
    var rng = initRand(keccakFuzzSeed + 5)
    for picks in 0 ..< 256:
      let
        p0 = picks and 3
        p1 = (picks shr 2) and 3
        p2 = (picks shr 4) and 3
        p3 = (picks shr 6) and 3

      var states: array[4, array[25, uint64]]
      for k in 0 ..< 4:
        for i in 0 ..< 25:
          states[k][i] = rng.next()

      var expected = states
      for k in 0 ..< 4:
        if k in [p0, p1, p2, p3]:
          keccakF(expected[k])

      keccakFx4(states[p0], states[p1], states[p2], states[p3])
      check states == expected

  test "keccakFBmi2 on its own: as plain code, on CPUs with BMI2":
    when x86Simd and keccakBmi2:
      if hasBmi2():
        var rng = initRand(keccakFuzzSeed + 8)
        for _ in 0 ..< 1000:
          var s: array[25, uint64]
          for i in 0 ..< 25:
            s[i] = rng.next()

          var expected = s
          keccakFPlain(expected)
          keccakFBmi2(s)
          check s == expected
      else:
        skip()
    else:
      skip()

  test "keccakFx4Generic on its own: as plain code":
    checkFx4(keccakFx4Generic, keccakFuzzSeed + 9)

  test "keccakFx4Avx512 on its own: as plain code, on CPUs with AVX-512":
    when x86Simd:
      if hasAvx512():
        checkFx4(keccakFx4Avx512, keccakFuzzSeed + 6)
      else:
        skip()
    else:
      skip()

  test "keccakFx4Avx2 on its own: as plain code, on CPUs with AVX2":
    when x86Simd:
      if hasAvx2():
        checkFx4(keccakFx4Avx2, keccakFuzzSeed + 7)
      else:
        skip()
    else:
      skip()
