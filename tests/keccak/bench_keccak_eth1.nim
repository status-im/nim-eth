# eth
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

## Keccak-256 as nimbus-eth1 uses it: the same function, `keccak256` from
## `eth/common/hashes`, on the inputs it hashes most, built with its flags
## (see `bench_keccak_eth1.nims`).
##
##   nim c -r -d:release tests/keccak/bench_keccak_eth1.nim
##
## - `-d:disableMarchNative`: as in nimbus-eth1's portable releases
## - `-d:keccakBmi2=false`, `-d:keccakAvx512=false`, ...: without that version
##
## Pin to a core for stable numbers, e.g. `taskset -c 1`.

{.push raises: [].}

import
  std/[algorithm, monotimes, strutils, times],
  ../../eth/common/hashes

# `{.all.}` for `keccakFx4Generic`
import ../../eth/keccak/keccak_xkcp {.all.}

const x86Simd = defined(amd64) and (defined(gcc) or defined(clang))

when x86Simd:
  import
    ../../eth/keccak/keccak_x86_avx2,
    ../../eth/keccak/keccak_x86_avx512

const
  Runs = 9 # each number is the median of this many
  RunNs = 10_000_000 # how long a run takes, roughly

var sink: uint64 # keeps the compiler from dropping the work

template medianNs(body: untyped): float =
  ## Nanoseconds per `body`
  proc run(iters: int): float {.gensym.} =
    let start = getMonoTime()
    for _ in 0 ..< iters:
      body
    float((getMonoTime() - start).inNanoseconds) / float(iters)

  let iters = max(1, int(RunNs / max(run(1000), 1.0))) # also warms up
  var times: array[Runs, float]
  for t in times.mitems:
    t = run(iters)
  times.sort()
  times[Runs div 2]

func cell(ns: float): string =
  align(formatFloat(ns, ffDecimal, 1), 12)

var
  data: seq[byte]
  counter: uint64

template hashData() =
  sink = sink xor uint64(keccak256(data).data[0])

proc benchHash(name: string, size: int) =
  data = newSeq[byte](size)
  let
    fresh = medianNs:
      # A new input each time, so the hash cache never has it
      inc counter
      copyMem(addr data[0], addr counter, sizeof(counter))
      hashData()
    repeated = medianNs:
      hashData()
  echo alignLeft(name, 36), align($size, 7), cell(fresh), cell(repeated)

var states: array[4, array[25, uint64]]

proc main() =
  # Warm up the CPU, and touch all of the hash cache's memory
  data = newSeq[byte](32)
  for _ in 0 ..< 1_000_000:
    inc counter
    copyMem(addr data[0], addr counter, sizeof(counter))
    hashData()

  echo "keccak256, ns per hash"
  echo alignLeft("input", 36), align("bytes", 7), align("new", 12), align("repeated", 12)
  benchHash("address -> account path", 20)
  benchHash("storage slot -> slot path", 32)
  benchHash("Solidity mapping key; public key", 64)
  benchHash("trie: account leaf", 104)
  benchHash("trie: full branch", 532)
  benchHash("contract code, 24 KiB", 24576)

  # nimbus-eth1's trie hashes one node at a time, through `keccakF`.
  # The others show what hashing nodes together could gain.
  template benchFx4(name: string, fx4: untyped) =
    let ns = medianNs: fx4(states[0], states[1], states[2], states[3])
    echo alignLeft(name, 43), cell(ns / 4)

  let
    x1 = medianNs: keccakF(states[0])
    x2 = medianNs: keccakFx2(states[0], states[1])
  echo ""
  echo "permutation, ns per state"
  echo alignLeft("keccakF: one at a time", 43), cell(x1)
  echo alignLeft("keccakFx2: two at once", 43), cell(x2 / 2)
  benchFx4("keccakFx4: as picked for this CPU", keccakFx4)

  # Each version of `keccakFx4` that this CPU runs
  benchFx4("  without AVX", keccakFx4Generic)
  when x86Simd:
    if hasAvx2():
      benchFx4("  AVX2", keccakFx4Avx2)
    if hasAvx512():
      benchFx4("  AVX-512", keccakFx4Avx512)

  for s in states:
    sink = sink xor s[0]
  if sink == 0: # practically never: `sink` must be read
    echo ""

when isMainModule:
  main()
