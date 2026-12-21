# eth
# Copyright (c) 2024-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [].}

import
  std/typetraits, ./base, ../rlp,
  ../rlp/results as rlp_results

export base, rlp, rlp_results


template read*[T](rlp: var Rlp, val: var T) =
  mixin read
  val = rlp.read(type val)

func fromRlpBlob(T: type StUint, bytes: openArray[byte]): T {.raises: [RlpError].} =
  if bytes.len > 0:
    if bytes[0] == 0:
      raise newException(
        MalformedRlpError, "Unsigned integer expected, but the source RLP has leading zeros"
      )
    # be sure the amount of bytes matches the size of the stint
    if bytes.len <= sizeof(result):
      result.initFromBytesBE(bytes)
    else:
      raise newException(
        RlpTypeMismatch,
        "Unsigned integer expected, but the source RLP has the wrong length",
      )
  else:
    result = 0.to(T)

proc read*(rlp: var Rlp, T: type StUint): T {.raises: [RlpError].} =
  if rlp.isBlob:
    # `blobView` rather than `toBytes`, to not allocate a copy of the payload
    result = T.fromRlpBlob(rlp.blobView)
  else:
    raise newException(
      RlpTypeMismatch, "Unsigned integer expected, but the source RLP is a list"
    )

  rlp.skipElem

proc append*(w: var RlpWriter, value: StUint) =
  if value > 128:
    let
      bytes = value.toBytesBE
      # `value` is not zero, so this is at least one byte
      nonZeroBytes = bytes.len - value.leadingZeros div 8
    w.append bytes.toOpenArray(bytes.len - nonZeroBytes, bytes.len - 1)
  else:
    w.append(value.truncate(uint))

proc read*(rlp: var Rlp, T: type StInt): T {.raises: [RlpError].} =
  # The Ethereum Yellow Paper defines the RLP serialization only
  # for unsigned integers:
  {.fatal: "RLP serialization of signed integers is not allowed".}
  discard

proc append*(
  w: var RlpWriter, value: StInt
) {.error: "RLP serialization of signed integers is not allowed".}
  # The Ethereum Yellow Paper defines the RLP serialization only
  # for unsigned integers

proc append*(w: var RlpWriter, val: FixedBytes) =
  mixin append
  w.append(val.data())

func append*(w: var RlpBufWriter, val: FixedBytes) =
  mixin append
  w.append(val.data())

func maxLen*(_: type RlpBuf, f: type FixedBytes): int =
  mixin maxLen
  RlpBuf.maxLen(distinctBase(f))

proc read*[N: static int](
    rlp: var Rlp, T: type FixedBytes[N]
): T {.raises: [RlpError].} =
  T(rlp.read(type(result.data)))

template isRlpObject*(_: type ForkId): bool =
  true
