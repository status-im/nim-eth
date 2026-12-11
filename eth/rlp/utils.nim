# eth
# Copyright (c) 2019-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [].}

import std/bitops, ./priv/defs, pkg/results, ./object_serialization

func bytesNeeded*(num: SomeUnsignedInt): int {.inline.} =
  # Number of non-zero bytes in the big endian encoding
  if num == typeof(num)(0):
    0
  else:
    sizeof(num) - (countLeadingZeroBits(num) shr 3)

func writeBigEndian*(
    outStream: var auto, number: SomeUnsignedInt, lastByteIdx: int, numberOfBytes: int
) =
  var n = number
  for i in countdown(lastByteIdx, lastByteIdx - numberOfBytes + 1):
    outStream[i] = byte(n and 0xff)
    n = n shr 8

func prefixLength*(dataLen: int): int {.inline.} =
  return
    # if dataLen is one byte(more than 127) or more than a byte len but lesser than threshold
    # length is added to the marker prefix itself - so 1 byte
    if dataLen < THRESHOLD_LEN:
      1
    # if datalen is more than threshold then the length is encoded afte the prefix and
    # the length of the encoded length is added to marker prefix
    else:
      int(uint64(dataLen).bytesNeeded) + 1

func countOptionalFields*(T: type): int =
  mixin enumerateRlpFieldTypes

  # closure signature matches the one in object_serialization.nim
  template op(RT, fN, FieldType) {.used.} =
    when FieldType is Opt:
      inc result
    else: # this will count only optional fields at the end
      result = 0

  enumerateRlpFieldTypes(T, op)

proc validateOptionalFields*(obj: object | tuple) =
  ## Trailing optional fields are encoded by omission, so a present optional
  ## field requires all trailing optional fields before it to be present.
  mixin enumerateRlpFields

  var missing: cstring = nil

  template op(RT, fN, f) {.used.} =
    when f is Opt:
      if f.isSome:
        doAssert missing == nil, $missing & " expected"
      elif missing == nil:
        missing = cstring(fN)
    else:
      doAssert missing == nil, $missing & " expected"

  enumerateRlpFields(obj, op)
