# eth
# Copyright (c) 2019-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push gcsafe, raises: [].}

import stew/bitops2, ./defs

export defs

# integer checks off for bit counting arithmetics
{.push checks: off.}

func shortBELen*(num: SomeUnsignedInt): int {.inline.} =
  # Number of non-zero bytes in the big endian encoding
  sizeof(num) - (leadingZeros(num) shr 3)

func writeBigEndian*(
    outStream: var auto, number: SomeUnsignedInt, lastByteIdx: int, numberOfBytes: int
) =
  var n = number
  for i in countdown(lastByteIdx, lastByteIdx - numberOfBytes + 1):
    outStream[i] = byte(n and 0xff)
    n = n shr 8

func prefixLength*(dataLen: int): int {.inline.} =
  if dataLen < THRESHOLD_LEN:
    # if a string is 0-55 bytes long, the RLP encoding consists of a single byte
    # ... followed by the string
    1
  else:
    # If a string is more than 55 bytes long, the RLP encoding consists of a
    # single byte ... plus the length in bytes of the length of the string in
    # binary form, followed by the length of the string, followed by the string.
    1 + int(uint(dataLen).shortBELen)

{.pop.}
