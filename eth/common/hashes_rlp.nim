# eth
# Copyright (c) 2024 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [].}

import ./[base_rlp, hashes], ../rlp

export base_rlp, hashes, rlp

proc read*(rlp: var Rlp, T: type Hash32): Hash32 {.raises: [RlpError].} =
  Hash32(rlp.read(type(result.data)))

proc append*(rlpWriter: var RlpWriter, a: Hash32) =
  rlpWriter.append(a.data)

proc append*(w: var RlpBufWriter, a: Hash32) =
  w.append(a.data)

template maxLen*(_: type RlpBuf, _: type Hash32): int =
  33 # 1 length prefix + 32 data bytes
