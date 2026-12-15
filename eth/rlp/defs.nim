# eth
# Copyright (c) 2019-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push gcsafe, raises: [].}

# https://ethereum.org/developers/docs/data-structures-and-encoding/rlp/#definition
const
  BLOB_START_MARKER* = byte(0x80) # 128
  LEN_PREFIXED_BLOB_MARKER* = byte(0xb7) # 183
  LIST_START_MARKER* = byte(0xc0) # 192
  LEN_PREFIXED_LIST_MARKER* = byte(0xf7) # 247

  THRESHOLD_LEN* = 56
    # Threshold for when lengths no longer fit the 1-byte marker encoding

  EMPTY_RLP_BLOB* = [BLOB_START_MARKER]
  EMPTY_RLP_LIST* = [LIST_START_MARKER]
