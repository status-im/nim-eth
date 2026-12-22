# nim-eth
# Copyright (c) 2018-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

## This module implements RLP encoding and decoding as
## defined in Appendix B of the Ethereum Yellow Paper:
## https://ethereum.github.io/yellowpaper/paper.pdf
##
## The reader (`Rlp` and its helpers) lives in `eth/rlp/reader` and the writing
## infrastructure in `eth/rlp/writer`. This module re-exports both and provides
## the legacy `RlpWriter`/`Rlp` integration.

{.push raises: [].}

import ./rlp/[buf_writer, reader, writer]
export buf_writer, reader, writer

func append*(w: var (RlpWriter | RlpBufWriter), rlp: Rlp) =
  try:
    w.appendRawBytes(rlp.rawData)
  except RlpError as exc:
    raiseAssert "Invalid RLP item: " & exc.msg
