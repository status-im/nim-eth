{.push raises: [].}

import ../common/hashes_rlp, ../rlp/defs

export hashes_rlp, defs

const
  emptyRlp* {.deprecated: "".} = @EMPTY_RLP_BLOB
  emptyRlpHash* {.deprecated: "EMPTY_ROOT_HASH".} = EMPTY_ROOT_HASH
