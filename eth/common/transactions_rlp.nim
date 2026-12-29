# eth
# Copyright (c) 2024-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], checks: off.}

import
  stew/assign2,
  ./[addresses_rlp, base_rlp, hashes_rlp, transactions],
  ../rlp,
  ../rlp/[length_writer, two_pass_writer, hash_writer]

from stew/objects import checkedEnumAssign
from stew/endians2 import toBytesBE

export addresses_rlp, base_rlp, hashes_rlp, transactions, rlp

type
  RlpCounter = object
    count: int
  SomeRlpWriter = RlpWriter | RlpCounter | RlpBufWriter

template append(w: var RlpCounter, field: auto) =
  w.count += 1

template withStartList(w: RlpWriter, ww: untyped{nkIdent}, body: untyped) =
  let count = block:
    var ww: RlpCounter
    body
    ww.count
  w.startList(count)
  block:
    template ww(): untyped {.inject.} =
      w

    body

template isRlpObject*(
    T: type[Authorization | AccessPair | TransactionFrame]
): bool =
  true

proc appendTxLegacy(w: var SomeRlpWriter, tx: Transaction, signed: static bool, eip155 = false) =
  w.append(tx.nonce)
  w.append(tx.gasPrice)
  w.append(tx.gasLimit)
  w.append(tx.to)
  w.append(tx.value)
  w.append(tx.payload)
  when signed:
    w.append(tx.V)
    w.append(tx.R)
    w.append(tx.S)
  else:
    if eip155:
      w.append(tx.chainId)
      w.append(0'u8)
      w.append(0'u8)

proc appendTxEip2930(w: var SomeRlpWriter, tx: Transaction, signed: static bool) =
  w.append(tx.chainId)
  w.append(tx.nonce)
  w.append(tx.gasPrice)
  w.append(tx.gasLimit)
  w.append(tx.to)
  w.append(tx.value)
  w.append(tx.payload)
  w.append(tx.accessList)
  when signed:
    w.append(tx.V)
    w.append(tx.R)
    w.append(tx.S)

proc appendTxEip1559(w: var SomeRlpWriter, tx: Transaction, signed: static bool) =
  w.append(tx.chainId)
  w.append(tx.nonce)
  w.append(tx.maxPriorityFeePerGas)
  w.append(tx.maxFeePerGas)
  w.append(tx.gasLimit)
  w.append(tx.to)
  w.append(tx.value)
  w.append(tx.payload)
  w.append(tx.accessList)
  when signed:
    w.append(tx.V)
    w.append(tx.R)
    w.append(tx.S)

proc appendTxEip4844(w: var SomeRlpWriter, tx: Transaction, signed: static bool) =
  w.append(tx.chainId)
  w.append(tx.nonce)
  w.append(tx.maxPriorityFeePerGas)
  w.append(tx.maxFeePerGas)
  w.append(tx.gasLimit)
  w.append(tx.to)
  w.append(tx.value)
  w.append(tx.payload)
  w.append(tx.accessList)
  w.append(tx.maxFeePerBlobGas)
  w.append(tx.versionedHashes)
  when signed:
    w.append(tx.V)
    w.append(tx.R)
    w.append(tx.S)

proc appendTxEip7702(w: var SomeRlpWriter, tx: Transaction, signed: static bool) =
  w.append(tx.chainId)
  w.append(tx.nonce)
  w.append(tx.maxPriorityFeePerGas)
  w.append(tx.maxFeePerGas)
  w.append(tx.gasLimit)
  w.append(tx.to)
  w.append(tx.value)
  w.append(tx.payload)
  w.append(tx.accessList)
  w.append(tx.authorizationList)
  when signed:
    w.append(tx.V)
    w.append(tx.R)
    w.append(tx.S)

proc appendFields*(w: var SomeRlpWriter, x: TransactionFrame) =
  w.append(x.mode)
  w.append(x.flags)
  w.append(x.target)
  w.append((x.gasLimit, x.stateGasLimit))
  w.append(x.value)
  w.append(x.data)

proc append*(w: var RlpWriter, x: TransactionFrame) =
  w.withStartList(ww):
    ww.appendFields(x)

const
  EIP8141_PROOF_MODE* = 3
  EIP8141_CLAIM_LENGTHS_SIZE* = 2
  EIP8141_MAX_FRAMES* = 64
  EIP8141_ELIDED_FLAG = 0x40'u8
    ## Marks a proof frame whose proof is elided, in the data that is hashed.
    ## A transaction that sets it is invalid.
  EIP8141_PROOF_LENGTH_SIZE = sizeof(uint32)

proc appendTxEip8141(w: var SomeRlpWriter, tx: Transaction, signed: static bool) =
  ## The EIP-8141 field list - frame transactions carry no signature fields,
  ## so `signed` only selects the proof-frame encoding: the unsigned encoding
  ## slices proof frames as in the EIP (the transaction is hashed before it is
  ## validated, so its proof frames may be shorter than a claim), the signed
  ## one keeps the frame data as-is.
  w.append(tx.chainId)
  w.append(tx.nonceKeys)
  w.append(tx.nonceSeq)
  w.append(tx.sender)
  when signed:
    w.append(tx.frames)
  else:
    when typeof(w) is RlpBufWriter:
      w.withListLen(ww):
        for frame in tx.frames:
          ww.appendFrame(frame)
    else:
      w.startList(tx.frames.len)
      for frame in tx.frames:
        w.appendFrame(frame)
  w.append((tx.maxFeePerGas, tx.maxPriorityFeePerGas))
  w.append(tx.versionedHashes)

proc appendFields*(w: var SomeRlpWriter, tx: Transaction) =
  case tx.txType
  of TxLegacy:
    w.appendTxLegacy(tx, true, tx.isEip155())
  of TxEip2930:
    w.appendTxEip2930(tx, true)
  of TxEip1559:
    w.appendTxEip1559(tx, true)
  of TxEip4844:
    w.appendTxEip4844(tx, true)
  of TxEip7702:
    w.appendTxEip7702(tx, true)
  of TxType5:
    doAssert(false, "appendTxPayload: Unsupported tx type 5")
  of TxEip8141:
    w.appendTxEip8141(tx, true)

proc appendTxPayload*(w: var RlpWriter, tx: Transaction) =
  ## Encodes the transaction as an RLP list of its fields - the list header
  ## included, so the result is a self-contained RLP item. Downstream users
  ## embed it as a list item (e.g. pooled transactions), hence the header.
  w.withStartList(ww):
    ww.appendFields(tx)

proc appendTxPayload*(w: var RlpBufWriter, tx: Transaction) =
  ## Encodes the transaction as an RLP list of its fields - the list header
  ## included, so the result is a self-contained RLP item. Downstream users
  ## embed it as a list item (e.g. pooled transactions), hence the header.
  w.withListLen(ww):
    ww.appendFields(tx)

proc append*(w: var RlpWriter, tx: Transaction) =
  if tx.txType in TxTyped:
    # since the tx type is encoded outside the transaction type its encoding
    # cannot be considered a part of the rlp list that encodes the type. Hence
    # we exclude it from affecting the list counters
    w.appendDetached(tx.txType.uint8)
  w.appendTxPayload(tx)

proc rlpEncodeLegacy(w: var RlpWriter, tx: Transaction, eip155: bool) =
  w.withStartList(ww):
    ww.appendTxLegacy(tx, false, eip155)

proc rlpEncodeEip2930(w: var RlpWriter, tx: Transaction) =
  w.withStartList(ww):
    ww.appendTxEip2930(tx, false)

proc rlpEncodeEip1559(w: var RlpWriter, tx: Transaction) =
  w.withStartList(ww):
    ww.appendTxEip1559(tx, false)

proc rlpEncodeEip4844(w: var RlpWriter, tx: Transaction) =
  w.withStartList(ww):
    ww.appendTxEip4844(tx, false)

proc rlpEncodeEip7702(w: var RlpWriter, tx: Transaction) =
  w.withStartList(ww):
    ww.appendTxEip7702(tx, false)

func claimEnd*(data: openArray[byte]): int =
  ## The end of the claim `k || m || key || msg` that leads a proof frame's
  ## data, as `claim_length(data)` but clamped to `data`: a transaction is
  ## hashed before it is validated, so its claims may be malformed.
  if data.len < EIP8141_CLAIM_LENGTHS_SIZE:
    return data.len
  min(data.len, EIP8141_CLAIM_LENGTHS_SIZE + data[0].int + data[1].int)

func elidedData(data: openArray[byte]): seq[byte] =
  ## `claim || uint32be(len(proof))`
  let claimLength = claimEnd(data)
  var elided = newSeqUninit[byte](claimLength + EIP8141_PROOF_LENGTH_SIZE)
  assign(elided.toOpenArray(0, claimLength - 1), data.toOpenArray(0, claimLength - 1))
  assign(elided.toOpenArray(claimLength, elided.high),
    uint32(data.len - claimLength).toBytesBE())
  elided

proc appendFrameFields(w: var SomeRlpWriter, frame: TransactionFrame) =
  let elide = frame.mode == EIP8141_PROOF_MODE and (frame.flags and EIP8141_ELIDED_FLAG) == 0
  w.append(frame.mode)
  w.append(if elide: frame.flags or EIP8141_ELIDED_FLAG else: frame.flags)
  w.append(frame.target)
  w.append((frame.gasLimit, frame.stateGasLimit))
  w.append(frame.value)
  if elide:
    w.append(elidedData(frame.data))
  else:
    w.append(frame.data)

proc appendFrame(w: var RlpWriter, frame: TransactionFrame) =
  w.startList(6)
  w.appendFrameFields(frame)

proc appendFrame(w: var RlpBufWriter, frame: TransactionFrame) =
  w.withListLen(ww):
    ww.appendFrameFields(frame)

proc rlpEncodeEip8141(w: var RlpWriter, tx: Transaction) =
  w.startList(7)
  w.appendTxEip8141(tx, false)

proc encodeUnsignedTransaction*(w: var RlpWriter, tx: Transaction, eip155: bool) =
  ## Encode transaction data in preparation for signing or signature checking.
  ## For signature checking, set `eip155 = tx.isEip155`
  if tx.txType in TxTyped:
    w.appendDetached(uint8(tx.txType))

  case tx.txType
  of TxLegacy:
    w.rlpEncodeLegacy(tx, eip155)
  of TxEip2930:
    w.rlpEncodeEip2930(tx)
  of TxEip1559:
    w.rlpEncodeEip1559(tx)
  of TxEip4844:
    w.rlpEncodeEip4844(tx)
  of TxEip7702:
    w.rlpEncodeEip7702(tx)
  of TxType5:
    doAssert(false, "encodeUnsignedTransaction: Unsupported tx type 5")
  of TxEip8141:
    w.rlpEncodeEip8141(tx)

proc appendForSigning(w: var RlpBufWriter, tx: Transaction, eip155: bool) =
  ## Two-pass version of `encodeUnsignedTransaction` - encode transaction
  ## data in preparation for signing or signature checking.
  ## For signature checking, set `eip155 = tx.isEip155`.
  if tx.txType in TxTyped:
    w.appendRawBytes([uint8(tx.txType)])

  w.withListLen(ww):
    case tx.txType
    of TxLegacy:
      ww.appendTxLegacy(tx, false, eip155)
    of TxEip2930:
      ww.appendTxEip2930(tx, false)
    of TxEip1559:
      ww.appendTxEip1559(tx, false)
    of TxEip4844:
      ww.appendTxEip4844(tx, false)
    of TxEip7702:
      ww.appendTxEip7702(tx, false)
    of TxType5:
      doAssert(false, "appendUnsignedTransaction: Unsupported tx type 5")
    of TxEip8141:
      ww.appendTxEip8141(tx, false)

proc encodeForSigning*(tx: Transaction, eip155: bool): seq[byte] =
  ## Encode transaction data in preparation for signing or signature checking.
  ## For signature checking, set `eip155 = tx.isEip155`
  RlpBuf.withEncoder(w):
    w.appendForSigning(tx, eip155)

func rlpHashForSigning*(tx: Transaction, eip155: bool): Hash32 =
  RlpBuf.withHashBuf(w):
    w.appendForSigning(tx, eip155)

proc readTxLegacy(rlp: var Rlp, tx: var Transaction) {.raises: [RlpError].} =
  tx.txType = TxLegacy
  rlp.consumeList:
    rlp.read(tx.nonce)
    rlp.read(tx.gasPrice)
    rlp.read(tx.gasLimit)
    rlp.read(tx.to)
    rlp.read(tx.value)
    rlp.read(tx.payload)
    rlp.read(tx.V)
    rlp.read(tx.R)
    rlp.read(tx.S)

  if tx.V >= EIP155_CHAIN_ID_OFFSET:
    tx.chainId = ((tx.V - EIP155_CHAIN_ID_OFFSET) div 2).u256

proc readTxEip2930(rlp: var Rlp, tx: var Transaction) {.raises: [RlpError].} =
  tx.txType = TxEip2930
  rlp.consumeList:
    tx.chainId = rlp.read(ChainId)
    rlp.read(tx.nonce)
    rlp.read(tx.gasPrice)
    rlp.read(tx.gasLimit)
    rlp.read(tx.to)
    rlp.read(tx.value)
    rlp.read(tx.payload)
    rlp.read(tx.accessList)
    rlp.read(tx.V)
    rlp.read(tx.R)
    rlp.read(tx.S)

proc readTxEip1559(rlp: var Rlp, tx: var Transaction) {.raises: [RlpError].} =
  tx.txType = TxEip1559
  rlp.consumeList:
    tx.chainId = rlp.read(ChainId)
    rlp.read(tx.nonce)
    rlp.read(tx.maxPriorityFeePerGas)
    rlp.read(tx.maxFeePerGas)
    rlp.read(tx.gasLimit)
    rlp.read(tx.to)
    rlp.read(tx.value)
    rlp.read(tx.payload)
    rlp.read(tx.accessList)
    rlp.read(tx.V)
    rlp.read(tx.R)
    rlp.read(tx.S)

proc readTxEip4844(rlp: var Rlp, tx: var Transaction) {.raises: [RlpError].} =
  tx.txType = TxEip4844
  rlp.consumeList:
    tx.chainId = rlp.read(ChainId)
    rlp.read(tx.nonce)
    rlp.read(tx.maxPriorityFeePerGas)
    rlp.read(tx.maxFeePerGas)
    rlp.read(tx.gasLimit)
    tx.to = Opt.some(rlp.read(Address))
    rlp.read(tx.value)
    rlp.read(tx.payload)
    rlp.read(tx.accessList)
    rlp.read(tx.maxFeePerBlobGas)
    rlp.read(tx.versionedHashes)
    rlp.read(tx.V)
    rlp.read(tx.R)
    rlp.read(tx.S)

func appendForSigning(w: var RlpBufWriter, auth: Authorization) =
  ## Encode authorization data in preparation for signing or signature checking.
  w.append(0x05'u8)
  w.withListLen(ww):
    ww.append(auth.chainId)
    ww.append(auth.address)
    ww.append(auth.nonce)

func encodeForSigning*(auth: Authorization): seq[byte] =
  RlpBuf.withEncoder(w):
    w.appendForSigning(auth)

func rlpHashForSigning*(auth: Authorization): Hash32 =
  RlpBuf.withHashBuf(ww):
    ww.appendForSigning(auth)

proc read*(rlp: var Rlp, T: type Authorization): T {.raises: [RlpError].} =
  rlp.consumeList:
    let
      chainId = rlp.read(ChainId)
      address = rlp.read(Address)
      nonce = rlp.read(AccountNonce)
      yParity = rlp.read(uint8)
      r = rlp.read(UInt256)
      s = rlp.read(UInt256)
  T(chainId: chainId, address: address, nonce: nonce, yParity: yParity, r: r, s: s)

proc readTxEip7702(rlp: var Rlp, tx: var Transaction) {.raises: [RlpError].} =
  tx.txType = TxEip7702
  rlp.consumeList:
    tx.chainId = rlp.read(ChainId)
    rlp.read(tx.nonce)
    rlp.read(tx.maxPriorityFeePerGas)
    rlp.read(tx.maxFeePerGas)
    rlp.read(tx.gasLimit)
    tx.to = Opt.some(rlp.read(Address))
    rlp.read(tx.value)
    rlp.read(tx.payload)
    rlp.read(tx.accessList)
    rlp.read(tx.authorizationList)
    rlp.read(tx.V)
    rlp.read(tx.R)
    rlp.read(tx.S)

proc read*(rlp: var Rlp, T: type TransactionFrame): T {.raises: [RlpError].} =
  rlp.consumeList:
    rlp.read(result.mode)
    rlp.read(result.flags)
    rlp.read(result.target)
    rlp.consumeList:
      rlp.read(result.gasLimit)
      rlp.read(result.stateGasLimit)
    rlp.read(result.value)
    rlp.read(result.data)

proc readTxEip8141(rlp: var Rlp, tx: var Transaction) {.raises: [RlpError].} =
  tx.txType = TxEip8141
  rlp.consumeList:
    tx.chainId = rlp.read(ChainId)
    if rlp.isList and not rlp.isEmpty:
      raise newException(MalformedRlpError, "Frame transaction nonce keys must be empty")
    rlp.read(tx.nonceKeys)
    rlp.read(tx.nonceSeq)
    rlp.read(tx.sender)
    for _ in rlp.items:
      if tx.frames.len == EIP8141_MAX_FRAMES:
        raise newException(MalformedRlpError, "Frame transaction exceeds MAX_FRAMES")
      tx.frames.add rlp.read(TransactionFrame)
    rlp.consumeList:
      rlp.read(tx.maxFeePerGas)
      rlp.read(tx.maxPriorityFeePerGas)
    rlp.read(tx.versionedHashes)

proc readTxType(rlp: var Rlp): TxType {.raises: [RlpError].} =
  if rlp.isList:
    raise newException(
      RlpTypeMismatch, "Transaction type expected, but source RLP is a list"
    )

  # EIP-2718: We MUST decode the first byte as a byte, not `rlp.read(int)`.
  # If decoded with `rlp.read(int)`, bad transaction data (from the network)
  # or even just incorrectly framed data for other reasons fails with
  # any of these misleading error messages:
  # - "Message too large to fit in memory"
  # - "Number encoded with a leading zero"
  # - "Read past the end of the RLP stream"
  # - "Small number encoded in a non-canonical way"
  # - "Attempt to read an Int value past the RLP end"
  # - "The RLP contains a larger than expected Int value"
  if not rlp.isSingleByte:
    if not rlp.hasData:
      raise
        newException(MalformedRlpError, "Transaction expected but source RLP is empty")
    raise newException(
      MalformedRlpError,
      "TypedTransaction type byte is out of range, must be 0x00 to 0x7f",
    )
  let txType = rlp.getByteValue
  rlp.position += 1

  var txVal: TxType
  if checkedEnumAssign(txVal, txType):
    return txVal

  raise newException(
    UnsupportedRlpError,
    "Unsupported TypedTransaction type: " & $txType,
  )

proc readTxPayload(
    rlp: var Rlp, tx: var Transaction, txType: TxType
) {.raises: [RlpError].} =
  case txType
  of TxLegacy:
    raise
      newException(RlpTypeMismatch, "LegacyTransaction should not be wrapped in a list")
  of TxEip2930:
    rlp.readTxEip2930(tx)
  of TxEip1559:
    rlp.readTxEip1559(tx)
  of TxEip4844:
    rlp.readTxEip4844(tx)
  of TxEip7702:
    rlp.readTxEip7702(tx)
  of TxType5:
    raise newException(RlpTypeMismatch,
      "readTxPayload: Unsupported tx type 5")
  of TxEip8141:
    rlp.readTxEip8141(tx)

proc readTxTyped(rlp: var Rlp, tx: var Transaction) {.raises: [RlpError].} =
  let txType = rlp.readTxType()
  rlp.readTxPayload(tx, txType)
  if rlp.hasData:
    raise newException(MalformedRlpError, "Transaction has trailing bytes")

proc read*(rlp: var Rlp, T: type Transaction): T {.raises: [RlpError].} =
  # Individual transactions are encoded and stored as either `RLP([fields..])`
  # for legacy transactions, or `Type || RLP([fields..])`.  Both of these
  # encodings are byte sequences.  The part after `Type` doesn't have to be
  # RLP in theory, but all types so far use RLP.  EIP-2718 covers this.
  if rlp.isList:
    rlp.readTxLegacy(result)
  else:
    rlp.readTxTyped(result)

proc read*(
    rlp: var Rlp, T: (type seq[Transaction]) | (type openArray[Transaction])
): seq[Transaction] {.raises: [RlpError].} =
  # In arrays (sequences), transactions are encoded as either `RLP([fields..])`
  # for legacy transactions, or `RLP(Type || RLP([fields..]))` for all typed
  # transactions to date.  Spot the extra `RLP(..)` blob encoding, to make it
  # valid RLP inside a larger RLP.  EIP-2976 covers this, "Typed Transactions
  # over Gossip", although it's not very clear about the blob encoding.
  #
  # In practice the extra `RLP(..)` applies to all arrays/sequences of
  # transactions.  In principle, all aggregates (objects etc.), but
  # arrays/sequences are enough.  In `eth/65` protocol this is essential for
  # the correct encoding/decoding of `Transactions`, and `NewBlock`,
  # network calls.  We need a type match on both
  # `openArray[Transaction]` and `seq[Transaction]` to catch all cases.
  if not rlp.isList:
    raise newException(
      RlpTypeMismatch, "Transaction list expected, but source RLP is not a list"
    )
  for item in rlp:
    var tx: Transaction
    if item.isList:
      item.readTxLegacy(tx)
    else:
      var rr = rlpFromBytes(rlp.read(seq[byte]))
      rr.readTxTyped(tx)
    result.add tx

proc append*(rlpWriter: var RlpWriter, txs: seq[Transaction] | openArray[Transaction]) =
  # See above about encoding arrays/sequences of transactions.
  rlpWriter.startList(txs.len)
  for tx in txs:
    if tx.txType == TxLegacy:
      rlpWriter.append(tx)
    else:
      when rlpWriter is RlpDefaultWriter | RlpArrayBufWriter:
        rlpWriter.append(rlp.encode(tx))
      else:
        # Typed transactions are wrapped in a blob - encode it in place
        rlpWriter.wrapEncoding(1)
        rlpWriter.append(tx)

template maxLen*(_: type RlpBuf, _: type TxType): int = 1

proc append*(w: var RlpBufWriter, tx: Transaction) =
  ## Encoded as a list of the type-dependent fields - non-legacy transactions
  ## carry the tx type as a detached byte in front of the list (which is why
  ## this type needs its own `append` overload rather than relying on the
  ## generic object `append`).
  if tx.txType in TxTyped:
    # since the tx type is encoded outside the transaction list its
    # encoding cannot be considered a part of the rlp list that encodes
    # the type
    w.appendRawBytes([uint8(tx.txType)])

  w.withListLen(ww):
    ww.appendFields(tx)

proc appendItem*(w: var RlpBufWriter, tx: Transaction) =
  ## The list-item encoding of a transaction - a legacy transaction is
  ## appended as-is, a typed one is wrapped in an extra blob layer
  if tx.txType notin TxTyped:
    w.append(tx)
  else:
    w.appendAsBlob(tx)

import
  eth/keccak/keccak_xkcp

proc computeFrameSignatureHash40*(tx: Transaction): SignatureHash40 =
  ## shake256(0x06 || rlp(elided_tx), 40)
  # TODO: use something similar to rlpHashForSigning but with shake256
  let data = encodeForSigning(tx, true)
  shake256(data, result.data)

proc computeFrameSignatureHash*(tx: Transaction): Hash32 =
  ## The canonical 32-byte signature hash, the first 32 bytes of the 40-byte
  ## signature hash.
  # TODO: use something similar to rlpHashForSigning but with shake256
  let data = encodeForSigning(tx, true)
  shake256(data, result.data)

template computeFrameTransactionHash*(tx: Transaction): Hash32 =
  ## The transaction hash is the signature hash, so that transactions that
  ## differ only in proofs of the same length share it.
  computeFrameSignatureHash(tx)

proc computeTxHash*(tx: Transaction): Hash32 =
  if tx.txType == TxEip8141:
    # EIP-8141: the hash is the signature hash, which covers neither the
    # encoding nor the proofs.
    computeFrameTransactionHash(tx)
  else:
    RlpBuf.computeHash(tx)

template computeWireHash*(tx: Transaction): Hash32 =
  ## The hash that identifies `tx` to peers, in announcements, requests and
  ## wherever a transaction is tracked to decide whether to request, validate
  ## or relay it. For a frame transaction it is the payload hash, as its
  ## transaction hash is shared by variants that differ in their proofs.
  RlpBuf.computeHash(tx)

func computeHashForSigning*(_: type RlpBuf, tx: Transaction, eip155: bool): Hash32 {.deprecated.} =
  tx.rlpHashForSigning(eip155)
