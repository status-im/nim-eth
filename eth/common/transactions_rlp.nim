# eth
# Copyright (c) 2024-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [].}

import
  "."/[addresses_rlp, base_rlp, hashes_rlp, transactions],
  ../rlp,
  ../rlp/[length_writer, two_pass_writer, hash_writer]

from stew/objects import checkedEnumAssign
from stew/endians2 import toBytesBE

export addresses_rlp, base_rlp, hashes_rlp, transactions, rlp

proc appendTxLegacy(w: var RlpWriter, tx: Transaction) =
  w.startList(9)
  w.append(tx.nonce)
  w.append(tx.gasPrice)
  w.append(tx.gasLimit)
  w.append(tx.to)
  w.append(tx.value)
  w.append(tx.payload)
  w.append(tx.V)
  w.append(tx.R)
  w.append(tx.S)

proc appendTxEip2930(w: var RlpWriter, tx: Transaction) =
  w.startList(11)
  w.append(tx.chainId)
  w.append(tx.nonce)
  w.append(tx.gasPrice)
  w.append(tx.gasLimit)
  w.append(tx.to)
  w.append(tx.value)
  w.append(tx.payload)
  w.append(tx.accessList)
  w.append(tx.V)
  w.append(tx.R)
  w.append(tx.S)

proc appendTxEip1559(w: var RlpWriter, tx: Transaction) =
  w.startList(12)
  w.append(tx.chainId)
  w.append(tx.nonce)
  w.append(tx.maxPriorityFeePerGas)
  w.append(tx.maxFeePerGas)
  w.append(tx.gasLimit)
  w.append(tx.to)
  w.append(tx.value)
  w.append(tx.payload)
  w.append(tx.accessList)
  w.append(tx.V)
  w.append(tx.R)
  w.append(tx.S)

proc appendTxEip4844(w: var RlpWriter, tx: Transaction) =
  w.startList(14)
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
  w.append(tx.V)
  w.append(tx.R)
  w.append(tx.S)

proc append*(w: var RlpWriter, x: Authorization) =
  w.startList(6)
  w.append(x.chainId)
  w.append(x.address)
  w.append(x.nonce)
  w.append(x.yParity)
  w.append(x.r)
  w.append(x.s)

proc appendTxEip7702(w: var RlpWriter, tx: Transaction) =
  w.startList(13)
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
  w.append(tx.V)
  w.append(tx.R)
  w.append(tx.S)

proc append*(w: var RlpWriter, x: TransactionFrame) =
  w.startList(6)
  w.append(x.mode)
  w.append(x.flags)
  w.append(x.target)
  block:
    w.startList(2)
    w.append(x.gasLimit)
    w.append(x.stateGasLimit)
  w.append(x.value)
  w.append(x.data)

proc appendTxEip8141(w: var RlpWriter, tx: Transaction) =
  w.startList(8)
  w.append(tx.chainId)
  w.append(tx.nonceKeys)
  w.append(tx.nonceSeq)
  w.append(tx.sender)
  w.append(tx.frames)
  w.append(tx.signatures)
  block:
    w.startList(2)
    w.append(tx.maxFeePerGas)
    w.append(tx.maxPriorityFeePerGas)
  w.append(tx.versionedHashes)

proc appendTxPayload(w: var RlpWriter, tx: Transaction) =
  case tx.txType
  of TxLegacy:
    w.appendTxLegacy(tx)
  of TxEip2930:
    w.appendTxEip2930(tx)
  of TxEip1559:
    w.appendTxEip1559(tx)
  of TxEip4844:
    w.appendTxEip4844(tx)
  of TxEip7702:
    w.appendTxEip7702(tx)
  of TxType5:
    doAssert(false, "appendTxPayload: Unsupported tx type 5")
  of TxEip8141:
    w.appendTxEip8141(tx)

proc append*(w: var RlpWriter, tx: Transaction) =
  if tx.txType != TxLegacy:
    # since the tx type is encoded outside the transaction type its encoding
    # cannot be considered a part of the rlp list that encodes the type. Hence
    # we exclude it from affecting the list counters
    w.appendDetached(tx.txType.uint8)
  w.appendTxPayload(tx)

proc rlpEncodeLegacy(w: var RlpWriter, tx: Transaction) =
  w.startList(6)
  w.append(tx.nonce)
  w.append(tx.gasPrice)
  w.append(tx.gasLimit)
  w.append(tx.to)
  w.append(tx.value)
  w.append(tx.payload)

proc rlpEncodeEip155(w: var RlpWriter, tx: Transaction) =
  w.startList(9)
  w.append(tx.nonce)
  w.append(tx.gasPrice)
  w.append(tx.gasLimit)
  w.append(tx.to)
  w.append(tx.value)
  w.append(tx.payload)
  w.append(tx.chainId)
  w.append(0'u8)
  w.append(0'u8)

proc rlpEncodeEip2930(w: var RlpWriter, tx: Transaction) =
  w.appendDetached(uint8(TxEip2930))
  w.startList(8)
  w.append(tx.chainId)
  w.append(tx.nonce)
  w.append(tx.gasPrice)
  w.append(tx.gasLimit)
  w.append(tx.to)
  w.append(tx.value)
  w.append(tx.payload)
  w.append(tx.accessList)

proc rlpEncodeEip1559(w: var RlpWriter, tx: Transaction) =
  w.appendDetached(uint8(TxEip1559))
  w.startList(9)
  w.append(tx.chainId)
  w.append(tx.nonce)
  w.append(tx.maxPriorityFeePerGas)
  w.append(tx.maxFeePerGas)
  w.append(tx.gasLimit)
  w.append(tx.to)
  w.append(tx.value)
  w.append(tx.payload)
  w.append(tx.accessList)

proc rlpEncodeEip4844(w: var RlpWriter, tx: Transaction) =
  w.appendDetached(uint8(TxEip4844))
  w.startList(11)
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

proc rlpEncodeEip7702(w: var RlpWriter, tx: Transaction) =
  w.appendDetached(uint8(TxEip7702))
  w.startList(10)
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

func findOffset(data: openArray[byte]): int =
  for i, c in data:
    if c != 0.byte:
      return i
  doAssert(false, "unreachable code")

proc appendSignature(w: var RlpWriter, sig: FrameSignature) =
  w.startList(4)
  w.append(sig.scheme)
  w.append(sig.signer)
  w.append(sig.msg)
  if sig.msg.len == 0 and sig.signature.len > 0:
    let
      length = sig.signature.len.uint64.toBytesBE
      offset = length.findOffset()
    w.append(length.toOpenArray(offset, length.len-1))
  else:
    w.append(sig.signature)

proc appendSignatures(w: var RlpWriter, sigs: openArray[FrameSignature]) =
  w.startList(sigs.len)
  for sig in sigs:
    w.appendSignature(sig)

proc rlpEncodeEip8141(w: var RlpWriter, tx: Transaction) =
  w.appendDetached(uint8(TxEip8141))
  w.startList(8)
  w.append(tx.chainId)
  w.append(tx.nonceKeys)
  w.append(tx.nonceSeq)
  w.append(tx.sender)
  w.append(tx.frames)
  w.appendSignatures(tx.signatures)
  block:
    w.startList(2)
    w.append(tx.maxFeePerGas)
    w.append(tx.maxPriorityFeePerGas)
  w.append(tx.versionedHashes)

proc encodeUnsignedTransaction*(w: var RlpWriter, tx: Transaction, eip155: bool) =
  ## Encode transaction data in preparation for signing or signature checking.
  ## For signature checking, set `eip155 = tx.isEip155`
  case tx.txType
  of TxLegacy:
    if eip155: w.rlpEncodeEip155(tx) else: w.rlpEncodeLegacy(tx)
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

proc encodeForSigning*(tx: Transaction, eip155: bool): seq[byte] =
  ## Encode transaction data in preparation for signing or signature checking.
  ## For signature checking, set `eip155 = tx.isEip155`
  var tracker: DynamicRlpLengthTracker
  tracker.initLengthTracker()
  tracker.encodeUnsignedTransaction(tx, eip155)
  var writer = initTwoPassWriter(tracker)
  writer.encodeUnsignedTransaction(tx, eip155)
  move(writer.finish)

func rlpHashForSigning*(tx: Transaction, eip155: bool): Hash32 =
  var tracker: DynamicRlpLengthTracker
  tracker.initLengthTracker()
  tracker.encodeUnsignedTransaction(tx, eip155)
  var writer = initHashWriter(tracker)
  writer.encodeUnsignedTransaction(tx, eip155)
  writer.finish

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

func rlpEncodeEip7702(w: var RlpWriter, auth: Authorization) =
  w.append(0x05'u8)
  w.startList(3)
  w.append(auth.chainId)
  w.append(auth.address)
  w.append(auth.nonce)

func encodeUnsignedAuth*(w: var RlpWriter, auth: Authorization) =
  ## Encode authorization data in preparation for signing or signature checking.
  w.rlpEncodeEip7702(auth)

func encodeForSigning*(auth: Authorization): seq[byte] =
  var tracker: DynamicRlpLengthTracker
  tracker.initLengthTracker()
  tracker.encodeUnsignedAuth(auth)
  var writer = initTwoPassWriter(tracker)
  writer.encodeUnsignedAuth(auth)
  move(writer.finish)

func rlpHashForSigning*(auth: Authorization): Hash32 =
  var tracker: DynamicRlpLengthTracker
  tracker.initLengthTracker()
  tracker.encodeUnsignedAuth(auth)
  var writer = initHashWriter(tracker)
  writer.encodeUnsignedAuth(auth)
  writer.finish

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
    rlp.read(tx.nonceKeys)
    rlp.read(tx.nonceSeq)
    rlp.read(tx.sender)
    rlp.read(tx.frames)
    rlp.read(tx.signatures)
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
