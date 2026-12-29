# eth
# Copyright (c) 2024-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [].}

import ./[addresses_rlp, base_rlp, hashes_rlp, receipts, transactions_rlp], ../rlp

from stew/objects import checkedEnumAssign

export addresses_rlp, base_rlp, hashes_rlp, receipts, rlp, transactions_rlp

proc appendFields*(w: var (RlpWriter | RlpBufWriter), rec: FrameReceipt) =
  ## The list content of a frame receipt's encoding - the gas values are
  ## nested in a list of their own.
  mixin append
  w.append(rec.status)
  w.append((rec.gasUsed, rec.stateGasUsed))
  w.append(rec.logs)

proc append*(w: var RlpWriter, rec: FrameReceipt) =
  w.startList(3)
  w.appendFields(rec)

# RLP encoding for Receipt (eth/68)
proc appendFields*(w: var (RlpWriter | RlpBufWriter), rec: Receipt) =
  ## The list content of a receipt's encoding - the type-dependent
  ## fields, without the list marker or the detached type byte.
  mixin append
  if rec.receiptType == Eip8141Receipt:
    w.append(rec.cumulativeGasUsed)
    w.append(rec.payer)
    w.append(rec.frameReceipts)
  else:
    if rec.isHash:
      w.append(rec.hash)
    else:
      w.append(rec.status.uint8)
    w.append(rec.cumulativeGasUsed)
    w.append(rec.logsBloom)
    w.append(rec.logs)

proc append*(w: var RlpWriter, rec: Receipt) =
  doAssert(rec.receiptType != ReceiptType5, "append: Unsupported receipt type 5")
  if rec.receiptType in TypedReceipts:
    w.appendDetached(rec.receiptType.uint8)

  w.startList(if rec.receiptType == Eip8141Receipt: 3 else: 4)
  w.appendFields(rec)

# RLP encoding for StoredReceipt (eth/69)
proc appendFields*(w: var (RlpWriter | RlpBufWriter), rec: StoredReceipt) =
  mixin append
  w.append(rec.receiptType.byte)

  if rec.receiptType == Eip8141Receipt:
    w.append(rec.cumulativeGasUsed)
    w.append(rec.payer)
    w.append(rec.frameReceipts)
  else:
    if rec.isHash:
      w.append(rec.hash)
    else:
      w.append(rec.status.uint8)
    w.append(rec.cumulativeGasUsed)
    w.append(rec.logs)

proc append*(w: var RlpWriter, rec: StoredReceipt) =
  w.startList(4)
  w.appendFields(rec)

proc read*(rlp: var Rlp, T: type FrameReceipt): FrameReceipt {.raises: [RlpError].} =
  rlp.consumeList:
    rlp.read(result.status)
    rlp.consumeList:
      rlp.read(result.gasUsed)
      rlp.read(result.stateGasUsed)
    rlp.read(result.logs)

# Decode legacy receipt (eth/68)
proc readReceiptLegacy(rlp: var Rlp, receipt: var Receipt) {.raises: [RlpError].} =
  receipt.receiptType = LegacyReceipt
  rlp.consumeList:
    if rlp.isBlob and rlp.blobLen in {0, 1}:
      receipt.isHash = false
      receipt.status = rlp.read(bool)
    elif rlp.isBlob and rlp.blobLen == 32:
      receipt.isHash = true
      receipt.hash = rlp.read(Hash32)
    else:
      raise newException(
        RlpTypeMismatch,
        "HashOrStatus expected, but the source RLP is not a blob of right size.",
      )
    rlp.read(receipt.cumulativeGasUsed)
    rlp.read(receipt.logsBloom)
    rlp.read(receipt.logs)

# Decode typed receipt (eth/68)
proc readReceiptTyped(rlp: var Rlp, receipt: var Receipt) {.raises: [RlpError].} =
  if not rlp.hasData:
    raise newException(MalformedRlpError, "Receipt expected but source RLP is empty")
  if not rlp.isSingleByte:
    raise newException(
      MalformedRlpError, "ReceiptType byte is out of range, must be 0x00 to 0x7f"
    )
  let recType = rlp.getByteValue
  rlp.position += 1

  var txVal: ReceiptType
  if checkedEnumAssign(txVal, recType):
    case txVal
    of TypedReceipts:
      receipt.receiptType = txVal
    of ReceiptType5:
      raise newException(UnsupportedRlpError, "Unsupported ReceiptType: " & $recType)
    of LegacyReceipt:
      raise newException(MalformedRlpError, "Invalid ReceiptType: " & $recType)
  else:
    raise newException(UnsupportedRlpError, "Unsupported ReceiptType: " & $recType)

  if txVal == Eip8141Receipt:
    rlp.consumeList:
      rlp.read(receipt.cumulativeGasUsed)
      rlp.read(receipt.payer)
      rlp.read(receipt.frameReceipts)

    if rlp.hasData:
      raise newException(MalformedRlpError, "Frame Transaction Receipt has trailing bytes")
    return

  rlp.consumeList:
    if rlp.isBlob and rlp.blobLen in {0, 1}:
      receipt.isHash = false
      receipt.status = rlp.read(bool)
    elif rlp.isBlob and rlp.blobLen == 32:
      receipt.isHash = true
      receipt.hash = rlp.read(Hash32)
    else:
      raise newException(
        RlpTypeMismatch,
        "HashOrStatus expected, but the source RLP is not a blob of right size.",
      )
    rlp.read(receipt.cumulativeGasUsed)
    rlp.read(receipt.logsBloom)
    rlp.read(receipt.logs)

  if rlp.hasData:
    raise newException(MalformedRlpError, "Receipt has trailing bytes")

# Decode eth/69 StoredReceipt
proc read*(rlp: var Rlp, T: type StoredReceipt): StoredReceipt {.raises: [RlpError].} =
  var rec: StoredReceipt
  rlp.consumeList:
    let txType = rlp.read(uint8)
    if not checkedEnumAssign(rec.receiptType, txType):
      raise newException(UnsupportedRlpError, "Unsupported ReceiptType: " & $txType)

    if rec.receiptType == ReceiptType5:
      raise newException(UnsupportedRlpError, "Unsupported ReceiptType: " & $txType)

    if rec.receiptType == Eip8141Receipt:
      rlp.read(rec.cumulativeGasUsed)
      rlp.read(rec.payer)
      rlp.read(rec.frameReceipts)
    else:
      if rlp.isBlob and rlp.blobLen in {0, 1}:
        rec.isHash = false
        rec.status = rlp.read(bool)
      elif rlp.isBlob and rlp.blobLen == 32:
        rec.isHash = true
        rec.hash = rlp.read(Hash32)
      else:
        raise newException(RlpTypeMismatch, "Expected status or 32-byte hash blob")

      rlp.read(rec.cumulativeGasUsed)
      rlp.read(rec.logs)

  rec

# Decode eth/68 Receipt
proc read*(rlp: var Rlp, T: type Receipt): Receipt {.raises: [RlpError].} =
  var receipt: Receipt
  if rlp.isList:
    rlp.readReceiptLegacy(receipt)
    # readReceiptLegacy also used by read(seq[Receipt])
    # So check for trailing bytes here
    if rlp.hasData:
      raise newException(MalformedRlpError, "Legacy Receipt has trailing bytes")
  else:
    rlp.readReceiptTyped(receipt)
  receipt

# Decode list of eth/68 Receipts
proc read*(
    rlp: var Rlp, T: (type seq[Receipt]) | (type openArray[Receipt])
): seq[Receipt] {.raises: [RlpError].} =
  if not rlp.isList:
    raise newException(
      RlpTypeMismatch, "Receipts list expected, but source RLP is not a list"
    )

  var receipts: seq[Receipt]
  for item in rlp:
    var receipt: Receipt
    if item.isList:
      item.readReceiptLegacy(receipt)
    else:
      var rr = rlpFromBytes(rlp.read(seq[byte]))
      rr.readReceiptTyped(receipt)
    receipts.add receipt

  receipts

# Encode list of eth/68 Receipts
proc append*(w: var RlpWriter, receipts: seq[Receipt] | openArray[Receipt]) =
  w.startList(receipts.len)
  for rec in receipts:
    if rec.receiptType notin TypedReceipts:
      w.append(rec)
    else:
      when w is RlpDefaultWriter | RlpArrayBufWriter:
        w.append(rlp.encode(rec))
      else:
        # Typed receipts are wrapped in a blob - encode it in place
        w.wrapEncoding(1)
        w.append(rec)

proc appendItem*(w: var RlpBufWriter, rec: Receipt) =
  ## The list-item encoding of a receipt - a legacy receipt is appended
  ## as-is, a typed receipt is wrapped in an extra blob layer (this is why
  ## a list of receipts needs its own `appendItem` rather than relying on
  ## the default one).
  if rec.receiptType notin TypedReceipts:
    w.append(rec)
  else:
    w.appendAsBlob(rec)

proc append*(w: var RlpBufWriter, rec: Receipt) =
  ## Encoded as a list of the type-dependent fields - typed receipts carry
  ## the receipt type as a detached byte in front of the list (which is why
  ## this type needs its own `append` overload rather than relying on the
  ## generic object `append`).
  doAssert(rec.receiptType != ReceiptType5, "append: Unsupported receipt type 5")
  if rec.receiptType in TypedReceipts:
    w.appendRawBytes([rec.receiptType.uint8])

  w.withListLen(ww):
    ww.appendFields(rec)

template isRlpObject*(T: type[Log | StoredReceipt | FrameReceipt]): bool =
  true

template maxLen*(_: type RlpBuf, _: type Receipt): int =
  -1
