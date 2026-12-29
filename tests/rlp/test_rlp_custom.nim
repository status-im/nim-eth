# eth
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

## Test vectors for the RlpBufWriter (single-pass) API: the RLP-encoded
## output and keccak256 hash of each custom-serialization type, expressed as
## hex strings

{.push raises: [].}
{.used.}

import
  std/strutils,
  stew/[byteutils, arraybuf],
  ../../eth/[rlp, common/eth_types_rlp],
  ../../eth/trie/ordered_trie,
  unittest2

proc `==`(a: ArrayBuf, b: seq): bool =
  a.data() == b

# Check that both encoders produce the exact encoded bytes and hash.
template checkVector(name: string, v: auto, encoded: string, hash: string, checkTrailing: static[bool] = false) =
  checkpoint(name)
  let encBytes = hexToSeqByte(encoded)
  let h = Hash32.fromHex(hash)
  check:
    rlp.encode(v) == encBytes # old encoder
    rlp.getEncodedLength(v) == encBytes.len # old encoder
    rlp.computeRlpHash(v) == h # old encoder
    RlpBuf.encode(v) == encBytes # new encoder
    RlpBuf.len(v) == encBytes.len # new encoder
    RlpBuf.computeHash(v) == h # new encoder
  when checkTrailing:
    type TT = typeof(v)
    let bytesWithTrailing = encBytes & @[1.byte, 0, 0]
    try:
      let z = rlp.decode(bytesWithTrailing, TT)
      check false
    except MalformedRlpError as exc:
      check "has trailing bytes" in exc.msg

template checkVector2(name: string, v: auto, encoded: string, hash: string) =
  checkVector(name, v, encoded, hash, checkTrailing = true)

# Check only the new encoder (for types the old encoder can't handle).
template checkVectorNew(name: string, v: auto, encoded: string, hash: string) =
  checkpoint(name)
  let encBytes = hexToSeqByte(encoded)
  let h = Hash32.fromHex(hash)
  check:
    RlpBuf.encode(v) == encBytes
    RlpBuf.len(v) == encBytes.len
    RlpBuf.computeHash(v) == h

# --- test data -----------------------------------------------------------

const
  recipient = address"095e7baea6a6c7c4c2dfeb977efac326af552d87"
  source = address"0x0000000000000000000000000000000000000001"
  storageKey = default(Bytes32)
  accesses = @[AccessPair(address: source, storageKeys: @[storageKey])]
  abcdef = hexToSeqByte("abcdef")
  digest = hash32"010657f37554c781402a22917dee2f75def7ab966d7b770905398eba3c444014"
  authList = @[
    Authorization(
      chainID: chainId(1),
      address: source,
      nonce: 2.AccountNonce,
      yParity: 3,
      r: 4.u256,
      s: 5.u256,
    )
  ]
  testLog = Log(address: default(Address), topics: @[default(Topic)], data: @[1'u8])

func txLegacy(i: int): Transaction =
  Transaction(
    txType: TxLegacy,
    nonce: i.AccountNonce,
    to: Opt.some recipient,
    gasLimit: 1.GasInt,
    gasPrice: 2.u256,
    payload: abcdef,
    V: 27,
    R: 1234567890.u256,
    S: 9876543210.u256,
  )

func tx2930(i: int): Transaction =
  Transaction(
    txType: TxEip2930,
    chainId: chainId(1),
    nonce: i.AccountNonce,
    to: Opt.some recipient,
    gasLimit: 123457.GasInt,
    gasPrice: 10.u256,
    accessList: accesses,
    payload: abcdef,
    V: 28,
    R: 1234567890.u256,
    S: 9876543210.u256,
  )

func tx1559(i: int): Transaction =
  Transaction(
    txType: TxEip1559,
    chainId: chainId(1),
    nonce: i.AccountNonce,
    to: Opt.some recipient,
    gasLimit: 123457.GasInt,
    maxPriorityFeePerGas: 42.u256,
    maxFeePerGas: 10.u256,
    accessList: accesses,
    payload: abcdef,
    V: 28,
    R: 1234567890.u256,
    S: 9876543210.u256,
  )

func tx4844(i: int): Transaction =
  Transaction(
    txType: TxEip4844,
    chainId: chainId(1),
    nonce: i.AccountNonce,
    to: Opt.some recipient,
    gasLimit: 123457.GasInt,
    maxPriorityFeePerGas: 42.u256,
    maxFeePerGas: 10.u256,
    accessList: accesses,
    payload: abcdef,
    maxFeePerBlobGas: 10000000.u256,
    versionedHashes: @[digest],
    V: 28,
    R: 1234567890.u256,
    S: 9876543210.u256,
  )

func tx7702(i: int): Transaction =
  Transaction(
    txType: TxEip7702,
    chainId: chainId(1),
    nonce: i.AccountNonce,
    to: Opt.some recipient,
    gasLimit: 4.GasInt,
    maxPriorityFeePerGas: 2.u256,
    maxFeePerGas: 3.u256,
    value: 5.u256,
    payload: abcdef,
    accessList: accesses,
    authorizationList: authList,
    V: 28,
    R: 1234567890.u256,
    S: 9876543210.u256,
  )

func tx8141(i: int): Transaction =
  Transaction(
    txType: TxEip8141,
    chainId: chainId(1),
    nonceKeys: @[1.u256, 2.u256],
    nonce: 7'u64,
    sender: source,
    frames: @[
      TransactionFrame(
        mode: 1,
        flags: 2,
        target: Opt.some recipient,
        gasLimit: 100.GasInt,
        stateGasLimit: 200.GasInt,
        value: 5.u256,
        data: abcdef,
      )
    ],
    maxFeePerGas: 10.u256,
    maxPriorityFeePerGas: 42.u256,
    versionedHashes: @[digest],
  )

func frame(targetSome: bool): TransactionFrame =
  TransactionFrame(
    mode: 1,
    flags: 2,
    target:
      if targetSome:
        Opt.some recipient
      else:
        Opt.none(Address),
    gasLimit: 100.GasInt,
    stateGasLimit: 200.GasInt,
    value: 5.u256,
    data: abcdef,
  )

func rec(t: ReceiptType, isHash: bool = false): Receipt =
  if t == Eip8141Receipt:
    Receipt(
      receiptType: t,
      cumulativeGasUsed: 21000.GasInt,
      payer: source,
      frameReceipts: @[
        FrameReceipt(
          status: 1, gasUsed: 100.GasInt, stateGasUsed: 200.GasInt, logs: @[testLog]
        )
      ],
    )
  else:
    Receipt(
      receiptType: t,
      isHash: isHash,
      hash:
        if isHash:
          digest
        else:
          default(Hash32),
      status: not isHash,
      cumulativeGasUsed: 21000.GasInt,
      logsBloom: default(Bloom),
      logs: @[testLog],
    )

func storedRec(t: ReceiptType): StoredReceipt =
  if t == Eip8141Receipt:
    StoredReceipt(
      receiptType: t,
      cumulativeGasUsed: 21000.GasInt,
      payer: source,
      frameReceipts: @[
        FrameReceipt(
          status: 1, gasUsed: 100.GasInt, stateGasUsed: 200.GasInt, logs: @[testLog]
        )
      ],
    )
  else:
    StoredReceipt(
      receiptType: t, status: true, cumulativeGasUsed: 21000.GasInt, logs: @[testLog]
    )

# A synthetic type that overrides appendFields to encode a nested list -
# exercises the appendFields extension point.
type Nested = object
  a: uint64
  b: uint64
  c: string

template isRlpObject*(_: type Nested): bool =
  true

proc appendFields(w: var RlpBufWriter, x: Nested) =
  w.append(x.a)
  w.append((x.b, x.c)) # nested list of two

# --- tests ---------------------------------------------------------------

suite "rlp custom types (RlpBufWriter vectors)":
  test "transactions":
    const
      txLegacyEnc =
        "0xe901020194095e7baea6a6c7c4c2dfeb977efac326af552d878083abcdef1b84499602d285024cb016ea"
      txLegacyHash =
        "0x368e989bb9754115aafb819b4cff607b61d2681654db8dec1084bbe721ef9e76"
      tx2930Enc =
        "0x01f86701010a8301e24194095e7baea6a6c7c4c2dfeb977efac326af552d878083abcdeff838f7940000000000000000000000000000000000000001e1a000000000000000000000000000000000000000000000000000000000000000001c84499602d285024cb016ea"
      tx2930Hash = "0xb756c33fedd315f687835d8a91aa49f4d1b8b3945256acc3a68e5ccaa36c8e3d"
      tx1559Enc =
        "0x02f86801012a0a8301e24194095e7baea6a6c7c4c2dfeb977efac326af552d878083abcdeff838f7940000000000000000000000000000000000000001e1a000000000000000000000000000000000000000000000000000000000000000001c84499602d285024cb016ea"
      tx1559Hash = "0x155231a7c1cee9fc61ba9c9364c9ac05d2f268b34f4483729c47e21ea70d83d6"
      tx4844Enc =
        "0x03f88e01012a0a8301e24194095e7baea6a6c7c4c2dfeb977efac326af552d878083abcdeff838f7940000000000000000000000000000000000000001e1a0000000000000000000000000000000000000000000000000000000000000000083989680e1a0010657f37554c781402a22917dee2f75def7ab966d7b770905398eba3c4440141c84499602d285024cb016ea"
      tx4844Hash = "0xcb5d186ca4c011ffd5c1ed0bd97629f1bed15d4174f750c3bc64134cc9ba38b7"
      tx7702Enc =
        "0x04f881010102030494095e7baea6a6c7c4c2dfeb977efac326af552d870583abcdeff838f7940000000000000000000000000000000000000001e1a00000000000000000000000000000000000000000000000000000000000000000dbda01940000000000000000000000000000000000000001020304051c84499602d285024cb016ea"
      tx7702Hash = "0x1e2273016b744a8e09621320ca7ce4c8cc70c26f81963fa79a5cb03ce537e9a9"
      tx8141Enc =
        "0x06f86101c2010207940000000000000000000000000000000000000001e1e0010294095e7baea6a6c7c4c2dfeb977efac326af552d87c36481c80583abcdefc20a2ae1a0010657f37554c781402a22917dee2f75def7ab966d7b770905398eba3c444014"
      tx8141Hash = "0x55cdf9953108c80869a087f77c692ab445dcf48b668f7415da06dbf5b6caa948"

    checkVector "legacy", txLegacy(1), txLegacyEnc, txLegacyHash
    checkVector "eip2930", tx2930(1), tx2930Enc, tx2930Hash
    checkVector "eip1559", tx1559(1), tx1559Enc, tx1559Hash
    checkVector "eip4844", tx4844(1), tx4844Enc, tx4844Hash
    checkVector "eip7702", tx7702(1), tx7702Enc, tx7702Hash
    checkVector "eip8141", tx8141(1), tx8141Enc, tx8141Hash

  test "authorization":
    const
      authEnc = "0xda0194000000000000000000000000000000000000000102030405"
      authHash = "0x37a9b0d5f00f31ec710af3acc85c40dae82491c5c1afef39838c1361222d161d"
    checkVector "auth", authList[0], authEnc, authHash

  test "frames and signatures":
    const
      frameSomeEnc =
        "0xe0010294095e7baea6a6c7c4c2dfeb977efac326af552d87c36481c80583abcdef"
      frameSomeHash =
        "0x78abf184af2dcf27028e1a5ab78dc0ba774b2145848f0689b1a9feb4b89bfd72"
      frameNoneEnc = "0xcc010280c36481c80583abcdef"
      frameNoneHash =
        "0xb1fa4fa066c571f074495904c46935893f083f86596dd8efe70aad0dcb0b7f42"

    checkVector "frame target some", frame(true), frameSomeEnc, frameSomeHash
    checkVector "frame target none", frame(false), frameNoneEnc, frameNoneHash

  test "eip8141 transaction hash vectors":
    # EIP-8141 `assets/eip-8141/transaction-hash-vectors.json` of the
    # hegota-devnet-0 spec: (name, raw transaction, transaction hash).
    const vectors = [
      ("no-proofs",
        "0x06f85b01c007941111111111111111111111111111111111111111f2cf010380c58301388080808412345678e10280943333333333333333333333333333333333333333c48275308080830080ffce880de0b6b3a7640000843b9aca00c0",
        "0xafa279cff409f933fc1c7551c08bf7ec5f7cc35124f6d8ac62ccb7aa8578aa8d",
        "0xa6fc75ff8908789307deaad9f97335506b5f87088fa8ee5b8118c2cdab720530"),
      ("empty-proof",
        "0x06f8bd01c007941111111111111111111111111111111111111111f893f85f0380942222222222222222222222222222222222222222c4821f408080b84000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000000cf010380c58301388080808412345678e10280943333333333333333333333333333333333333333c48275308080830080ffce880de0b6b3a7640000843b9aca00c0",
        "0xb85ff18cbe43a8cb5b0b8f13429956ae287272d760a5549c45c9a4e2bbd01fc0",
        "0x541643d4b453d56b55d28af72e73a117419a1c92f56fcc8bda6fe024adad612c"),
      ("mixed",
        "0x06f9014301c007941111111111111111111111111111111111111111f8f8f8610380942222222222222222222222222222222222222222c4821f408080b842000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000001f8610380942222222222222222222222222222222222222222c4821f408080b842000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000030002cf010380c58301388080808412345678e10280943333333333333333333333333333333333333333c48275308080830080ffce880de0b6b3a7640000843b9aca00e1a0010657f37554c781402a22917dee2f75def7ab966d7b770905398eba3c444014",
        "0x5fb2c3ef436a2527abd34e64ed6b702be63a93f5da4bb6bbe3f5d02a57926951",
        "0x6898601be8e7b65b833a92ae9141e5cc24e8916950cd2f60a5f49072092ed734"),
      ("replace-sighash-proof",
        "0x06f9014301c007941111111111111111111111111111111111111111f8f8f8610380942222222222222222222222222222222222222222c4821f408080b842000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000002f8610380942222222222222222222222222222222222222222c4821f408080b842000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000030002cf010380c58301388080808412345678e10280943333333333333333333333333333333333333333c48275308080830080ffce880de0b6b3a7640000843b9aca00e1a0010657f37554c781402a22917dee2f75def7ab966d7b770905398eba3c444014",
        "0x009a515fd027aee1c646ae8c573b6596c90a68d6ba27093aede237786d7d7f9e",
        "0x6898601be8e7b65b833a92ae9141e5cc24e8916950cd2f60a5f49072092ed734"),
      ("replace-explicit-proof",
        "0x06f9014301c007941111111111111111111111111111111111111111f8f8f8610380942222222222222222222222222222222222222222c4821f408080b842000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000001f8610380942222222222222222222222222222222222222222c4821f408080b842000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000030001cf010380c58301388080808412345678e10280943333333333333333333333333333333333333333c48275308080830080ffce880de0b6b3a7640000843b9aca00e1a0010657f37554c781402a22917dee2f75def7ab966d7b770905398eba3c444014",
        "0x672d08fc3a4b0386d5291423e7b319d41a3dcfbd98c9228b582920efca215af8",
        "0x6898601be8e7b65b833a92ae9141e5cc24e8916950cd2f60a5f49072092ed734"),
    ]
    for (name, raw, whash, thash) in vectors:
      checkpoint(name)
      let
        encBytes = hexToSeqByte(raw)
        tx = rlp.decode(encBytes, Transaction)
        wireHash = Hash32.fromHex(whash)
        txHash = Hash32.fromHex(thash)
      check:
        rlp.encode(tx) == encBytes
        rlp.computeRlpHash(tx) == wireHash
        RlpBuf.computeHash(tx) == wireHash
        computeWireHash(tx) == wireHash
        computeTxHash(tx) == txHash
        computeFrameTransactionHash(tx) == txHash

  test "receipts":
    const
      recLegacyStatusEnc =
        "0xf9014301825208b9010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000f83af838940000000000000000000000000000000000000000e1a0000000000000000000000000000000000000000000000000000000000000000001"
      recLegacyStatusHash =
        "0xd9d030fcdec1314f3ca45f79002c1b681446d596c8e86804ef95e2a7d1a7d92b"
      recLegacyHashEnc =
        "0xf90163a0010657f37554c781402a22917dee2f75def7ab966d7b770905398eba3c444014825208b9010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000f83af838940000000000000000000000000000000000000000e1a0000000000000000000000000000000000000000000000000000000000000000001"
      recLegacyHashHash =
        "0xdbf7d71216821d3d1dace712492ad790a7b6eea9db65d0294505ee7da1545d4d"
      rec2930Enc =
        "0x01f9014301825208b9010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000f83af838940000000000000000000000000000000000000000e1a0000000000000000000000000000000000000000000000000000000000000000001"
      rec2930Hash = "0x488931d5ab83eb9644166129b9652d0da58ab44bffaa46954fa9526882e073be"
      rec1559Enc =
        "0x02f9014301825208b9010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000f83af838940000000000000000000000000000000000000000e1a0000000000000000000000000000000000000000000000000000000000000000001"
      rec1559Hash = "0x552b19ed16c5fab393a16d534c493ad0956f2c6b0ab1c819ad28eefcd762dc93"
      rec4844Enc =
        "0x03f9014301825208b9010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000f83af838940000000000000000000000000000000000000000e1a0000000000000000000000000000000000000000000000000000000000000000001"
      rec4844Hash = "0x997679cae0c26b5f697d9fb6319241bdfedcbcb6d1b87c2a24e750e377dc846b"
      rec7702Enc =
        "0x04f9014301825208b9010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000f83af838940000000000000000000000000000000000000000e1a0000000000000000000000000000000000000000000000000000000000000000001"
      rec7702Hash = "0xfd097cbe208e0dfb12f761d241002da3d58630a78cada7d6fc395701dce0638d"
      rec8141Enc =
        "0x06f85d825208940000000000000000000000000000000000000001f843f84101c36481c8f83af838940000000000000000000000000000000000000000e1a0000000000000000000000000000000000000000000000000000000000000000001"
      rec8141Hash = "0x3e1777ae00638e92dc0082055c60819735ab227c383dea0c8c9a045fdf177f36"

    checkVector2 "legacy status",
      rec(LegacyReceipt), recLegacyStatusEnc, recLegacyStatusHash
    checkVector2 "legacy hash",
      rec(LegacyReceipt, isHash = true), recLegacyHashEnc, recLegacyHashHash
    checkVector2 "eip2930", rec(Eip2930Receipt), rec2930Enc, rec2930Hash
    checkVector2 "eip1559", rec(Eip1559Receipt), rec1559Enc, rec1559Hash
    checkVector2 "eip4844", rec(Eip4844Receipt), rec4844Enc, rec4844Hash
    checkVector2 "eip7702", rec(Eip7702Receipt), rec7702Enc, rec7702Hash
    checkVector2 "eip8141", rec(Eip8141Receipt), rec8141Enc, rec8141Hash

  test "stored receipts":
    const
      storedLegacyEnc =
        "0xf8418001825208f83af838940000000000000000000000000000000000000000e1a0000000000000000000000000000000000000000000000000000000000000000001"
      storedLegacyHash =
        "0xa1b6b80e8fbae75d352a6ee27d6a835740e9efd6839841e5a5b5387365878914"
      stored1559Enc =
        "0xf8410201825208f83af838940000000000000000000000000000000000000000e1a0000000000000000000000000000000000000000000000000000000000000000001"
      stored1559Hash =
        "0x888d702cc8aee7827779d9fd8af4f8bae9ca67a3bf7e541440bae9842e3285a6"
      stored8141Enc =
        "0xf85e06825208940000000000000000000000000000000000000001f843f84101c36481c8f83af838940000000000000000000000000000000000000000e1a0000000000000000000000000000000000000000000000000000000000000000001"
      stored8141Hash =
        "0x7b98b5fdacecf2751262357284326ffc8e19a25d37b4a9a521ab1411073a54fb"

    checkVector "stored legacy",
      storedRec(LegacyReceipt), storedLegacyEnc, storedLegacyHash
    checkVector "stored eip1559",
      storedRec(Eip1559Receipt), stored1559Enc, stored1559Hash
    checkVector "stored eip8141",
      storedRec(Eip8141Receipt), stored8141Enc, stored8141Hash

  test "frame receipt":
    const
      frameReceiptEnc =
        "0xf84101c36481c8f83af838940000000000000000000000000000000000000000e1a0000000000000000000000000000000000000000000000000000000000000000001"
      frameReceiptHash =
        "0xf01028ffaf26264a02a145fb7d9ce47029df46ebe07eb75fcfeeb46411791bf4"

    checkVector "frame receipt",
      FrameReceipt(
        status: 1, gasUsed: 100.GasInt, stateGasUsed: 200.GasInt, logs: @[testLog]
      ),
      frameReceiptEnc,
      frameReceiptHash

  test "sequences of custom types":
    const
      seqTxEnc =
        "0xf90129e901020194095e7baea6a6c7c4c2dfeb977efac326af552d878083abcdef1b84499602d285024cb016eab86a01f86701020a8301e24194095e7baea6a6c7c4c2dfeb977efac326af552d878083abcdeff838f7940000000000000000000000000000000000000001e1a000000000000000000000000000000000000000000000000000000000000000001c84499602d285024cb016eab89103f88e01032a0a8301e24194095e7baea6a6c7c4c2dfeb977efac326af552d878083abcdeff838f7940000000000000000000000000000000000000001e1a0000000000000000000000000000000000000000000000000000000000000000083989680e1a0010657f37554c781402a22917dee2f75def7ab966d7b770905398eba3c4440141c84499602d285024cb016ea"
      seqTxHash = "0x9f49c71a4b0fb688c6978b6cc19855b880a31902749c89cfb0ba2b6f486393f0"
      seqReceiptsEnc =
        "0xf902f2f9014301825208b9010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000f83af838940000000000000000000000000000000000000000e1a0000000000000000000000000000000000000000000000000000000000000000001b9014702f9014301825208b9010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000f83af838940000000000000000000000000000000000000000e1a0000000000000000000000000000000000000000000000000000000000000000001b86006f85d825208940000000000000000000000000000000000000001f843f84101c36481c8f83af838940000000000000000000000000000000000000000e1a0000000000000000000000000000000000000000000000000000000000000000001"
      seqReceiptsHash =
        "0x72491280c31ea8dbcc763b366942ad170fcdf5eca780108d63d59c458645670e"
      seqStoredEnc =
        "0xf8a3f8418001825208f83af838940000000000000000000000000000000000000000e1a0000000000000000000000000000000000000000000000000000000000000000001f85e06825208940000000000000000000000000000000000000001f843f84101c36481c8f83af838940000000000000000000000000000000000000000e1a0000000000000000000000000000000000000000000000000000000000000000001"
      seqStoredHash =
        "0x8a7a4720f72948d02c29982cfdae521490e46657a9bb88d11eaf39bcc5aed3c9"
    checkVector "seq of tx", @[txLegacy(1), tx2930(2), tx4844(3)], seqTxEnc, seqTxHash
    checkVector "seq of receipts",
      @[rec(LegacyReceipt), rec(Eip1559Receipt), rec(Eip8141Receipt)],
      seqReceiptsEnc,
      seqReceiptsHash
    checkVector "seq of stored",
      @[storedRec(LegacyReceipt), storedRec(Eip8141Receipt)],
      seqStoredEnc,
      seqStoredHash

  test "block hash or number":
    # a case object encoded as a blob - the maxLen override must match the
    # actual encoding size or RlpBuf.encode would overflow the buffer
    const
      bhnHashEnc =
        "0xa0010657f37554c781402a22917dee2f75def7ab966d7b770905398eba3c444014"
      bhnHashHash = "0x400a0a046a0a0140b282eb5d3a73ed02295a49ffe5cd427cc70aaf30559cf809"
      bhnNumberEnc = "0x05"
      bhnNumberHash =
        "0xdbb8d0f4c497851a5043c6363657698cb1387682cac2f786c731f8936109d795"

    checkVector "hash",
      BlockHashOrNumber(isHash: true, hash: digest), bhnHashEnc, bhnHashHash
    checkVector "number",
      BlockHashOrNumber(isHash: false, number: 5.BlockNumber),
      bhnNumberEnc,
      bhnNumberHash

  test "signing encoding":
    # the hash of the unsigned tx (via appendUnsignedTransaction), for both
    # eip155 variants
    template checkSigning(name: string, tx: Transaction, eip155: bool, hash: string) =
      checkpoint(name)
      let h = Hash32.fromHex(hash)

      check:
        rlpHashForSigning(tx, eip155) == h

    const
      signLegacyFalse =
        "0xdda3e2c503e1712e78b504f0bad8834c49c10d98422e880b83b5d26a3e73b5d2"
      signLegacyTrue =
        "0xab664941f52bea956c97fe57f97b2c0cd57b2140b0fa4a957535a6196c7aba04"
      sign2930False =
        "0x9a069d09460e396599aa73a6fbd19a2dbe507e7b0a00f80113538f8bff6874a3"
      sign2930True =
        "0x9a069d09460e396599aa73a6fbd19a2dbe507e7b0a00f80113538f8bff6874a3"
      sign1559False =
        "0x0a1756c4195199e7fd794f62dd8f16f548df8b0b316afa2a548fa653c81d1fd7"
      sign1559True =
        "0x0a1756c4195199e7fd794f62dd8f16f548df8b0b316afa2a548fa653c81d1fd7"
      sign4844False =
        "0x87d88e5c5726fffff72e9373937cd4496b6e4279bba113f17c5e689af53b7862"
      sign4844True =
        "0x87d88e5c5726fffff72e9373937cd4496b6e4279bba113f17c5e689af53b7862"
      sign7702False =
        "0xc920900be649941508d2ffafa14bc4d66f40de2d902a1667a7d347354c496ebd"
      sign7702True =
        "0xc920900be649941508d2ffafa14bc4d66f40de2d902a1667a7d347354c496ebd"
      sign8141False =
        "0x55cdf9953108c80869a087f77c692ab445dcf48b668f7415da06dbf5b6caa948"
      sign8141True =
        "0x55cdf9953108c80869a087f77c692ab445dcf48b668f7415da06dbf5b6caa948"

    checkSigning "legacy eip155=false", txLegacy(1), false, signLegacyFalse
    checkSigning "legacy eip155=true", txLegacy(1), true, signLegacyTrue
    checkSigning "eip2930 eip155=false", tx2930(1), false, sign2930False
    checkSigning "eip2930 eip155=true", tx2930(1), true, sign2930True
    checkSigning "eip1559 eip155=false", tx1559(1), false, sign1559False
    checkSigning "eip1559 eip155=true", tx1559(1), true, sign1559True
    checkSigning "eip4844 eip155=false", tx4844(1), false, sign4844False
    checkSigning "eip4844 eip155=true", tx4844(1), true, sign4844True
    checkSigning "eip7702 eip155=false", tx7702(1), false, sign7702False
    checkSigning "eip7702 eip155=true", tx7702(1), true, sign7702True
    checkSigning "eip8141 eip155=false", tx8141(1), false, sign8141False
    checkSigning "eip8141 eip155=true", tx8141(1), true, sign8141True

  test "appendFields extension point (synthetic type)":
    const
      nestedEnc = "0xc901c7028568656c6c6f"
      nestedHash = "0xa394d6bf4e5f962415f5d799e02adba67a44100e4976377b5b79273e67d0bd69"
      nestedEmptyEnc = "0xc480c28080"
      nestedEmptyHash =
        "0x536d72c2deac4a0b4bcff353930bdb0e5477020895ff6eb06acddfdc8abd8086"
    # the old encoder can't handle the nested list (its static length
    # tracker overflows), so only the new encoder is checked
    checkVectorNew "nested", Nested(a: 1, b: 2, c: "hello"), nestedEnc, nestedHash
    checkVectorNew "nested empty",
      Nested(a: 0, b: 0, c: ""), nestedEmptyEnc, nestedEmptyHash

suite "rlp trie nodes (RlpBufWriter vectors)":
  # `Sh` mirrors the shape of the old `ShortHash` (removed from ordered_trie
  # in favour of `NodeKey`): a fixed 32-byte buffer used as a leaf value
  type Sh = ArrayBuf[32, byte]

  func sh32(seed: byte): Sh =
    var r: Sh
    for i in 0 ..< 32:
      r.add byte(seed.uint8 + uint8(i))
    r

  # The old-API encoding of a trie leaf: a 2-item list of the key path and
  # the blob-wrapped value.
  proc oldLeafHash(keypath: openArray[byte], value: auto): Hash32 =
    var tracker: DynamicRlpLengthTracker
    tracker.initLengthTracker()
    tracker.startList(2)
    tracker.append(keypath)
    tracker.wrapEncoding(1)
    tracker.append(value)
    var hw = initHashWriter(tracker)
    hw.startList(2)
    hw.append(keypath)
    hw.wrapEncoding(1)
    hw.append(value)
    hw.finish()

  template checkLeaf(
      name: string, keypath: ArrayBuf[10, byte], value: auto, hash: string
  ) =
    checkpoint(name)
    var w: RlpBufWriter[RlpHashBuf]
    w.appendLeaf(keypath.data(), value)
    let h = Hash32.fromHex(hash)
    check:
      w.buf.finish() == h # new encoder
      oldLeafHash(keypath.data, value) == h # old encoder

  test "leaf":
    const
      leaf32byte = "0xe949143dc2fa4c366697065d607afa91415a6571e1e3dc0b6abb2723cb40cb5e"
      leafSelfByte =
        "0x6aa28cd2898015f671b34a69929307da6fe4d910e61ed50e6df7c7d0d04aa75c"
      leafEmptyBlob =
        "0x46ffadb030c896a792e50c9487847ff959abff62911e014dfab411cb73e1a0c3"
      leafSingleByte =
        "0xb49de5c9dbf5e0dc3ab8a248e8653b237de5df89692676a6a885f45a4e06902a"
      leafMultiByte =
        "0x617779b000809800adf5b4948a718f4cd5c196c83419da084843fafde0fbecf0"
      leafEmpty = "0x46ffadb030c896a792e50c9487847ff959abff62911e014dfab411cb73e1a0c3"

    var keypath: ArrayBuf[10, byte]
    keypath.add 0x20.byte
    keypath.add 0x01
    keypath.add 0x02

    checkLeaf "32-byte value", keypath, sh32(1), leaf32byte
    checkLeaf "self-encoded byte", keypath, 1'u64, leafSelfByte
    checkLeaf "empty blob", keypath, 0'u64, leafEmptyBlob
    checkLeaf "single byte < 128", keypath, @[5.byte], leafSingleByte
    checkLeaf "multi-byte seq", keypath, @[1.byte, 2, 3], leafMultiByte
    var emptyBytes: seq[byte]
    checkLeaf "empty value", keypath, emptyBytes, leafEmpty

suite "rlp maxLen (compile-time upper bound)":
  # The maxLen of a type must be an upper bound on the size of its RLP
  # encoding, otherwise RlpBuf.encode overflows the preallocated buffer.
  # For types without a dynamic (seq) field it must be >= 0.

  const ff20 = "ff".repeat(20)
  const ff32 = "ff".repeat(32)
  const ff256 = "ff".repeat(256)

  # Check that the maxLen of T is >= 0 and >= the length of the encoding
  # of a maximum-size value of T.
  template checkMaxLen(name: string, T: type, v: auto) =
    checkpoint name
    let ml = RlpBuf.maxLen(T)
    let el = RlpBuf.len(v)
    check:
      el >= 0
      ml >= el

  test "maxLen is an upper bound on the encoded size":
    # For every type with a static maxLen, the maxLen must be >= the
    # length of the encoding of a maximum-size value.
    checkMaxLen "Address", Address, Address(Bytes20.fromHex(ff20))
    checkMaxLen "Hash32", Hash32, Hash32(Bytes32.fromHex(ff32))
    checkMaxLen "VersionedHash", VersionedHash, VersionedHash(Bytes32.fromHex(ff32))
    checkMaxLen "Bloom", Bloom, Bloom(Bytes256.fromHex(ff256))
    checkMaxLen "EthTime", EthTime, EthTime.high
    checkMaxLen "BlockNumber", BlockNumber, BlockNumber.high
    checkMaxLen "GasInt", GasInt, GasInt.high
    checkMaxLen "UInt256", UInt256, UInt256.high
    checkMaxLen "TxType", TxType, TxType.high
    checkMaxLen "ReceiptType", ReceiptType, ReceiptType.high
    checkMaxLen "bool", bool, true
    checkMaxLen "uint8", uint8, uint8.high
    checkMaxLen "uint64", uint64, uint64.high
    checkMaxLen "BlockHashOrNumber",
      BlockHashOrNumber,
      BlockHashOrNumber(isHash: true, hash: Hash32(Bytes32.fromHex(ff32)))
    checkMaxLen "Authorization",
      Authorization,
      Authorization(
        chainId: UInt256.high,
        address: Address(Bytes20.fromHex(ff20)),
        nonce: AccountNonce.high,
        yParity: uint8.high,
        r: UInt256.high,
        s: UInt256.high,
      )

  test "maxLen values":
    # The exact maxLen of the fixed-size types.
    check:
      RlpBuf.maxLen(Address) == 21 # 1 prefix + 20
      RlpBuf.maxLen(Hash32) == 33 # 1 prefix + 32
      RlpBuf.maxLen(VersionedHash) == 33
      RlpBuf.maxLen(Bloom) == 259 # 3 prefix + 256
      RlpBuf.maxLen(EthTime) == 9 # 1 prefix + 8
      RlpBuf.maxLen(BlockNumber) == 9
      RlpBuf.maxLen(GasInt) == 9
      RlpBuf.maxLen(UInt256) == 33
      RlpBuf.maxLen(TxType) == 1
      RlpBuf.maxLen(ReceiptType) == 1
      RlpBuf.maxLen(bool) == 1
      RlpBuf.maxLen(uint8) == 2 # 0x81 + 1
      RlpBuf.maxLen(uint64) == 9
      RlpBuf.maxLen(BlockHashOrNumber) == 33 # the hash branch

  test "types with a seq field have a dynamic maxLen":
    check:
      RlpBuf.maxLen(Transaction) < 0
      RlpBuf.maxLen(Receipt) < 0
      RlpBuf.maxLen(StoredReceipt) < 0
      RlpBuf.maxLen(FrameReceipt) < 0
      RlpBuf.maxLen(TransactionFrame) < 0
      RlpBuf.maxLen(AccessList) < 0
      RlpBuf.maxLen(AccessPair) < 0
      RlpBuf.maxLen(Log) < 0
