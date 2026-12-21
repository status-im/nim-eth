{.push raises: [].}

import
  std/sequtils,
  ../../eth/trie/[db, hexary, ordered_trie],
  ../../eth/rlp,
  ../../eth/common/[transactions_rlp, receipts_rlp, blocks_rlp],
  unittest2

{.used.}

let tx = Transaction(
  txType: TxType.TxLegacy,
  chainId: chainId(0),
  nonce: 0,
  gasPrice: 10.u256,
  maxPriorityFeePerGas: 0.u256,
  maxFeePerGas: 0.u256,
  gasLimit: 42949672960.GasInt,
  to: Opt.some address"0x0f572e5295c57f15886f9b263e2f6d2d6c7b5ec6",
  value: u256"0",
  V: uint64(27),
  R: u256"86092867790932602674049739570226219391598990932787676600321317461460784211624",
  S: u256"32602745570769284550099276054202317025917639710803720420722152767517996779074",
)

let tx2 = Transaction(
  txType: TxType.TxEip1559,
  chainId: chainId(1),
  nonce: 0,
  gasPrice: 0.u256,
  maxPriorityFeePerGas: 0.u256,
  maxFeePerGas: 7.u256,
  gasLimit: 100000000.GasInt,
  to: Opt.some address"0x0000000000000000000000000000000000000100",
  payload: toSeq(0'u8 .. 255'u8),
  V: uint64(0),
  R: u256(
    "56247832262823455468856823881508823668838282218082565762357790783193396561053"
  ),
  S: u256(
    "41264676679744500716811770511010812185591177620844949948278128119116121553882"
  ),
)

let rx = Receipt(
  receiptType: TxEip1559,
  isHash: false,
  status: true,
  hash: hash32"0x0000000000000000000000000000000000000000000000000000000000000000",
  cumulativeGasUsed: 21000.GasInt,
)

let rx2 = Receipt(
  receiptType: TxEip4844,
  isHash: false,
  status: true,
  hash: hash32"0x0000000000000000000000000000000000000000000000000000000000000000",
  cumulativeGasUsed: 42000.GasInt,
)

let
  w1 = Withdrawal(
    index: 0'u64,
    validatorIndex: 0'u64,
    address: address"0x0000000000000000000000000000000000000100",
    amount: 0'u64,
  )

  w2 = Withdrawal(
    index: 0'u64,
    validatorIndex: 0'u64,
    address: address"0x0000000000000000000000000000000000000200",
    amount: 0'u64,
  )

  w3 = Withdrawal(
    index: 1'u64,
    validatorIndex: 0'u64,
    address: address"0x0000000000000000000000000000000000000300",
    amount: 1'u64,
  )

  w4 = Withdrawal(
    index: 2'u64,
    validatorIndex: 0'u64,
    address: address"0x0000000000000000000000000000000000000400",
    amount: 18446744073709551615'u64,
  )

suite "OrderedTrie":
  for n in [0, 1, 2, 3, 126, 127, 128, 129, 130, 1000]:
    test "Ordered vs normal trie " & $n:
      let values = block:
        var tmp: seq[uint64]
        for i in 0 .. n:
          tmp.add i.uint64
        tmp

      let b1 = orderedTrieRoot(values)

      let b2 = block:
        var db2 = initHexaryTrie(newMemoryDB())
        for v in values:
          db2.put(RlpBuf.encode(v).data, RlpBuf.encode(v).data)

        db2.rootHash()
      check:
        b1 == b2

  test "Zero-length items - branch node under 32 bytes stored inline":
    let
      items = @[0'u64, 0'u64, 0'u64]
      leaf = @[byte 0xc3, 0x20, 0x81, 0x80]
      leaf0 = @[byte 0xc3, 0x30, 0x81, 0x80]
      smallBranch =
        @[byte 0xd7, 0x80] & leaf & leaf & repeat(byte 0x80, 13) & @[byte 0x80]
      rootRlp =
        @[byte 0xeb] & smallBranch & repeat(byte 0x80, 7) & leaf0 & repeat(byte 0x80, 7) &
        @[byte 0x80]
      b1 = orderedTrieRoot(items)
      b2 = block:
        var db2 = initHexaryTrie(newMemoryDB())
        for i, v in items:
          db2.put(RlpBuf.encode(uint64 i).data, RlpBuf.encode(v).data)
        db2.rootHash()

    check:
      smallBranch.len < 32
      rootRlp.len == 44
      b1 == b2
      # The hand-computed root proves the 24-byte sub-branch was stored
      # inline; had it been replaced by its keccak256 the root would differ.
      b1 == keccak256(rootRlp)

  test "Zero-length items - maximal value encoding fills the value writer":
    let
      items = @[newSeq[byte](27), newSeq[byte](27)]
      b1 = orderedTrieRoot(items)
      b2 = block:
        var db2 = initHexaryTrie(newMemoryDB())
        for i, v in items:
          db2.put(RlpBuf.encode(uint64 i).data, RlpBuf.encode(v))
        db2.rootHash()

    check b1 == b2

  test "Transaction Trie - interleaved lists and wrappings":
    let
      txs = @[tx]
      root = hash32"0x3d2502c9090ceb3253140d96a5fa1b0f699a26c70aa798e7eb219c15571bef31"

    check orderedTrieRoot(txs) == root

  test "Transaction Trie - interleaved lists and wrappings with ignored item":
    let
      txs2 = @[tx2]
      root2 = hash32"0xa22e4570f1ca6c1dfd5f8651d19d91c9af0396b5426637a76c028f5c0e71610f"

    check orderedTrieRoot(txs2) == root2

  test "Receipt Trie":
    let
      rxs = @[rx, rx2]
      rxRoot =
        hash32"0xe18bcf626336785eeb28b571dbd41ffd7abf49de089e4aa71c3cd96720c5ca3a"

    check orderedTrieRoot(rxs) == rxRoot

  test "Withdrawals Trie":
    let
      wRoot = hash32"0x8ef2a68d571f1ca21e12010d4066dd80a304c350ca9865e1f8ee28c1b0ac69ee"
      withdrawals = @[w1, w2, w3, w4]

    check orderedTrieRoot(withdrawals) == wRoot
