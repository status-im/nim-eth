# eth
# Copyright (c) 2019-2025 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [].}
{.used.}

import
  ../../eth/[rlp, common],
  unittest2

const
  accesses  = @[AccessPair(
    address: address"0x0000000000000000000000000000000000000001",
    storageKeys: @[default(Bytes32)]
  )]

let myTx = Transaction(
  txType:     TxEip1559,
  chainId:    chainId(1),
  nonce:      0.AccountNonce,
  gasLimit:   123457.GasInt,
  maxPriorityFeePerGas: 42.u256,
  maxFeePerGas: 10.u256,
  accessList: accesses
)

let blkSeq = @[
  BlockBody(
    transactions: @[
      Transaction(nonce: 1)]),
  BlockBody(
    uncles: @[Header(nonce: Bytes8([0x20u8,0,0,0,0,0,0,0]))]),
  BlockBody(),
  BlockBody(
    transactions: @[
      Transaction(nonce: 3),
      Transaction(nonce: 4)])]

proc encodeAndHash[T](v: T): Hash32 =
  var writer = initRlpWriter()

  writer.append(v)

  keccak256(writer.finish())

suite "test simulatneous encoding and hashing using hash writer":
  test "sanity check - Transaction":
    let hashedTx = encodeAndHash(myTx)
    # sigh, since TxEip8141, tx hash is not computed using computeRlpHash
    # anymore, although it still works for older tx types.
    #check rlp.computeRlpHash(myTx) == hashedTx
  test "sanity check - Transaction":
    let hashedBlockSeq = encodeAndHash(blkSeq)
    check rlp.computeRlpHash(blkSeq) == hashedBlockSeq
