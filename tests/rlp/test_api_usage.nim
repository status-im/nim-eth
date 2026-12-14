# eth
# Copyright (c) 2019-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [].}
{.used.}

import
  std/[algorithm, strutils],
  unittest2,
  stew/byteutils,
  ../../eth/[common, rlp]

proc q(s: string): string = "\"" & s & "\""
proc i(s: string): string = s.replace(" ").replace("\n")
proc inspectMatch(r: Rlp, s: string): bool {.raises: [RlpError].} = r.inspect.i == s.i

proc test_blockBodyTranscode() {.raises: [RlpError].} =
  ## RLP encode/decode a list of `BlockBody` objects. Note that there is/was a
  ## problem in `eth/common/eth_types_rlp.append()` for `BlockBody` encoding.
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

  let trBlkSeq = blkSeq.encode.decode(typeof blkSeq)

  check trBlkSeq.len == blkSeq.len
  for n in 0 ..< min(trBlkSeq.len, trBlkSeq.len):
    check (n, trBlkSeq[n]) == (n, blkSeq[n])

suite "test api usage":
  test "empty bytes are not a proper RLP":
    var rlp = rlpFromBytes seq[byte](@[])

    check:
      not rlp.hasData
      not rlp.isBlob
      not rlp.isList
      not rlp.isEmpty

    expect MalformedRlpError:
      rlp.skipElem

  test "you cannot finish a list without appending enough elements":
    var writer = initRlpList(3)
    writer.append "foo"
    writer.append "bar"

    expect AssertionDefect:
      discard writer.finish

  test "encode/decode object":
    type
      MyEnum = enum
        foo,
        bar

      MyObj = object
        a: array[3, char]
        b: uint64
        c: MyEnum

      IntObj = object
        v: int

    var input: MyObj
    input.a = ['e', 't', 'h']
    input.b = 63
    input.c = bar


    var writer = initRlpWriter()
    writer.append(input)

    check:
      not compiles(writer.append(default(IntObj)))

    let bytes = writer.finish()
    var rlp = rlpFromBytes(bytes)

    var output = rlp.read(MyObj)
    check:
      input == output

  test "encode and decode lists":
    var writer = initRlpList(3)
    writer.append "foo"
    writer.append ["bar", "baz"]
    writer.append [uint64 30, 40, 50]

    var
      bytes = writer.finish
      rlp = rlpFromBytes bytes

    check:
      bytes.toHex == "d183666f6fc8836261728362617ac31e2832"
      rlp.inspectMatch """
        {
          "foo"
          {
            "bar"
            "baz"
          }
          {
            byte 30
            byte 40
            byte 50
          }
        }
      """

    bytes = encodeList(uint64 6000,
                      "Lorem ipsum dolor sit amet",
                      "Donec ligula tortor, egestas eu est vitae")

    rlp = rlpFromBytes bytes
    check:
      rlp.listLen == 3
      rlp.listElem(0).toInt(uint64) == 6000
      rlp.listElem(1).toString == "Lorem ipsum dolor sit amet"
      rlp.listElem(2).toString == "Donec ligula tortor, egestas eu est vitae"

    # test creating RLPs from other RLPs
    var list = rlpFromBytes encodeList(rlp.listElem(1), rlp.listElem(0))

    # test that iteration with enterList/skipElem works as expected
    doAssert list.enterList # We already know that we are working with a list
    check list.toString == "Lorem ipsum dolor sit amet"
    list.skipElem

    check list.toInt(uint32) == 6000.uint32
    var intVar: uint32
    list >> intVar
    check intVar == 6000

    check(not list.hasData)
    expect MalformedRlpError: list.skipElem

  test "list accessors on a non-list raise RlpError":
    var rlp = rlpFromHex("83616263")
    expect RlpTypeMismatch:
      for _ in rlp:
        discard
    expect RlpTypeMismatch:
      discard rlp.listElem(0)

  test "encode and decode block body":
    test_blockBodyTranscode()

  test "toBytes":
    let rlp = rlpFromHex("f2cb847f000001827666827666a040ef02798f211da2e8173d37f255be908871ae65060dbb2f77fb29c0421447f4845ab90b50")
    let tok = rlp.listElem(1).toBytes()
    check:
      tok.len == 32
      tok.toHex == "40ef02798f211da2e8173d37f255be908871ae65060dbb2f77fb29c0421447f4"

  test "nested lists":
    let listBytes = encode([[uint64 1, 2, 3], [uint64 5, 6, 7]])
    let listRlp = rlpFromBytes listBytes
    let sublistRlp0 = listRlp.listElem(0)
    let sublistRlp1 = listRlp.listElem(1)
    check sublistRlp0.listElem(0).toInt(uint64) == 1
    check sublistRlp0.listElem(1).toInt(uint64) == 2
    check sublistRlp0.listElem(2).toInt(uint64) == 3
    check sublistRlp1.listElem(0).toInt(uint64) == 5
    check sublistRlp1.listElem(1).toInt(uint64) == 6
    check sublistRlp1.listElem(2).toInt(uint64) == 7

  test "encoding length":
    let listBytes = encode([uint64 1,2,3,4,5])
    let listRlp = rlpFromBytes listBytes
    check listRlp.listLen == 5

    let emptyListBytes = encode ""
    check emptyListBytes.len == 1
    let emptyListRlp = rlpFromBytes emptyListBytes
    check emptyListRlp.blobLen == 0

  test "basic decoding":
    var rlp1 = rlpFromHex("856d6f6f7365")
    var rlp2 = rlpFromHex("0x856d6f6f7365")

    check:
      rlp1.inspect == q"moose"
      rlp2.inspect == q"moose"

  test "malformed/truncated RLP":
    var rlp = rlpFromHex("b8056d6f6f7365")
    expect MalformedRlpError:
      discard rlp.inspect

  test "malformed lists are not reported as type mismatches":
    for hex in ["c501", "f80101", ""]:
      checkpoint hex
      var r = rlpFromHex(hex)
      expect MalformedRlpError:
        r.tryEnterList()
    var r = rlpFromHex("83616263")
    expect RlpTypeMismatch:
      r.tryEnterList()

  test "positions outside of the input are rejected":
    for position in [-1, 3, 4]:
      checkpoint $position
      var r = rlpFromHex("c20102")
      r.position = position
      expect MalformedRlpError:
        r.skipElem()

  test "validate accepts well-formed RLP":
    for hex in [
      "05", "80", "c0", "c101", "c20102", "c0c0", "c180", "c3c20101",
      "c4c3c001c0", "c783616263c20102", "820102c0", "b838" & "11".repeat(56),
    ]:
      checkpoint hex
      rlpFromHex(hex).validate()

  test "validate rejects malformed RLP":
    for hex in [
      "", "81", "8105", "b800", "b80100", "c1", "c501", "f80101", "00c1",
      "c3c0c9401d", "c1c20102", "c2c3010203", "c2c3", "c3c28102", "c28201",
      "c20102ff",
    ]:
      checkpoint hex
      expect MalformedRlpError:
        rlpFromHex(hex).validate()

  test "validate does not recurse for nested lists":
    # A list in a list in a list... one hundred thousand deep, written from the
    # inside out and reversed at the end
    var data = @[byte 0xc0]
    for _ in 0 ..< 100_000:
      var size = data.len
      if size < 56:
        data.add byte(0xc0 + size)
      else:
        var lenBytes = 0
        while size > 0:
          data.add byte(size and 0xff)
          size = size shr 8
          inc lenBytes
        data.add byte(0xf7 + lenBytes)
    data.reverse()
    rlpFromBytes(data).validate()

  test "validate positions outside of the input are rejected":
    for position in [-1, 3, 4]:
      checkpoint $position
      var r = rlpFromHex("c20102")
      r.position = position
      expect MalformedRlpError:
        r.validate()

  test "consumeList rejects non-lists and malformed lists":
    var r = rlpFromHex("83616263")
    expect RlpTypeMismatch:
      r.consumeList:
        discard
    r = rlpFromHex("c501")
    expect MalformedRlpError:
      r.consumeList:
        discard

  test "consumeList requires exactly the list elements":
    var r = rlpFromHex("c20102")
    r.consumeList:
      check:
        r.read(uint8) == 1
        r.read(uint8) == 2
    r = rlpFromHex("c20102")
    expect MalformedRlpError:
      r.consumeList:
        discard r.read(uint8)
    r = rlpFromHex("c10102")
    expect MalformedRlpError:
      r.consumeList:
        discard r.read(uint8)
        discard r.read(uint8)

  test "consumeList can ignore additional list elements":
    var r = rlpFromHex("c301020304")
    r.consumeList(RlpListMode.IgnoreAdditionalElements):
      check r.read(uint8) == 1
    check r.read(uint8) == 4
    r = rlpFromHex("c10102")
    expect MalformedRlpError:
      r.consumeList(RlpListMode.IgnoreAdditionalElements):
        discard r.read(uint8)
        discard r.read(uint8)
    r = rlpFromHex("c2018180")
    expect MalformedRlpError:
      r.consumeList(RlpListMode.IgnoreAdditionalElements):
        discard r.read(uint8)

  test "encode byte arrays":
    var b1 = [byte(1), 2, 5, 7, 8]
    var b2 = [byte(6), 8, 12, 123]
    var b3 = @[byte(122), 56, 65, 12]

    let rlp = rlpFromBytes(encode((b1, b2, b3)))
    check:
      rlp.listLen == 3
      rlp.listElem(0).toBytes() == b1
      rlp.listElem(1).toBytes() == b2
      rlp.listElem(2).toBytes() == b3

      # The first byte here is the length of the datum (132 - 128 => 4)
      $(rlp.listElem(1).rawData) == "[132, 6, 8, 12, 123]"

  test "empty byte arrays":
    var
      rlp = rlpFromBytes rlp.encode("")
      b = rlp.toBytes
    check $b == "@[]"

  test "blobView":
    var
      rlp = rlpFromBytes(encode(([byte 1, 2, 5], @[byte 0x7f], "", @[1'u64])))
      views: seq[seq[byte]]
    for elem in rlp:
      if elem.isBlob:
        views.add @(elem.blobView)
        check @(elem.blobView) == elem.toBytes()
      else:
        expect RlpTypeMismatch:
          discard @(elem.blobView)
    check views == @[@[byte 1, 2, 5], @[byte 0x7f], @[]]

  test "invalid enum":
    type
      MyEnum = enum
        foo = 0x00,
        bar = 0x01

    var writer = initRlpWriter()
    writer.append(byte 1) # valid
    writer.append(byte 2) # invalid
    writer.append(cast[uint64](-1)) # invalid
    let bytes = writer.finish()
    var rlp = rlpFromBytes(bytes)

    check rlp.read(MyEnum) == bar

    expect RlpTypeMismatch:
      discard rlp.read(MyEnum)
    rlp.skipElem()

    expect RlpTypeMismatch:
      discard rlp.read(MyEnum)

  test "invalid enum - enum with hole":
    type
      MyEnum = enum
        foo = 0x00,
        bar = 0x01,
        baz = 0x0100

    var writer = initRlpWriter()
    writer.append(1'u64) # valid
    writer.append(2'u64) # invalid - enum hole value
    writer.append(256'u64) # valid
    writer.append(257'u64) # invalid - too large
    let bytes = writer.finish()
    var rlp = rlpFromBytes(bytes)

    check rlp.read(MyEnum) == bar

    expect RlpTypeMismatch:
      discard rlp.read(MyEnum)
    rlp.skipElem()

    check rlp.read(MyEnum) == baz

    expect RlpTypeMismatch:
      discard rlp.read(MyEnum)
    rlp.skipElem()

  test "enums with negative values are not supported":
    type
      MyEnum = enum
        neg = -1,
        zero = 0

    check:
      not compiles(rlp.encode(neg))
      not compiles(rlp.decode(@[byte 0x80], MyEnum))

  test "encodeInt basics":
    for i in [uint64 0, 1, 10, 100, 1000, uint64.high]:
      check:
        encode(i) == encodeInt(i).data()

  test "encodeToArrayBuf - uint64":
    for i in [uint64 0, 1, 10, 100, 1000, uint64.high]:
      var writer = RlpArrayBufWriter[9]()
      writer.append(i)

      check writer.finish() == encodeInt(i).data()

  test "encodeToArrayBuf - UInt256":
    for i in [uint64 0, 1, 10, 100, 1000, uint64.high]:
      var writer = RlpArrayBufWriter[33]()
      writer.append(i)

      check:
        writer.finish() == encode(i.u256)

  test "encodeToArrayBuf - Account":
    for i in [uint64 0, 1, 10, 100, 1000, uint64.high]:
      let acc = Account(
        nonce: i.uint64,
        balance: i.u256,
        storageRoot: default(Hash32),
        codeHash: default(Hash32)
      )

      var writer = RlpArrayBufWriter[111]()
      writer.append(acc)

      check:
        writer.finish() == encode(acc)

  test "integers with leading zeros are not accepted":
    for hex in ["00", "8200ff", "880000000000000001"]:
      checkpoint hex
      expect MalformedRlpError:
        discard rlp.decode(hexToSeqByte(hex), uint64)
      expect MalformedRlpError:
        discard rlp.decode(hexToSeqByte(hex), UInt256)

  test "booleans other than 0 and 1 are not accepted":
    check:
      rlp.decode(hexToSeqByte("80"), bool) == false
      rlp.decode(hexToSeqByte("01"), bool) == true
    expect RlpTypeMismatch:
      discard rlp.decode(hexToSeqByte("02"), bool)
