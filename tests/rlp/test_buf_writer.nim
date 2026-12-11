# eth
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [].}
{.used.}

import
  stew/byteutils,
  results,
  ../../eth/[rlp, common],
  unittest2

type
  Point = object
    x: uint64
    y: uint64

  Segment = object
    a: Point
    b: Point

  Foo = object
    x: uint64
    y: string
    z: seq[uint64]

  Bar = object
    b: string
    f: Foo

  CustomSerialized = object
    customFoo: Foo
    ignored {.rlpIgnore.}: uint64

  TrailingOpt = object
    a: uint64
    b: Opt[uint64]
    c: Opt[uint64]

  MyEnum = enum
    a = 0
    b = 1
    c = 300

  WithEnum = object
    e: MyEnum
    f: bool
    g: uint64

  WithBytes = object
    data: seq[byte]
    n: uint64

  WithAb = object
    ab: ArrayBuf[16, byte]
    n: uint64

  Empty = object
    x {.rlpIgnore.}: uint64

template isRlpObject*(
    _: type[
      Point | Segment | Foo | Bar | CustomSerialized | TrailingOpt | WithEnum | WithBytes |
        WithAb | Empty
    ]
): bool =
  true

proc `==`(a: ArrayBuf, b: seq): bool =
  a.data() == b

proc checkParity[T](name: string, v: T) =
  checkpoint($v)
  check:
    RlpBuf.encode(v) == encode(v)
    RlpBuf.len(v) == getEncodedLength(v)
    RlpBuf.computeHash(v) == computeRlpHash(v)

type
  # An object whose RLP encoding is the single byte `c0` (an empty list). Its
  # `appendItem` hook routes list items through `appendAsBlob`, the same way
  # `Transaction` does for non-legacy transactions.
  BlobWrappedItem = object

template isRlpObject*(_: type BlobWrappedItem): bool = true

proc appendItem*(w: var RlpBufWriter, e: BlobWrappedItem) =
  w.appendAsBlob(e)

type
  # Routes an `array[1, byte]` field through `appendAsBlob` - the single-byte
  # skip rule must see the field's own byte, not a stale `first`.
  SingleByteWrapper = object
    s: string
    blobbed: array[1, byte]

template isRlpObject*(_: type SingleByteWrapper): bool = true

proc appendFields*(w: var RlpBufWriter, x: SingleByteWrapper) =
  w.append(x.s)
  w.appendAsBlob(x.blobbed)

suite "RlpBufWriter":
  test "account (bounded, arraybuf path)":
    checkParity "account",
      Account(nonce: 1, balance: 2'u256,
              storageRoot: zeroHash32, codeHash: zeroHash32)
    checkParity "account max",
      Account(nonce: high(uint64), balance: high(UInt256))

    const ml = RlpBuf.maxLen(Account)
    check ml == 110

  test "nested objects (bounded, arraybuf path)":
    checkParity "point", Point(x: 1, y: 2)
    checkParity "segment",
      Segment(a: Point(x: 1, y: 2), b: Point(x: 3, y: 4))
    checkParity "tuple", (1'u64, 2'u64, 3'u64)
    checkParity "empty object", Empty(x: 5)

  test "objects with seq fields (unbounded, seq path)":
    checkParity "foo", Foo(x: 5, y: "hocus pocus", z: @[100, 200, 300])
    checkParity "bar",
      Bar(b: "abracadabra", f: Foo(x: 5, y: "hocus pocus", z: @[100, 200, 300]))
    checkParity "bytes", WithBytes(data: @[1, 2, 3, 250], n: 4)
    checkParity "bytes empty", WithBytes(data: @[], n: 0)

    const
      mlFoo = RlpBuf.maxLen(Foo)
      mlWithBytes = RlpBuf.maxLen(WithBytes)
    check mlFoo < 0
    check mlWithBytes < 0

  test "custom field serialization":
    checkParity "custom",
      CustomSerialized(customFoo: Foo(x: 10, y: "y", z: @[]), ignored: 5)

  test "trailing optional fields":
    checkParity "all present",
      TrailingOpt(a: 1, b: Opt.some(2'u64), c: Opt.some(3'u64))
    checkParity "all absent", TrailingOpt(a: 1)
    checkParity "partial", TrailingOpt(a: 1, b: Opt.some(2'u64))

  test "enums and bools":
    checkParity "enum", WithEnum(e: MyEnum.c, f: true, g: 0)
    checkParity "enum low", WithEnum(e: MyEnum.a, f: false, g: 1)

  test "integers":
    checkParity "uint64 zero", uint64(0)
    checkParity "uint64 one", uint64(1)
    checkParity "uint64 127", 127'u64
    checkParity "uint64 128", 128'u64
    checkParity "uint64 max", uint64.high
    checkParity "uint256 127", 127'u256
    checkParity "uint256 128", 128'u256
    checkParity "uint256 255", 255'u256
    checkParity "uint256 256", 256'u256
    checkParity "uint256 max", high(UInt256)

    const
      mlU64 = RlpBuf.maxLen(uint64)
      mlU256 = RlpBuf.maxLen(UInt256)
      mlHash = RlpBuf.maxLen(Hash32)
    check mlU64 == 9
    check mlU256 == 33
    check mlHash == 33

  test "blobs":
    checkParity "string", "hello"
    checkParity "string empty", ""
    checkParity "seq of ints", @[1'u64, 2, 3]
    checkParity "seq of bytes", @[1.byte, 2, 3]

    var bigBlob = newSeq[byte](200)
    for i in 0 ..< bigBlob.len:
      bigBlob[i] = byte(i mod 251)
    checkParity "big blob", bigBlob

    proc ones(n: int): seq[byte] =
      result = newSeq[byte](n)
      for i in result.mitems:
        i = 1
    checkParity "blob 55", ones(55)
    checkParity "blob 56", ones(56)
    checkParity "blob 57", ones(57)

    const mlArray = RlpBuf.maxLen(array[16, byte])
    check:
      mlArray == 17

  test "arraybuf fields":
    var ab = ArrayBuf[16, byte]()
    for i in 0 ..< 10:
      ab.add byte(i + 1)
    checkParity "arraybuf field", WithAb(ab: ab, n: 1)

    const
      mlWithAb = RlpBuf.maxLen(WithAb)
      mlAb = RlpBuf.maxLen(ArrayBuf[16, byte])
    check mlWithAb > 0
    check mlAb == 17

  test "many list items":
    var many = newSeq[uint64](100)
    for i in many.mitems:
      i = 1
    checkParity "many items", many

  test "appendAsBlob wraps single-byte list encodings in a blob":
    let v = @[BlobWrappedItem(), BlobWrappedItem()]
    let expected = @[byte 0xc4, 0x81, 0xc0, 0x81, 0xc0]
    check RlpBuf.encode(v) == expected
    check RlpBuf.len(v) == expected.len
    check RlpBuf.computeHash(v) == keccak256(expected)

  test "appendAsBlob of single-byte array field":
    # Regression: the length-pass `appendImpl` for `array[1, byte]` used to
    # skip setting `first`, so `appendAsBlob`'s skip rule read a stale byte
    # from a previous field and emitted `0x00` with a wrong length prefix.
    checkParity "blobbed single byte", SingleByteWrapper(
      s: "\xff", blobbed: [0x05.byte])

static:
  doAssert RlpBuf.maxLen(UInt256) == 33
  doAssert RlpBuf.maxLen(Account) == 110
