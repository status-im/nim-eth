{.push raises: [].}
{.used.}

import
  ../../eth/[rlp, common],
  unittest2

# Optionals in between mandatory fields for the convenience of
# implementation. According to the spec all optionals appear
# after mandatory fields. Moreover, an empty optional field
# cannot and will not appear before a non-empty optional field

type ObjectWithOptionals = object
  a* : uint64
  b* : uint64
  c* : Opt[uint64] # should not count this as optional
  d* : Opt[uint64] # should not count this as optional
  e* : uint64
  f* : uint64
  g* : uint64
  h* : Opt[uint64] # should not count this as optional
  i* : Opt[uint64] # should not count this as optional
  j* : Opt[uint64] # should not count this as optional
  k* : uint64
  l* : Opt[uint64] # should count this as an optional
  m* : Opt[uint64] # should count this as an optional
  n* : Opt[uint64] # should count this as an optional

template isRlpObject*(_: type ObjectWithOptionals): bool =
  true

var 
  objWithEmptyOptional: ObjectWithOptionals
  objWithNonEmptyOptional: ObjectWithOptionals
  objWithNonEmptyTrailingOptionals: ObjectWithOptionals
  objWithEmptyTrailingOptionals: ObjectWithOptionals

objWithNonEmptyOptional.c = Opt.some(0'u64)
objWithNonEmptyOptional.d = Opt.some(0'u64)
objWithNonEmptyOptional.h = Opt.some(0'u64)
objWithNonEmptyOptional.i = Opt.some(0'u64)
objWithNonEmptyOptional.j = Opt.some(0'u64)
objWithNonEmptyOptional.l = Opt.some(0'u64)
objWithNonEmptyOptional.m = Opt.some(0'u64)
objWithNonEmptyOptional.n = Opt.some(0'u64)

objWithNonEmptyTrailingOptionals.l = Opt.some(0'u64)
objWithNonEmptyTrailingOptionals.m = Opt.some(0'u64)
objWithNonEmptyTrailingOptionals.n = Opt.some(0'u64)

objWithEmptyTrailingOptionals.c = Opt.some(0'u64)
objWithEmptyTrailingOptionals.d = Opt.some(0'u64)
objWithEmptyTrailingOptionals.h = Opt.some(0'u64)
objWithEmptyTrailingOptionals.i = Opt.some(0'u64)
objWithEmptyTrailingOptionals.j = Opt.some(0'u64)

suite "test optional fields":
  test "all optionals are empty":
    expect AssertionDefect: # empty non-trailing optionals cannot be encoded
      discard rlp.encode(objWithEmptyOptional)

  test "all optionals are non empty":
    let bytes = rlp.encode(objWithNonEmptyOptional)
    check: bytes.len == 15 # 6 mandatory + 8 optional + prefix

  test "Only trailing optionals are non empty":
    expect AssertionDefect: # empty non-trailing optionals cannot be encoded
      discard rlp.encode(objWithNonEmptyTrailingOptionals)
  
  test "Only trailing optionals are empty":
    let bytes = rlp.encode(objWithEmptyTrailingOptionals)
    check: bytes.len == 12 # 6 mandatory + 5 non trailing + prefix

suite "Opt reader":
  test "Missing value is not accepted":
    var
      r = rlpFromHex("c0")
      v: Opt[uint64]
    r.tryEnterList()
    expect RlpError:
      r.read(v)

  test "List is not accepted as an empty value":
    var
      r = rlpFromHex("c0")
      v: Opt[uint64]
    expect RlpError:
      r.read(v)

  test "Empty list is not mistaken for an empty value":
    var
      r = rlpFromHex("c0")
      v: Opt[seq[uint64]]
    r.read(v)
    check v == Opt.some(newSeq[uint64]())

  test "Decode by type":
    for v in [Opt.some(5'u64), Opt.none(uint64)]:
      check rlp.decode(rlp.encode(v), Opt[uint64]) == v
    check rlp.decode(rlp.encode(@[Opt.some(1'u64), Opt.none(uint64)]), seq[Opt[uint64]]) ==
      @[Opt.some(1'u64), Opt.none(uint64)]
