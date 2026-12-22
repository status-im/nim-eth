# Nimbus
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [].}
{.used.}

import
  std/sequtils,
  pkg/results,
  unittest2,
  ../../eth/common/hashes,
  ../../eth/trie/nodekeys_rlp

# `NodeKeySize` (32) and the `NodeKeyBuf` hashing block size (136) are private
# to the nodekeys module, so the tests spell out the intended values
const HashPrefix = 0xa0'u8

func bytes(n: int): seq[byte] =
  result = newSeq[byte](n)
  for i in 0 ..< n:
    result[i] = byte(i and 0xff)

func shortLink(n: int): seq[byte] =
  ## A valid inline node link of length `n`: a list header `0xbf + n` so that
  ## `NodeKey.len` reads the length back as `n`
  result = bytes(n)
  result[0] = byte(0xbf + n)

func hashLink(h: Hash32): array[33, byte] =
  ## The `0xa0`-prefixed RLP link form of a hash
  result[0] = HashPrefix
  for i in 0 ..< 32:
    result[1 + i] = h.data[i]

func concat(chunks: openArray[seq[byte]]): seq[byte] =
  for c in chunks:
    result.add c

func drive(chunks: openArray[seq[byte]]): NodeKey =
  ## Feed `chunks` through a `NodeKeyBuf` and return the resulting key
  var b = NodeKeyBuf()
  for c in chunks:
    b.writeBytes(c)
  b.finish()

suite "NodeKey":
  test "void key":
    let k = NodeKey()
    check:
      k.len == 0
      k.data.len == 0
      k.rlpData.toSeq == [0x80'u8]
      k.to(Hash32) == emptyRoot

  test "void key round-trips through Hash32":
    check emptyRoot.to(NodeKey).len == 0
    # a non-empty hash does not collapse to the void key
    check keccak256(bytes(3)).to(NodeKey).len == 32

  test "short keys are stored inline":
    let s = [0xc2'u8, 0x80'u8, 0x80'u8]
    let k = NodeKey.fromBytes(s)[]
    check:
      k.len == 3
      k.data.toSeq == s.toSeq
      k.rlpData.toSeq == s.toSeq
      k.to(Hash32) == keccak256(s)

  test "inline length boundaries":
    # a 2-byte list falls below the minimum - rejected
    let lo = [0xc1'u8, 0x00'u8]
    check NodeKey.fromBytes(lo).isNone()
    # shortest inline link: 3 bytes, header 0xc2 == 0xbf + 3
    let s = [0xc2'u8, 0x80'u8, 0x80'u8]
    check NodeKey.fromBytes(s)[].len == 3
    # longest inline link: 31 bytes, header 0xde == 0xbf + 31
    var hi = bytes(31)
    hi[0] = 0xde'u8
    check NodeKey.fromBytes(hi)[].len == 31
    # 32 bytes is not an inline link - it is taken as a hash as-is
    var over = bytes(32)
    over[0] = 0xdf'u8
    let hk = NodeKey.fromBytes(over)[]
    check:
      hk.len == 32
      hk.isHash()
      hk.data.toSeq == over
      hk.to(Hash32) == Hash32.copyFrom(over)

  test "hash keys round-trip":
    let h = keccak256(bytes(7))
    let k = h.to(NodeKey)
    check:
      k.len == 32
      k.isHash()
      k.data.toSeq == h.data.toSeq
      k.rlpData.toSeq == hashLink(h).toSeq
      k.to(Hash32) == h

  test "fromBytes accepts bare hashes and rejects malformed input":
    let h = keccak256(bytes(7))
    check NodeKey.fromBytes(h.data)[].to(Hash32) == h
    let empty: seq[byte] = @[]
    check NodeKey.fromBytes(empty)[].len == 0
    check NodeKey.fromBytes([0xc0'u8]).isNone()
    check NodeKey.fromBytes([0xc5'u8, 0x01, 0x02]).isNone()
    # the 0xa0-prefixed form belongs to fromRlpBytes, not fromBytes
    check NodeKey.fromBytes(hashLink(h)).isNone()

  test "fromRlpBytes accepts the RLP form of a node link":
    let h = keccak256(bytes(7))
    check NodeKey.fromRlpBytes(hashLink(h))[].to(Hash32) == h
    let s = [0xc2'u8, 0x80'u8, 0x80'u8]
    check NodeKey.fromRlpBytes(s)[].len == 3
    check NodeKey.fromRlpBytes([0x80'u8])[].len == 0
    # a bare 32-byte hash is not in RLP form
    check NodeKey.fromRlpBytes(h.data).isNone()

  test "read round-trips with the RlpBuf writer":
    let h = keccak256(bytes(7))
    let s = [0xc2'u8, 0x80'u8, 0x80'u8]
    var short31 = bytes(31)
    short31[0] = 0xde'u8
    let keys = @[
      NodeKey(), # void
      NodeKey.fromBytes(s)[], # short
      NodeKey.fromBytes(short31)[], # longest short
      h.to(NodeKey), # hash
      digestTo(bytes(32), NodeKey)[], # hashed node
    ]
    let encoded = RlpBuf.encode(keys)
    let r = rlpFromBytes(encoded)
    check r.listLen == keys.len
    for i in 0 ..< keys.len:
      var elem = r.listElem(i)
      check elem.read(NodeKey) == keys[i]

  test "read decodes node links and advances the cursor":
    let h = keccak256(bytes(7))
    var r = rlpFromBytes(@[0x80'u8, 0xc2'u8, 0x80'u8, 0x80'u8])
    # void and an inline list, back to back
    check r.read(NodeKey) == NodeKey()
    check r.read(NodeKey).len == 3
    check not r.hasData()
    # the 0xa0-prefixed hash form
    var rh = rlpFromBytes(@[0xa0'u8] & h.data.toSeq)
    check rh.read(NodeKey) == h.to(NodeKey)
    check not rh.hasData()

  test "read rejects items that are not node links":
    # a blob is not a node link
    var r = rlpFromBytes(@[0x83'u8, 0x01'u8, 0x02'u8])
    expect MalformedRlpError:
      discard r.read(NodeKey)
    # neither is a single-byte integer
    var r2 = rlpFromBytes(@[0x05'u8])
    expect MalformedRlpError:
      discard r2.read(NodeKey)

  test "digestTo handles void, short, and hashed inputs":
    let empty: seq[byte] = @[]
    check digestTo(empty, NodeKey)[].len == 0
    let s = [0xc2'u8, 0x80'u8, 0x80'u8]
    check digestTo(s, NodeKey)[].len == 3
    var short31 = bytes(31)
    short31[0] = 0xde'u8
    check digestTo(short31, NodeKey)[].len == 31
    let long32 = bytes(32)
    let k32 = digestTo(long32, NodeKey)[]
    check:
      k32.len == 32
      k32.to(Hash32) == keccak256(long32)
    # an empty list and a mismatched header are not valid nodes
    check digestTo([0xc0'u8], NodeKey).isNone()
    check digestTo([0xc5'u8, 0x01, 0x02], NodeKey).isNone()

  test "equality and hashing":
    let s = [0xc2'u8, 0x80'u8, 0x80'u8]
    let a = NodeKey.fromBytes(s)[]
    let b = digestTo(s, NodeKey)[]
    check a == b
    check hash(a) == hash(b)
    check NodeKey() == NodeKey()
    check not (NodeKey() == a)
    check not (a == keccak256(bytes(7)).to(NodeKey))

suite "NodeKeyBuf":
  test "small encodings stay inline":
    for n in [2, 5, 15, 31]:
      let data = shortLink(n)
      let k = drive([data])
      check:
        k.len == n
        k.data.toSeq == data
        k.rlpData.toSeq == data

  test "the 32 byte threshold switches to hashing":
    check drive([shortLink(31)]).len == 31
    let over = drive([bytes(32)])
    check:
      over.len == 32
      over.isHash()
      over.to(Hash32) == keccak256(bytes(32))
      over.data.toSeq == keccak256(bytes(32)).data.toSeq
    check drive([bytes(33)]).to(Hash32) == keccak256(bytes(33))

  test "multi-write accumulation across the 32 byte threshold":
    # totals below 32 stay inline no matter how the writes are split - the
    # inline decision in `finish` relies on all bytes still being in the buf
    let link31 = shortLink(31)
    let inline = drive([link31[0 ..< 16], link31[16 ..< 31]])
    check:
      inline.len == 31
      not inline.isHash()
      inline.data.toSeq == link31
      inline.rlpData.toSeq == link31
    let link30 = shortLink(30)
    let threes = drive([link30[0 ..< 10], link30[10 ..< 20], link30[20 ..< 30]])
    check:
      threes.len == 30
      not threes.isHash()
      threes.data.toSeq == link30
    # an empty write is a no-op in the inline regime
    let nothing: seq[byte] = @[]
    check drive([nothing, link31]).len == 31
    # totals of 32 or more are hashed, even when no single write crosses
    # the threshold on its own
    check drive([bytes(16), bytes(16)]).to(Hash32) ==
      keccak256(concat([bytes(16), bytes(16)]))
    check drive([link31, bytes(1)]).to(Hash32) == keccak256(concat([link31, bytes(1)]))

  test "block buffer boundaries at 136 bytes":
    check drive([bytes(135)]).to(Hash32) == keccak256(bytes(135))
    check drive([bytes(136)]).to(Hash32) == keccak256(bytes(136))
    check drive([bytes(137)]).to(Hash32) == keccak256(bytes(137))

  test "writes split across the block buffer hash correctly":
    let a = drive([bytes(100), bytes(100)])
    check a.to(Hash32) == keccak256(concat([bytes(100), bytes(100)]))
    let b = drive([bytes(70), bytes(66)])
    check b.to(Hash32) == keccak256(concat([bytes(70), bytes(66)]))
    # a total that lands exactly on the block buffer boundary
    let exact = drive([bytes(100), bytes(36)])
    check exact.to(Hash32) == keccak256(concat([bytes(100), bytes(36)]))
    var many: seq[seq[byte]] = @[]
    for i in 0 ..< 10:
      many.add bytes(20)
    check drive(many).to(Hash32) == keccak256(concat(many))

  test "empty writes are harmless":
    let chunks = [bytes(50), newSeq[byte](), bytes(50)]
    check drive(chunks).to(Hash32) == keccak256(concat(chunks))

  test "an empty total encoding produces the void key":
    let nothing: seq[byte] = @[]
    let k = drive([nothing])
    check:
      k == NodeKey()
      k.len == 0
      k.data.len == 0
      k.rlpData.toSeq == [0x80'u8]
      k.to(Hash32) == emptyRoot
    check drive([nothing, nothing]).len == 0

suite "withNodeKey":
  test "short encodings stay inline":
    let k = RlpBuf.withNodeKey(ww):
      ww.appendRawBytes([0xc2'u8, 0x80'u8, 0x80'u8])
    check:
      k.len == 3
      k.data.toSeq == [0xc2'u8, 0x80'u8, 0x80'u8]

  test "long encodings are hashed":
    let payload = bytes(40)
    let k = RlpBuf.withNodeKey(ww):
      ww.appendRawBytes(payload)
    check:
      k.len == 32
      k.isHash()
      k.data.toSeq == keccak256(payload).data.toSeq
      k.to(Hash32) == keccak256(payload)
