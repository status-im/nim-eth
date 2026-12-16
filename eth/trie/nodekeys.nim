# eth
# Copyright (c) 2019-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://opensource.org/licenses/MIT).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

## MPT node keys
## =============
##
## A `NodeKey` is a Merkle Patricia Tree node link: the Keccak hash of an RLP
## encoded node when the encoding is at least 32 bytes long, or the RLP
## encoded node itself when it is shorter (yellow paper, appendix D).
##
## For the RLP integration - the `NodeKeyBuf` streaming backend, the writer
## hooks and the `read` decoding hook - see `nodekeys_rlp`.

{.push raises: [].}

import
  std/hashes, stew/[byteutils, arrayops], pkg/results, ../common/hashes, ../rlp/defs

export results

type NodeKey* = object
  ## A Merkle Patricia Tree node key which is the RLP encoding of an MPT node
  ## or its Keccak hash, iff the RLP is longer than 32 bytes. Node keys are
  ## used as references to MPT nodes in the trie and are passed to the hash
  ## function when forming the merkle root.
  ##
  ## MPT nodes are one of three types: a leaf node, an extension node or a
  ## branch node. Each of these node types is encoded as an RLP list.
  ##
  ## Keys can also take the special value of a void key, which
  ## is used to represent the absence of a node in the trie.
  ##
  ## The `NodeKey` object thus holds either:
  ##
  ## * a 32 byte hash that is stored as its RLP blob encoding: one length byte
  ##   (`0xa0` = `0x80 + 32`) followed by the hash itself;
  ##
  ## * a short node (length between 3 and 31) that is stored directly, which
  ##   means it always starts with the start of an RLP encoded list, i.e.
  ##   `0xc0 + len` where `len` is length in bytes of the list payload;
  ##
  ## * a void key is stored as all zeros and encoded as an empty RLP blob,
  ##   which is a single byte with the value 0x80.
  ##
  ## The `len` function reads the length back from the stored data; `len`
  ## and `data` refer to the payload of the key - the bare 32-byte hash for
  ## a hash key - while `rlpData` yields the full RLP encoding.
  ##
  ## The representation relies on the fact that all MPT node encodings are
  ## RLP lists, whose header byte is always at least `0xc0` - this cannot
  ## be confused with the `0xa0` blob/hash prefix or the all-zero void key.
  ## The shortest possible list of two empty blobs is 3 which we use as a
  ## cutoff, but practically such nodes cannot exist in the MPT - they will
  ## always be longer.
  buf*: array[33, byte]
    # The content of this buffer is a little bit quirky: the first byte
    # contains the RLP prefix (blob/list) which makes it easy to stream to
    # RLP encoders except for void blobs where it's 0 (to allow `NodeKey()`
    # as void)..

template isHash*(k: NodeKey): bool =
  k.buf[0] == 0xa0

template isShort*(k: NodeKey): bool =
  k.buf[0] >= 0xc0

func len*(k: NodeKey): int =
  ## Length of the payload of this node key - this is either 0 for the void
  ## key, 2..31 for a short key and 32 for a keccak digest.
  if k.isHash():
    32
  elif k.isShort():
    int(k.buf[0] - 0xc0 + 1)
  else:
    0

template data*(k: NodeKey): openArray[byte] =
  ## The payload part of the node key - empty for a void key, 32 bytes for a
  ## hash or 3..31 bytes for a short key
  if k.isHash():
    k.buf.toOpenArray(1, 32)
  else:
    k.buf.toOpenArray(0, k.len() - 1)

template rlpData*(k: NodeKey): openArray[byte] =
  ## RLP-encoded payload - 33 bytes for a hash, 3..31 bytes for a short key
  ## or 1 byte for the void key
  if k.isHash():
    openArray[byte](k.buf)
  elif k.len() == 0:
    openArray[byte](EMPTY_RLP_BLOB)
  else:
    k.buf.toOpenArray(0, k.len() - 1)

func fromBytes*(T: type NodeKey, data: openArray[byte]): Opt[T] =
  ## Import the given node link into a `NodeKey` instance.
  ##
  ## This is the inverse of `NodeKey.data` - `data` needs to be one of:
  ##
  ## * a 32-byte hash
  ## * a 3..31-byte RLP list
  ## * a 0-byte void key
  if data.len == 32:
    var r {.noinit.}: T
    r.buf[0] = byte 0xa0
    (addr r.buf[1]).copyMem(unsafeAddr data[0], 32)
    Opt.some(r)
  elif data.len == 0:
    Opt.some NodeKey()
  elif data.len in 3 .. 31 and data[0].int == 0xbf + data.len:
    Opt.some NodeKey(buf: array[33, byte].initCopyFrom(data))
  else:
    Opt.none T

func fromRlpBytes*(T: type NodeKey, data: openArray[byte]): Opt[T] =
  ## Import the given node link into a `NodeKey` instance.
  ##
  ## This is the inverse of `NodeKey.rlpData` - `data` needs to be one of:
  ##
  ## * a 32-byte hash encoded as a blob, thus 33 bytes starting with `0xa0`
  ## * a 3..31-byte RLP list
  ## * a blob encoding of the 0-byte void key, thus `[0x80]`
  if (data.len == 33 and data[0] == 0xa0) or
      (data.len in 3 .. 31 and data[0].int == 0xbf + data.len):
    Opt.some NodeKey(buf: array[33, byte].initCopyFrom(data))
  elif data.len == 1 and data[0] == 0x80:
    Opt.some NodeKey()
  else:
    Opt.none T

func fromShortBytes*(T: type NodeKey, data: openArray[byte]): T =
  ## Construct a short node key from `data` without validating it: the caller
  ## must guarantee `data` is 0 bytes (the void key) or 3..31 bytes starting
  ## with a list header consistent with its length - unlike `fromBytes`, no
  ## check is performed.
  if data.len == 0:
    T()
  else:
    var r {.noinit.}: T
    (addr r.buf[0]).copyMem(unsafeAddr data[0], data.len)
    zeroMem(addr r.buf[data.len], sizeof(r.buf) - data.len)
    r

func `==`*(a, b: NodeKey): bool =
  a.data == b.data

func hash*(a: NodeKey): Hash =
  ## for Table etc
  hash(a.data)

func cmp*(a, b: NodeKey): int =
  ## Slow, but useful for debug sorting
  cmp(a.data, b.data)

func `<`*(a, b: NodeKey): bool =
  cmp(a, b) < 0

func to*(k: NodeKey, T: type Hash32): Hash32 =
  ## The hash itself for a hash key, the Keccak hash of the inline node
  ## encoding for a short key, the empty root hash for a void key.
  if k.isHash():
    (addr result).copyMem(addr k.buf[1], 32)
  elif 0 < k.len:
    result = k.data.keccak256
  else:
    result = emptyRoot

func to*(key: Hash32, T: type NodeKey): T =
  ## This is an efficient version of `NodeKey.fromBytes(key.data).value`, not
  ## to be confused with `digestTo(NodeKey)`.
  if key == emptyRoot:
    T()
  else:
    var r {.noinit.}: T
    r.buf[0] = byte 0xa0
    (addr r.buf[1]).copyMem(addr key.data[0], 32)
    r

func digestTo*(data: openArray[byte], T: type NodeKey): Opt[NodeKey] =
  ## Produce the `NodeKey` link for an RLP encoded MPT node: an encoding shorter
  ## than 32 bytes is used as-is, a longer one is replaced by its hash in `0xa0`
  ## blob form.
  ##
  ## Empty input yields the void key. An input shorter than 32 bytes
  ## must start with a list header consistent with its length - the shortest
  ## valid node is a 3-byte list - else `none` is returned. An input of
  ## 32 bytes or more is hashed unconditionally; its RLP validity is
  ## not checked.
  if data.len == 0:
    Opt.some T()
  elif data.len <= 31:
    if data.len >= 3 and data[0].int == 0xbf + data.len:
      var r {.noinit.}: T
      (addr r.buf[0]).copyMem(unsafeAddr data[0], data.len)
      (addr r.buf[data.len]).zeroMem(sizeof(r.buf) - data.len)
      Opt.some r
    else:
      Opt.none NodeKey
  else:
    var r {.noinit.}: NodeKey
    r.buf[0] = byte 0xa0
    let dig = data.keccak256
    (addr r.buf[1]).copyMem(addr dig.data[0], 32)
    Opt.some r

func `$`*(key: NodeKey): string =
  toHex(key.data)
