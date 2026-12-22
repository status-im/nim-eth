# eth
# Copyright (c) 2019-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

## RLP integration for MPT node keys
## =================================
##
## Connects `NodeKey` (see `nodekeys`) to the RLP machinery: the `NodeKeyBuf`
## streaming backend for `RlpBufWriter` that produces a `NodeKey` - encoded
## bytes are collected until the 32 byte limit is reached, from that point on
## further writes are flushed into a Keccak context and buffered in the same way
## as `RlpHashBuf`, and `finish` returns the collected bytes as a short
## `NodeKey` or its Keccak hash.
##
## Also provides the `append`/`maxLen` hooks for encoding a node key as a node
## link, the `withNodeKey` template for computing a node key from an RLP
## encoding, and the `read` hook for decoding node links.
##
## This module re-exports `nodekeys` and the RLP machinery, so a single
## `import nodekeys_rlp` gives access to everything.

{.push raises: [].}

import
  stew/arrayops,
  ../common/hashes,
  ../keccak/keccak,
  ../rlp,
  ../rlp/buf_writer,
  ./nodekeys

export nodekeys, rlp, buf_writer

const NodeKeyBufBlockSize = 136
  ## Temporary buffer for accumulating full keccak hash blocks

type NodeKeyBuf* = object
  ## Streaming storage for `RlpBufWriter` that produces a `NodeKey`: encoded
  ## bytes are collected in `key` until the total encoding crosses the 32
  ## byte limit, then flushed into the Keccak context - from that point on,
  ## writes are buffered and hashed in the same way as `RlpHashBuf`.
  keccak: Keccak256
  buf: array[NodeKeyBufBlockSize, byte] ## Block buffer for the hashing mode
  totalLen: int ## Total number of encoded bytes seen so far

# ------------------------------------------------------------------------------
# `NodeKeyBuf` - the `RlpBufWriter` storage backend producing `NodeKey`s
# ------------------------------------------------------------------------------

func writeBytes*(b: var NodeKeyBuf, data: openArray[byte]) =
  ## Collect `data` as the next bytes of the node encoding; an empty `data`
  ## is a no-op.
  var pos = 0

  let initDone = b.totalLen >= NodeKeyBufBlockSize
  # The buffer holds exactly `totalLen mod NodeKeyBufBlockSize` bytes - the
  # fill level is derived from `totalLen`, not stored alongside it
  let bufLen = b.totalLen mod NodeKeyBufBlockSize
  b.totalLen += data.len

  if bufLen > 0 or data.len < NodeKeyBufBlockSize:
    pos = min(NodeKeyBufBlockSize - bufLen, data.len)
    if pos > 0:
      copyMem(addr b.buf[bufLen], unsafeAddr data[0], pos)

    if bufLen + pos < NodeKeyBufBlockSize:
      return

    if not initDone:
      zeroMem(addr b.keccak, sizeof(b.keccak))
    b.keccak.update(b.buf)
  elif not initDone:
    zeroMem(addr b.keccak, sizeof(b.keccak))

  let wholeBlocks = (data.len - pos) div NodeKeyBufBlockSize * NodeKeyBufBlockSize
  if wholeBlocks > 0:
    b.keccak.update(data.toOpenArray(pos, pos + wholeBlocks - 1))
    pos += wholeBlocks

  let tail = data.len - pos
  if tail > 0:
    copyMem(addr b.buf[0], unsafeAddr data[pos], tail)

func finish*(b: var NodeKeyBuf): NodeKey =
  ## Single-use: when the encoding crossed the 32 byte limit, the underlying
  ## keccak sponge is finished - a second call (or any further write) re-uses
  ## a consumed sponge and produces a wrong result.
  if b.totalLen < 32:
    # The whole encoding fits in a short node key - it is already collected
    result =
      NodeKey(buf: array[33, byte].initCopyFrom(b.buf.toOpenArray(0, b.totalLen - 1)))
  else:
    if b.totalLen < b.buf.len:
      # No block was ever flushed - the buffer holds exactly `totalLen` bytes
      result = keccak256(b.buf.toOpenArray(0, b.totalLen - 1)).to(NodeKey)
    else:
      # The unflushed remainder sits in the first `totalLen mod BlockSize` bytes
      let tailLen = b.totalLen mod NodeKeyBufBlockSize
      if tailLen > 0:
        b.keccak.update(b.buf.toOpenArray(0, tailLen - 1))
      result = b.keccak.finish.to(Hash32).to(NodeKey)

proc read*(r: var Rlp, T: type NodeKey): T {.raises: [RlpError].} =
  ## Read a child reference of a branch or extension node: empty, a 32 byte
  ## hash, or an embedded node of less than 32 bytes.
  let ret = NodeKey.fromRlpBytes(r.rawData).valueOr:
    raise newException(MalformedRlpError, "Invalid node link")
  r.skipElem()
  ret

func append*(w: var (RlpWriter | RlpBufWriter), key: NodeKey) =
  # Node key is already encoded
  w.appendRawBytes key.rlpData

template maxLen*(_: type RlpBuf, _: type NodeKey): int =
  33

template withNodeKey*(_: type RlpBuf, ww: untyped{nkIdent}, body: untyped): NodeKey =
  ## Compute the keccak256 hash of the RLP encoding of `v` by first computing
  ## length then streaming the value into RlpHashBuf - evaluates `body` twice
  ## using different `ww` instances / types
  mixin append

  RlpBuf.withBook(NodeKeyBuf, book, lenW):
    # Pre-compute lengths that will be needed for hashing
    lenW.apply(ww, body)

    # Perform hashing with pre-computed lengths with lazy init of buffers
    var w {.noinit.}: RlpBufWriter[NodeKeyBuf]
    w.book = book
    w.buf.totalLen = 0
    w.apply(ww, body)

    w.buf.finish()

# Helpers for encoding MPT nodes
template appendLeaf*(w: var RlpBufWriter, keyPfx: openArray[byte], value: auto) =
  ## Build a leaf node which is a list of 2 items:
  ## * the hex-prefix-encoded part of the key that remains to be encoded
  ## * the payload which gets encoded as a blob
  mixin append
  w.withListLen(ww):
    ww.append(keyPfx)
    ww.appendAsBlob(value)

template appendExt*(w: var RlpBufWriter, keyPfx: openArray[byte], value: NodeKey) =
  ## Build a extension node which is a list of 2 items:
  ## * the hex-prefix-encoded part of the key that should be compressed
  ## * the node key of the link to the branch node that follows
  mixin append
  w.withListLen(ww):
    ww.append(keyPfx)
    ww.append(value)

template appendBranch*(w: var RlpBufWriter, branchNode: array[16, NodeKey]) =
  ## Build a extension node which is a list of 17 items - node links to child
  ## nodes an an empty value node.
  mixin append
  w.withListLen(ww):
    for b in branchNode:
      ww.append(b)
    ww.append(default(array[0, byte]))
