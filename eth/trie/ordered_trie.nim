{.push raises: [].}

import stew/arraybuf, ../common/hashes, ./nodekeys_rlp

export hashes, nodekeys_rlp

const maxKeyLen = RlpBuf.maxLen(uint32) # 2**32 items supported

type
  OrderedTrieRootBuilder* = object
    ## A special case of hexary trie root building for the case where keys are
    ## sorted integers and number of entries is known ahead of time.
    ##
    ## The builder must be initialized with the value count by calling `init`.
    ##
    ## In the ethereum MPT, leaf leaves are computed by prefixing the value with
    ## its trie path slice. When the keys are ordere, we can pre-compute the
    ## trie path slice thus avoiding unnecessary storage of leaf values.
    ##
    ## Similar implementations with various tradeoffs exist that cover the
    ## general case:
    ##
    ## * https://github.com/alloy-rs/trie
    ## * https://github.com/rust-ethereum/ethereum/blob/b160820620aa9fd30050d5fcb306be4e12d58c8c/src/util.rs#L152
    ## * https://github.com/ethereum/go-ethereum/blob/master/trie/stacktrie.go
    ##
    ## TODO We don't need to store all leaves - instead, we could for each
    ##      level of the trie store only a hashing state that collects the trie
    ##      built "so far", similar to the StackTrie implementation - this works
    ##      for items 0x80 and up where the rlp-encoded order matches insertion
    ##      order.
    leaves: seq[NodeKey]

    items: int
      ## Number of items added so far (and therefore also the key of the next item)

  KeyBuf = ArrayBuf[maxKeyLen, byte]
    # Buffer for storing the rlp-encoded integer key
  KeyPfxBuf = ArrayBuf[maxKeyLen + 1, byte]
    # Buffer for storing the hex-prefix-encded KeyBuf

func init*(T: type OrderedTrieRootBuilder, expected: int): T =
  T(leaves: newSeq[NodeKey](expected))

func encodeLeaf(keypath: KeyPfxBuf, value: auto): NodeKey =
  ## Encode the leaf as the list `[keypath, value-as-blob]` - the length
  ## bookkeeping of the `RlpBufWriter` avoids a second traversal of `value`
  RlpBuf.withNodeKey(ww):
    ww.appendLeaf(keypath.data(), value)

func encodeExtension(keypath: KeyPfxBuf, value: NodeKey): NodeKey =
  RlpBuf.withNodeKey(ww):
    ww.appendExt(keypath.data(), value)

func encodeBranch(v: array[16, NodeKey]): NodeKey =
  RlpBuf.withNodeKey(ww):
    ww.appendBranch(v)

func keyAtIndex(b: var OrderedTrieRootBuilder, i: int): KeyBuf =
  # Given a leaf index, compute the rlp-encoded key - up to 2**32 indices are
  # supported which should be plenty.
  let key =
    if i <= 0x7f:
      if i == min(0x7f, b.leaves.len - 1):
        0'u32
      else:
        uint32 i + 1
    else:
      uint32 i
  RlpBuf.encode(key)

func nibble(v: KeyBuf, i: int): byte =
  let data = v.data[i shr 1]
  if (i and 1) != 0:
    data and 0xf
  else:
    data shr 4

func nibbles(v: KeyBuf): int =
  v.len * 2

func sharedPrefixLen(a, b: KeyBuf): int =
  # Number of nibbles the two buffers have in common
  for i in 0 ..< min(a.len, b.len):
    if a[i] != b[i]:
      let ni = i shl 1
      return
        if a.nibble(ni) == b.nibble(ni):
          ni + 1
        else:
          ni
  min(a.len, b.len)

func hexPrefixEncode(r: KeyBuf, ibegin, iend: int, isLeaf = false): KeyPfxBuf =
  let nibbleCount = iend - ibegin
  var oddnessFlag = (nibbleCount and 1) != 0
  result.setLen((nibbleCount div 2) + 1)
  result[0] = (byte(isLeaf) shl 5) or (byte(oddnessFlag) shl 4)
  var writeHead = 0

  for i in ibegin ..< iend:
    let nextNibble = r.nibble(i)
    if oddnessFlag:
      result[writeHead] = result[writeHead] or nextNibble
    else:
      inc writeHead
      result[writeHead] = nextNibble shl 4
    oddnessFlag = not oddnessFlag

proc keyToIndex(b: var OrderedTrieRootBuilder, key: uint32): int =
  ## Given a key, compute its position according to the rlp-encoded integer
  ## ordering, ie the order that would result from encoding the key
  ## with RLP, "shortest big endian encoding" and sorting lexicographically -
  ## this lexicographical order determines the location of the key in the trie
  if key == 0:
    # Key 0 goes into position 0x7f or last, depending on how many there are
    min(0x7f, b.leaves.len - 1)
  elif key <= uint32 min(0x7f, b.leaves.len - 1):
    int key - 1
  else:
    int key

proc updateHash(b: var OrderedTrieRootBuilder, key: uint32, v: auto) =
  let
    pos = b.keyToIndex(key)
    cur = RlpBuf.encode(key)
  # compute the longest shared nibble prefix between a key and its sorted
  # neighbours which determines how much of the key is left in the leaf
  # itself during encoding
  let spl =
    if b.leaves.len == 1:
      -1 # If there's only one leaf, the whole key is used as leaf path
    else:
      if pos + 1 < b.leaves.len:
        let next = b.keyAtIndex(pos + 1)
        if pos > 0:
          let prev = b.keyAtIndex(pos - 1)
          max(prev.sharedPrefixLen(cur), next.sharedPrefixLen(cur))
        else:
          next.sharedPrefixLen(cur)
      else:
        let prev = b.keyAtIndex(pos - 1)
        prev.sharedPrefixLen(cur)
  b.leaves[pos] =
    encodeLeaf(cur.hexPrefixEncode(spl + 1, cur.nibbles, isLeaf = true), v)

proc add*[T](b: var OrderedTrieRootBuilder, v: openArray[T]) =
  ## Add items to the trie root builder, calling `rlp.encode(item)` to compute
  ## the value of the item. The total number of items added before calling
  ## `rootHash` must equal what was given in `init`.
  for item in v:
    b.updateHash(uint32 b.items, item)
    b.items += 1

proc computeKey(b: var OrderedTrieRootBuilder, rng: Slice[int], depth: int): NodeKey =
  if rng.len == 0:
    NodeKey()
  elif rng.len == 1: # Leaf
    b.leaves[rng.a]
  else: # Branch (or extension)
    var p = int.high
    let ka = b.keyAtIndex(rng.a)

    # Find the shortest shared prefix among the given keys - if this is not 0,
    # it means an extension node must be introduced among the nodes in the given
    # range. The top level always has a 0 shared length prefix because the
    # encodings for 0 and 1 start with different nibbles.
    if depth == 0:
      p = 0
    else:
      # The keys are sorted, so the shortest shared prefix between the first
      # key and any other key in the range is achieved at the last key - any
      # key sharing a longer prefix with the first key would also have to
      # share it with the last key, which lies between them.
      p = sharedPrefixLen(ka, b.keyAtIndex(rng.b))

    if p == depth: # No shared prefix - this is a branch
      var branchNode {.noinit.}: array[16, NodeKey]
      # Sub-divide the keys by nibble and recurse
      var pos = rng.a
      for n in 0 .. 15:
        var x: int
        # Pick out the keys that have the asked-for nibble at the given depth
        while pos + x <= rng.b and b.keyAtIndex(pos + x).nibble(depth) == uint8(n):
          x += 1

        if x > 0:
          branchNode[n] = b.computeKey(pos .. pos + x - 1, depth + 1)
        else:
          branchNode[n] = NodeKey()
        pos += x

      encodeBranch(branchNode)
    else:
      encodeExtension(
        ka.hexPrefixEncode(depth, p, isLeaf = false), b.computeKey(rng, p)
      )

proc rootHash*(b: var OrderedTrieRootBuilder): Root =
  doAssert b.items == b.leaves.len, "Items added does not match initial length"
  # A node key of length 32 is its own hash; shorter keys are hashed here,
  # including the empty key which yields the empty root hash
  b.computeKey(0 ..< b.leaves.len, 0).to(Root)

proc orderedTrieRoot*[T](items: openArray[T]): Root =
  ## Compute the MPT root of a list of items using their rlp-encoded index as
  ## key.
  ##
  ## Typical examples include the transaction and withdrawal roots that appear
  ## in blocks.
  ##
  ## The given values will be rlp-encoded using `rlp.encode`.
  var b = OrderedTrieRootBuilder.init(items.len)
  b.add(items)
  b.rootHash()

when isMainModule: # A small benchmark
  import std/[monotimes, times], ./[hexary, db]

  let n = 1000000
  echo "Testing ", n
  let values = block:
    var tmp: seq[uint32]
    for i in 0 .. n:
      tmp.add i.uint32
    tmp

  let x0 = getMonoTime()
  let b1 = block:
    var b = OrderedTrieRootBuilder.init(values.len)
    b.add(values)
    b.rootHash()
  echo b1
  let x1 = getMonoTime()
  let b2 = block:
    var db2 = initHexaryTrie(newMemoryDB())
    for v in values:
      let e = RlpBuf.encode(v)
      db2.put(e.data, e.data)

    db2.rootHash()
  let x2 = getMonoTime()
  doAssert b1 == b2

  echo (
    (x1 - x0), (x2 - x1), (x1 - x0).inNanoseconds.float / (x2 - x1).inNanoseconds.float
  )
