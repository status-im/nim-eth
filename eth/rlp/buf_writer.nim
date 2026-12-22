# eth
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push gcsafe, raises: [].}

import
  stew/[arraybuf, bitops2, endians2, ptrops, shims/macros, shims/sequninit],
  pkg/results,
  stint,
  ../common/hashes,
  ../keccak/keccak,
  ./[object_serialization, utils]

const
  RlpHashBufBlockSize = 136

  RlpLengthBookSize = 1024
    ## Number of content length records that are cached during length prefix
    ## pre-computation.

## Two-pass RLP encoder with custom output buffer support - lengths (with
## caching) then value.
##
## Main entry points for the encoder:
##
## * `RlpBuf.maxLen`: compile-time discovery mechanism for computing the
##   maximum encoding length of a type - for unbounded types it returns -1.
## * `RlpBuf.len`: gives the exact encoded length of a value - this can typically
##   be done without any allocations.
## * `RlpBuf.encode`: streams the RLP-encoding of the value to a pre-allocated
##   buffer.
## * `RlpBuf.computeHash` performs the above suggested hashing without the
##   need to keep the full encoded data in memory.
##
## The writer supports basic RLP types and provides the following customization
## points:
##
## * `maxLen` for overriding the compile-time length computation of a type
## * `append` for full control over the output
## * `appendFields` for the fields of an object - the framework calls this
##   twice to first compute the (byte) length of the fields and then to do
##   the field encoding itself
## * `appendItem` for an item as it appears in a list (for example to encode a
##   list of receipts where the typed ones are wrapped in an extra layer of
##   byte blob when appearing as list items)
## * isRlpObject to avoid a compile-time warning about the automatic RLP
##   serializer being used (which may indicate that an `append` overload is
##   missing)
type
  RlpBuf* = object
    ## Marker type for buffered RLP encoding. Used to provide a namespace for the
    ## functions that follow.

  RlpLengthBook = object
    ## Length bookkeeping for `RlpBuf` encoding: the length pass records
    ## the content length of every list and `appendAsBlob` boundary - slots
    ## are handed out in the order the boundaries start, matching the order in
    ## which the write pass consumes them - and the write pass reads them back
    ## to write the length prefixes. Fixed inline storage: never allocates.
    contentLens: array[RlpLengthBookSize, int]
    committed: int
    consumed: int

  RlpBufWriter*[Buf] = object
    ## RLP writer for the `RlpBuf` entry points.
    ##
    ## When `book` is set (the `RlpBuf` entry points set it), the length of
    ## every list boundary is recorded once by a length pass and consumed by
    ## the write pass, so every value is traversed exactly twice regardless of
    ## nesting depth. If the value has more boundaries than the bookkeeping can
    ## record, the write pass recomputes the excess boundaries locally - still
    ## correct, marginally more work for those.
    ## Without `book` (the default), each list's length is recomputed by
    ## re-running its content, which costs exponential re-traversals on deeply
    ## nested values.
    ##
    ## `Buf` is the buffer type that receives the bytes after RLP encoding
    buf*: Buf
    book*: ptr RlpLengthBook
      ## Length tracker that must either be `nil` or point to the same instance
      ## when collecting and consuming lengths

  RlpLenBuf*[Mode] = object
    ## Length-only storage for `RlpBufWriter` - tracks the encoded size without
    ## storing any bytes (except `first`, see below).
    len*: int
    first: byte
      ## First byte of the most recent single-byte encoding - read by
      ## `appendAsBlob` to apply the single-byte blob skip rule. Any `append`
      ## path producing a 1-byte encoding must set it.

  RlpPreallocated* = object
    ## Preallocated storage for `RlpBufWriter` - tracks the encoded size and stores
    ## the bytes in a preallocated buffer, without any allocations.
    data: ptr UncheckedArray[byte]
    pos: int

  RlpHashBuf* = object
    ## Streaming keccak storage for `RlpBufWriter` - hashes the encoded data
    ## without materializing it.
    keccak: Keccak256
    buf: array[RlpHashBufBlockSize, byte]
    bufLen: int
    keccakUsed: bool # Flag to say if we initialized the hash buf writer

{.push checks: off.} # Avoid overflow checks since it's all in-memory sizes

func shortBELen(num: StUint): int =
  # Number of bytes needed for the short big-endian encoding of the given value,
  # ie where the leading zeros have been stripped
  sizeof(num) - (leadingZeros(num) shr 3)

# writeBytes is always called with at least one byte!
func writeBytes(b: var RlpLenBuf, data: openArray[byte]) =
  b.first = data[0]
  b.len += data.len

func writeBytes(b: var RlpPreallocated, data: openArray[byte]) =
  copyMem(addr b.data[b.pos], addr data[0], data.len)
  b.pos += data.len

func writeBytes(b: var RlpHashBuf, data: openArray[byte]) =
  var pos = 0
  if b.bufLen > 0 or data.len < RlpHashBufBlockSize:
    pos = min(RlpHashBufBlockSize - b.bufLen, data.len)
    if pos > 0:
      copyMem(addr b.buf[b.bufLen], unsafeAddr data[0], pos)
      b.bufLen += pos
    if b.bufLen < RlpHashBufBlockSize:
      return
    if not b.keccakUsed:
      zeroMem(addr b.keccak, sizeof(b.keccak))
      b.keccakUsed = true
    b.keccak.update(b.buf)
    b.bufLen = 0

  if not b.keccakUsed:
    zeroMem(addr b.keccak, sizeof(b.keccak))
    b.keccakUsed = true

  let wholeBlocks = (data.len - pos) div RlpHashBufBlockSize * RlpHashBufBlockSize
  if wholeBlocks > 0:
    b.keccak.update(data.toOpenArray(pos, pos + wholeBlocks - 1))
    pos += wholeBlocks

  let tail = data.len - pos
  if tail > 0:
    copyMem(addr b.buf[0], unsafeAddr data[pos], tail)
    b.bufLen = tail

func finish*(b: var RlpHashBuf): Hash32 {.noinit.} =
  ## Single-use: finishes the underlying keccak sponge - a second call (or any
  ## further write) re-uses a consumed sponge and produces a wrong hash.
  if b.keccakUsed:
    if b.bufLen > 0:
      b.keccak.update(b.buf.toOpenArray(0, b.bufLen - 1))
      b.bufLen = 0
    b.keccak.finish.to(Hash32)
  else:
    # For small values it's faster to call keccak256 directly
    keccak256(b.buf.toOpenArray(0, b.bufLen - 1))

template writeInt(w: var RlpBufWriter, i: SomeUnsignedInt | StUint, shortBELen: int) =
  let bytes = toBytesBE(i)
  w.buf.writeBytes(bytes.toOpenArray(bytes.len - shortBELen, bytes.high))

func appendRawBytes*(w: var RlpBufWriter, data: openArray[byte]) {.inline.} =
  mixin writeBytes
  if data.len > 0:
    w.buf.writeBytes(data)

func writeLen[B: not RlpLenBuf](w: var RlpBufWriter[B], len: int, marker: static byte) =
  mixin writeBytes
  if len < THRESHOLD_LEN:
    w.buf.writeBytes([marker + byte(len)])
  else:
    let lenBytes = uint(len).shortBELen
    w.buf.writeBytes([marker + THRESHOLD_LEN - 1 + byte(lenBytes)])
    w.writeInt(uint(len), lenBytes)

template writeLen(w: var RlpBufWriter[RlpLenBuf], lenParam: int, _: static byte) =
  w.buf.len += prefixLength(lenParam)

template writeBlobLen(w: var RlpBufWriter, len: int) =
  w.writeLen(len, BLOB_START_MARKER)

template writeListLen(w: var RlpBufWriter, len: int) =
  w.writeLen(len, LIST_START_MARKER)

template prepare(book: ptr RlpLengthBook): int =
  ## Record the opening of a list/blob: reserve its content-length slot if one
  ## is available
  if book != nil and book[].committed < book[].contentLens.len:
    let val = book[].committed
    book[].committed += 1
    val
  else:
    -1

template commit(book: ptr RlpLengthBook, slot: int, contentLen: int) =
  ## Record the content length of the boundary opened by `prepare` if there is
  ## still room in the book
  if slot >= 0: # and book != nil - see `prepare`
    book[].contentLens[slot] = contentLen

template consume(book: var RlpLengthBook): int =
  ## Consume the next recorded content length - called by the write pass
  if book.consumed < book.contentLens.len:
    let val = book.contentLens[book.consumed]
    book.consumed += 1
    val
  else:
    -1

template apply*(w: var RlpBufWriter, ww: untyped{nkIdent}, body: untyped) =
  block:
    template ww(): untyped =
      w

    body

template withListLen*(
    w: var RlpBufWriter[RlpLenBuf], ww: untyped{nkIdent}, body: untyped
) =
  let
    startLen = w.buf.len
    slot = w.book.prepare() # checks nil

  w.apply(ww, body)

  let contentLen = w.buf.len - startLen
  w.book.commit(slot, contentLen) # checks nil
  if contentLen == 0:
    w.buf.first = LIST_START_MARKER
    w.buf.len += 1
  else:
    w.buf.len += prefixLength(contentLen)

template withListLen*[B: not RlpLenBuf](
    w: var RlpBufWriter[B], ww: untyped{nkIdent}, body: untyped
) =
  ## Encode a list whose content length is not known before the content is
  ## encoded.
  ##
  ## Use the given `ww` as writer in lieu of `w`, to capture the length first.
  if w.book != nil:
    let
      bookLen = w.book[].consume()
      len =
        if bookLen >= 0:
          bookLen
        else:
          # When the length book has been exhausted, we can recycle it for the
          # body currently being written
          w.book.committed = 0
          w.book.consumed = 0

          var lenW = RlpBufWriter[RlpLenBuf[B]](book: w.book)
          lenW.apply(ww, body)
          lenW.buf.len

    w.writeListLen(len)
    w.apply(ww, body)

    if bookLen < 0:
      w.book.consumed = w.book.contentLens.len
  else:
    let len = block:
      var lenW: RlpBufWriter[RlpLenBuf[B]]
      lenW.apply(ww, body)
      lenW.buf.len

    w.writeListLen(len)
    w.apply(ww, body)

func writeBlob(w: var RlpBufWriter, data: openArray[byte]) =
  mixin writeBytes
  if data.len == 0:
    w.buf.writeBytes([BLOB_START_MARKER])
  elif data.len == 1:
    if data[0] < BLOB_START_MARKER:
      w.buf.writeBytes([data[0]])
    else:
      w.buf.writeBytes([BLOB_START_MARKER + 1, data[0]])
  else:
    w.writeBlobLen(data.len)
    w.buf.writeBytes(data)

template len*(_: type RlpBuf, v: auto): int =
  ## The length in bytes of the RLP encoding of `v`.
  ##
  ## The length is computed by traversing `v` as if we were writing it to
  ## a buffer - if there is a more efficient way to compute the size of your
  ## type, provide an overload for this function.
  ##
  ## For example, the length of an integer can be computed using a dedicated
  ## CPU instruction without reading/swapping the bytes of the integer to big
  ## endian.
  mixin append

  var lenW = RlpBufWriter[RlpLenBuf[RlpBuf]]()
  lenW.append(v)
  lenW.buf.len

template appendImpl(w: var RlpBufWriter, data: openArray[byte]) =
  w.writeBlob(data)

template appendImpl[N: static int](
    w: var RlpBufWriter[RlpLenBuf], data: array[N, byte]
) =
  when N == 1:
    # `first` must track the single byte produced here - `appendAsBlob` reads
    # it to apply the single-byte blob skip rule
    w.buf.first = data[0]
    w.buf.len += (if data[0] < BLOB_START_MARKER: 1 else: 2)
  else:
    const len = prefixLength(N) + N
    w.buf.len += len

func appendImpl[B: not RlpLenBuf](w: var RlpBufWriter[B], i: SomeUnsignedInt) =
  mixin writeBytes
  if i == typeof(i)(0):
    w.buf.writeBytes [BLOB_START_MARKER] # Fast path for 0
  elif i < typeof(i)(BLOB_START_MARKER):
    w.buf.writeBytes [byte(i)] # Fast path for small numbers
  else:
    let needed = i.shortBELen
    w.writeBlobLen(needed)
    w.writeInt(i, needed)

func appendImpl(w: var RlpBufWriter[RlpLenBuf], iParam: SomeUnsignedInt) =
  let i = iParam
  if i < typeof(i)(BLOB_START_MARKER):
    w.buf.first =
      if i == 0:
        byte BLOB_START_MARKER
      else:
        byte(i)
    w.buf.len += 1
  else:
    let needed = i.shortBELen
    w.buf.len += prefixLength(needed) + needed

func appendImpl[B: not RlpLenBuf](w: var RlpBufWriter[B], i: StUint) =
  mixin writeInt
  let needed = i.shortBELen
  if needed < sizeof(uint64):
    w.appendImpl(i.truncate(uint64)) # Fast path for 0/small numbers
  else:
    w.writeBlobLen(needed)
    w.writeInt(i, needed)

func appendImpl(w: var RlpBufWriter[RlpLenBuf], iParam: StUint) =
  let needed = iParam.shortBELen
  if needed < sizeof(uint64):
    let i = iParam.truncate(uint64)
    if i < typeof(i)(BLOB_START_MARKER):
      w.buf.first =
        if i == 0:
          byte BLOB_START_MARKER
        else:
          byte(i)
      w.buf.len += 1
    else:
      w.buf.len += prefixLength(needed) + needed
  else:
    w.buf.len += prefixLength(needed) + needed

func appendImpl(
  w: var RlpBufWriter, i: StInt
) {.error: "Signed integers not defined in RLP".}

template appendImpl(w: var RlpBufWriter, b: bool) =
  w.appendImpl(uint8(b))

template appendImpl(w: var RlpBufWriter, e: enum) =
  when ord(low(typeof(e))) < 0:
    {.error: "Signed enum encoding is not defined for rlp".}
  w.appendImpl(uint64(e))

template appendImpl(w: var RlpBufWriter, i: SomeSignedInt) =
  {.error: "Signed integer encoding is not defined for rlp".}

func appendImpl(w: var RlpBufWriter, data: openArray[char] | string) =
  w.writeBlob(data.toOpenArrayByte(0, data.high))

func appendImpl[T: not byte](w: var RlpBufWriter, list: openArray[T]) =
  ## Encoded as a list of the encoded items - each item is appended via
  ## `appendItem`.
  mixin appendItem

  w.withListLen(ww):
    for item in list:
      ww.appendItem(item)

template appendItem*(w: var RlpBufWriter, item: auto) =
  ## Append a single item of a list - the default just calls `append`.
  ##
  ## Extension point for custom per-item serialization: override with a
  ## `proc appendItem(w: var RlpBufWriter, item: T)` for a type whose list
  ## items need a different encoding than their standalone encoding (e.g.
  ## wrapped in an extra blob layer). The override is picked up by the
  ## default seq/openArray `append`; it must be safe to run on a
  ## `RlpBufWriter[RlpLenBuf]`, as the length pass calls it.
  mixin append
  w.append(item)

func appendImpl(w: var RlpBufWriter, ab: ArrayBuf) =
  ## Encoded as a blob of the actual length, identical to `seq` -
  ## the remaining capacity is not part of the encoding.
  bind appendImpl
  w.appendImpl(ab.data())

func append*[T](w: var RlpBufWriter, val: Opt[T]) =
  ## A top-level `Opt` is encoded as its value, or as an empty blob when
  ## absent - trailing optional record fields are encoded by omission instead
  ## (see the object/tuple encoding below).
  mixin append, writeBytes
  if val.isSome:
    w.append(val.unsafeGet)
  else:
    w.buf.writeBytes([byte BLOB_START_MARKER])

func appendFields*(w: var RlpBufWriter, data: object | tuple) =
  ## Append the RLP-encoded fields of `data` to the writer - the
  ## surrounding list marker is not written, the caller is responsible
  ## for it (the generic object `append` writes it after precomputing
  ## the content length with a length-only pass).
  ##
  ## This is the extension point for custom serialization of object
  ## fields: override it with a `proc appendFields(w: var RlpBufWriter,
  ## x: T)` for a type whose field encoding differs from its field
  ## declaration (a type-dependent field set, a nested list, ...). The
  ## override is picked up by the generic object `append` and must be
  ## safe to run on a `RlpBufWriter[RlpLenBuf]` (it will be, for the
  ## length pass). The default implementation appends each field in
  ## declaration order, honoring the `rlpIgnore` and
  ## `rlpCustomSerialization` pragmas and omitting trailing absent
  ## `Opt` fields.
  mixin append

  type ObjType = type data
  const cof = countOptionalFields(ObjType)

  block:
    template op(RecordType, fieldName, field) {.used.} =
      when hasCustomPragmaFixed(RecordType, fieldName, rlpCustomSerialization):
        append(w, data, field)
      elif field is Opt and cof > 0:
        # trailing optional fields are encoded by omission
        if field.isSome:
          w.append(field.unsafeGet)
      else:
        w.append(field)

    enumerateRlpFields(data, op)

func appendImpl(w: var RlpBufWriter, data: object | tuple) =
  ## Encoded as a list of the encoded fields - the byte length of the
  ## fields is pre-computed with a length-only pass before the list
  ## marker is written, so no list lengths need to be stored.
  bind rlpObjectDiag, appendFields, countOptionalFields, validateOptionalFields

  when data is object:
    rlpObjectDiag(typeof(data))

  type ObjType = type data
  const cof = countOptionalFields(ObjType)

  when cof > 0:
    validateOptionalFields(data)

  w.withListLen(ww):
    ww.appendFields(data)

func appendAsBlob*(w: var RlpBufWriter[RlpLenBuf], value: auto) =
  ## Append `value` wrapped in an extra blob layer - this is the equivalent of
  ## `w.append(RlpBuf.encode(value))`, but without the intermediate buffer.
  mixin append
  let
    startLen = w.buf.len
    slot = w.book.prepare() # checks nil

  w.append(value)

  # Add length of length prefix, iff there is one (per single-byte blob skipping
  # rules)
  let
    contentLen = w.buf.len - startLen
    skipLen = (contentLen == 1) and (w.buf.first < BLOB_START_MARKER)

  if not skipLen:
    w.buf.len += prefixLength(contentLen)
  w.book.commit(slot, contentLen)

func appendAsBlob*[B: not RlpLenBuf](w: var RlpBufWriter[B], value: auto) =
  ## Append `value` wrapped in an extra blob layer - this is the equivalent of
  ## `w.append(RlpBuf.encode(value))`, but without the intermediate buffer.
  mixin append, writeBytes
  if w.book != nil:
    let
      bookLen = w.book[].consume()
      (len, first) =
        if bookLen >= 0:
          if bookLen == 1:
            var lenW: RlpBufWriter[RlpLenBuf[B]]
            lenW.append(value)
            (1, lenW.buf.first)
          else:
            (bookLen, 0'u8)
        else:
          # Reuse `w.book` to write a new cache, now that the existing cache has
          # been consumed
          w.book.committed = 0
          w.book.consumed = 0

          var lenW = RlpBufWriter[RlpLenBuf[B]](book: w.book)
          lenW.append(value)
          (lenW.buf.len, lenW.buf.first)
    if len == 0:
      w.buf.writeBytes([BLOB_START_MARKER])
    elif len == 1:
      if first < BLOB_START_MARKER:
        w.buf.writeBytes([first])
      else:
        w.buf.writeBytes([BLOB_START_MARKER + 1])
        w.append(value)
    else:
      w.writeBlobLen(len)
      w.append(value)
    if bookLen < 0:
      w.book.consumed = w.book.contentLens.len
  else:
    var lenW: RlpBufWriter[RlpLenBuf[B]]
    lenW.append(value)
    if lenW.buf.len == 0:
      w.buf.writeBytes([BLOB_START_MARKER])
    elif lenW.buf.len == 1:
      if lenW.buf.first < BLOB_START_MARKER:
        w.buf.writeBytes([lenW.buf.first])
      else:
        w.buf.writeBytes([BLOB_START_MARKER + 1])
        w.append(value)
    else:
      w.writeBlobLen(lenW.buf.len)
      w.append(value)

func append*(
  w: var RlpBufWriter, value: StInt
) {.error: "RLP serialization of signed integers is not allowed".}
  # The Ethereum Yellow Paper defines the RLP serialization only
  # for unsigned integers

# We define a single `append` template with a pretty low specificity
# score in order to facilitate easier overloading with user types:
template append*(w: var RlpBufWriter, data: auto) =
  bind appendImpl
  appendImpl(w, data)

template maxLenImpl(T: type): int =
  ## The maximum possible length in bytes of the RLP encoding of a value
  ## of type `T`, or -1 if it cannot be established at compile time.
  ##
  ## Fallback for `RlpBuf.maxLen` - provide a bound for a type with an
  ## overload of `RlpBuf.maxLen` itself.
  -1

template maxLenImpl(_: type bool): int =
  1

template maxLenImpl(_: type enum): int =
  9

template maxLenImpl(T: type SomeUnsignedInt): int =
  prefixLength(sizeof(T)) + sizeof(T)

template maxLenImpl(T: type StUint): int =
  prefixLength(sizeof(T)) + sizeof(T)

template maxLenImpl[O](T: type Opt[O]): int =
  mixin maxLen
  RlpBuf.maxLen(O)

func maxLenImpl[N, T](_: type[ArrayBuf[N, T] | array[N, T]]): int =
  mixin maxLen
  const ml =
    when T is byte | char: # Blobs
      1
    else:
      RlpBuf.maxLen(T)
  when ml < 0:
    -1
  else:
    const content = N * ml
    prefixLength(content) + content

func maxLenImpl(T: type[object | tuple]): int =
  mixin maxLen
  bind enumerateRlpFieldTypes
  var content = 0
  template op(RT, fN, FieldType) {.used.} =
    const ml = maxLen(RlpBuf, FieldType)
    when ml < 0:
      return -1
    else:
      content += ml

  enumerateRlpFieldTypes(T, op)
  prefixLength(content) + content

template withPreallocated*(
    _: type RlpBuf,
    bookParam: ptr RlpLengthBook,
    payload: untyped,
    w: untyped{nkIdent},
    body: untyped,
): untyped =
  # template helps ensure that w outlives the payload allocation
  let
    buf = RlpPreallocated(data: addr(payload[0]).makeUncheckedArray())
    book = bookParam
  var w = RlpBufWriter[RlpPreallocated](buf: buf, book: book)
  body

func maxLen*(_: type RlpBuf, T: type): int =
  ## Return the largest size that the RLP encoding of a value of type T
  ## can have.
  ##
  ## This function is used at compile time to provide an upper bound for the
  ## memory usage the type will need when encoded.
  ##
  ## Returns `-1` for types with a dynamic upper bound (ie `seq[byte]`).
  ##
  ## Override `func maxLen(_: type RlpBuf, _: type[YourType]): int` to provide a
  ## better / more efficient maximum length for your type than the one derived
  ## from its fields, to save on compile time. The override is resolved at the
  ## call site, so it is picked up both when called directly and from within
  ## `RlpBuf.encode`.
  ##
  ## SAFETY: the result is trusted as a hard upper bound - `RlpBuf.encode`
  ## writes into a buffer of exactly this size without bounds checks, so an
  ## under-estimate is memory-unsafe, not merely wasteful. In particular, a
  ## custom `append`/`appendFields`/`appendItem` that emits more bytes than
  ## the field-derived bound accounts for (e.g. `appendAsBlob` adds a length
  ## prefix) requires a matching `maxLen` override.
  bind maxLenImpl
  maxLenImpl(T)

template withBook*(
    _: type RlpBuf, Mode: type, bookParam: untyped{nkIdent}, lenW: untyped{nkIdent}, body: untyped
): untyped =
  # Low-level helper for constructing a length book and length writer (`lenW`)
  # Ensures that the length book stays in scope
  var bookInst {.noinit.}: RlpLengthBook # avoid zeroing the buffer
  bookInst.committed = 0
  bookInst.consumed = 0

  template book(): ptr RlpLengthBook =
    addr bookInst

  var lenW = RlpBufWriter[RlpLenBuf[Mode]](book: book)

  body

func encode*[N: static int](
    _: type RlpBuf, v: auto, Res: type ArrayBuf[N, byte]
): Res {.noinit.} =
  mixin append
  when N > 0:
    RlpBuf.withBook(RlpBuf, book, lenW):
      lenW.append(v)
      RlpBuf.withPreallocated(book, result.buf, w):
        w.append(v)
    doAssert w.buf.pos <= N,
      "Buffer overrun - missing `maxLen` overload? " & $w.buf.pos & ">" & $N
    result.n = cast[typeof(result.n)](w.buf.pos)
  else:
    result.n = 0

func encode*(_: type RlpBuf, v: auto, Res: type seq[byte]): Res =
  mixin append
  RlpBuf.withBook(RlpBuf, book, lenW):
    lenW.append(v)
    result.setLenUninit(lenW.buf.len)

    RlpBuf.withPreallocated(book, result, w):
      w.append(v)

template encode*[V](_: type RlpBuf, v: V): auto =
  ## RLP-encode `v` using an allocation-free `ArrayBuf` when the
  ## maximum encoded size is known at compile time, otherwise a `seq`.
  ##
  ## The return type therefore varies with `maxLen(V)` - generic code over
  ## the result must handle both (`ArrayBuf.data()` yields the bytes).
  mixin maxLen

  const ml = RlpBuf.maxLen(V)
  when ml >= 0:
    RlpBuf.encode(v, ArrayBuf[ml, byte])
  else:
    RlpBuf.encode(v, seq[byte])

template withEncoder*(_: type RlpBuf, ww: untyped{nkIdent}, body: untyped): seq[byte] =
  ## RLP-encode a blob whose contents are to be appended to the writer `ww` in `body`.
  var res: seq[byte]
  block:
    RlpBuf.withBook(RlpBuf, book, lenW):
      block:
        template ww(): untyped =
          lenW

        body
        res.setLenUninit(ww.buf.len)

      RlpBuf.withPreallocated(book, res, bufW):
        block:
          template ww(): untyped =
            bufW

          body

  res

macro encodeList*(_: type RlpBuf, args: varargs[untyped]): seq[byte] =
  var
    ww = ident("ww")
    body = newStmtList()
    append = bindSym("append", brForceOpen)

  for arg in args:
    body.add quote do:
      `append`(`ww`, `arg`)

  quote:
    RlpBuf.withEncoder(w):
      w.withListLen(`ww`, `body`)

template withHashBuf*(_: type RlpBuf, ww: untyped{nkIdent}, body: untyped): Hash32 =
  ## Compute the keccak256 hash of the RLP encoding of `v` by first computing
  ## length then streaming the value into RlpHashBuf - evaluates `body` twice
  ## using different `ww` instances / types
  mixin append

  RlpBuf.withBook(RlpHashBuf, book, lenW):
    # Pre-compute lengths that will be needed for hashing
    lenW.apply(ww, body)

    # Perform hashing with pre-computed lengths with lazy init of buffers
    var w {.noinit.}: RlpBufWriter[RlpHashBuf]
    w.book = book
    w.buf.keccakUsed = false
    w.buf.bufLen = 0
    w.apply(ww, body)

    w.buf.finish()

func computeHash*(_: type RlpBuf, v: auto): Hash32 {.noinit.} =
  ## Compute the keccak256 hash of the RLP encoding of `v` (by streaming the
  ## RLP-encoded data to the hash function)
  RlpBuf.withHashBuf(ww):
    ww.append(v)
