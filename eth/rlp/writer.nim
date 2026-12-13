# eth
# Copyright (c) 2019-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [].}

import
  std/typetraits,
  pkg/results,
  stew/[arraybuf, shims/macros],
  ./priv/defs,
  hash_writer,
  length_writer,
  two_pass_writer,
  default_writer,
  arraybuf_writer,
  utils,
  stint,
  ../common/hashes

from stew/objects import declval

export arraybuf, default_writer, length_writer, two_pass_writer, hash_writer, arraybuf_writer

type
  RlpWriter* = RlpDefaultWriter | RlpTwoPassWriter | RlpLengthTracker | RlpHashWriter | RlpArrayBufWriter

  RlpIntBuf* = ArrayBuf[9, byte] ## Small buffer for holding a single RLP-encoded integer

const wrapObjsInList* = true

const defaultWriterCapacity = 256

proc initRlpWriter*(capacity = defaultWriterCapacity): RlpDefaultWriter =
  # Avoid allocations during initial write of small items - since the writer is
  # expected to be short-lived, it doesn't hurt to allocate this buffer
  RlpDefaultWriter.init(capacity)

template appendBlob(self: var RlpWriter, data: openArray[byte]) =
  self.writeBlob(data)

proc appendInt(self: var RlpWriter, i: SomeUnsignedInt) =
  # this is created as a separate proc as an extra precaution against
  # any overloading resolution problems when matching the IntLike concept.
  self.writeInt(i)

template appendImpl(self: var RlpWriter, data: openArray[byte]) =
  self.appendBlob(data)

template appendImpl[N](self: var RlpWriter, ab: ArrayBuf[N, byte]) =
  ## Encoded as a blob of the actual length, identical to `seq[byte]` -
  ## the remaining capacity is not part of the encoding.
  self.appendBlob(ab.data())

template appendImpl(self: var RlpWriter, data: openArray[char]) =
  self.appendBlob(data.toOpenArrayByte(0, data.high))

template appendImpl(self: var RlpWriter, data: string) =
  self.appendBlob(data.toOpenArrayByte(0, data.high))

template appendImpl(self: var RlpWriter, i: SomeUnsignedInt) =
  self.appendInt(i)

template appendImpl(self: var RlpWriter, e: enum) =
  when ord(low(typeof(e))) < 0:
    {.error: "Signed enum encoding is not defined for rlp".}
  self.appendInt(uint64(e))

template appendImpl(self: var RlpWriter, b: bool) =
  self.appendInt(uint64(b))

proc appendImpl[T](self: var RlpWriter, list: openArray[T]) =
  mixin append

  self.startList list.len
  for i in 0 ..< list.len:
    self.append list[i]

template innerType[T](_: type Opt[T]): typedesc =
  T

func countNestedListsDepth(T: type): int {.compileTime.} =
  mixin enumerateRlpFieldTypes

  template op(RT, fN, FieldType) {.used.} =
    result += countNestedListsDepth(FieldType)

  when T is Opt:
    result += countNestedListsDepth(innerType(T))
  elif T is UInt256:
    discard
  elif T is object or T is tuple:
    inc result
    enumerateRlpFieldTypes(T, op)
  elif T is seq or T is array:
    inc result
    result += countNestedListsDepth(elementType(declval(T)))

func countNestedListsDepth[E](T: type openArray[E]): int =
  countNestedListsDepth(seq[E])

func countOptionalFields(T: type): int {.compileTime.} =
  mixin enumerateRlpFieldTypes

  # closure signature matches the one in object_serialization.nim
  template op(RT, fN, FieldType) {.used.} =
    when FieldType is Opt:
      inc result
    else: # this will count only optional fields at the end
      result = 0

  enumerateRlpFieldTypes(T, op)

proc validateOptionalFields(obj: object | tuple) =
  ## Trailing optional fields are encoded by omission, so a present optional
  ## field requires all trailing optional fields before it to be present.
  mixin enumerateRlpFields

  var missing: cstring = nil

  template op(RT, fN, f) {.used.} =
    when f is Opt:
      if f.isSome:
        doAssert missing == nil, $missing & " expected"
      elif missing == nil:
        missing = cstring(fN)
    else:
      doAssert missing == nil, $missing & " expected"

  enumerateRlpFields(obj, op)

proc countFieldsRuntime(obj: object | tuple): int =
  mixin enumerateRlpFields

  var numOptionals: int = 0

  template op(RT, fN, f) {.used.} =
    when f is Opt:
      if f.isSome: # if optional and non empty
        inc numOptionals
    else: # if  mandatory field
      inc result
      numOptionals = 0 # count only optionals at the end (after mandatory)

  enumerateRlpFields(obj, op)
  result += numOptionals

proc appendRecordType*(
    self: var RlpWriter, obj: object | tuple, wrapInList = wrapObjsInList
) =
  mixin enumerateRlpFields, append

  type ObjType = type obj

  const cof = countOptionalFields(ObjType)

  when cof > 0:
    validateOptionalFields(obj)

  if wrapInList:
    when cof > 0:
      self.startList(obj.countFieldsRuntime)
    else:
      self.startList(ObjType.rlpFieldsCount)

  template op(RecordType, fieldName, field) {.used.} =
    when hasCustomPragmaFixed(RecordType, fieldName, rlpCustomSerialization):
      append(self, obj, field)
    elif field is Opt and cof > 0:
      # this works for optional fields at the end of an object/tuple
      # if the optional field is followed by a mandatory field,
      # custom serialization for a field or for the parent object
      # will be better
      if field.isSome:
        append(self, field.unsafeGet)
    else:
      append(self, field)

  enumerateRlpFields(obj, op)

template appendImpl(self: var RlpWriter, data: object) =
  self.appendRecordType(data)

template appendImpl(self: var RlpWriter, data: tuple) =
  self.appendRecordType(data)

# We define a single `append` template with a pretty low specificity
# score in order to facilitate easier overloading with user types:
template append*[T](w: var RlpWriter, data: T) =
  appendImpl(w, data)

template append*(w: var RlpWriter, data: SomeSignedInt) =
  {.error: "Signed integer encoding is not defined for rlp".}

proc initRlpList*(listSize: int, capacity = defaultWriterCapacity): RlpDefaultWriter =
  result = initRlpWriter(capacity)
  startList(result, listSize)

template withTracker*(v, body) =
  mixin append

  type T = typeof v
  const nestedListsDepth = countNestedListsDepth(T)

  var tracker {.inject.} =
    when nestedListsDepth > 0:
      StaticRlpLengthTracker[nestedListsDepth]()
    elif nestedListsDepth == 0:
      DynamicRlpLengthTracker()
  tracker.initLengthTracker()
  tracker.append(v)
  body

proc encode*[T](v: T): seq[byte] =
  mixin append

  withTracker(v):
    var writer = initTwoPassWriter(tracker)
    writer.append(v)
    move(writer.finish)

from ../common/transactions import Transaction
  
proc computeRlpHash*[T](v: T): Hash32 =  
  mixin append

  when T is Transaction:
    {.fatal: "Transaction not allowed to compute rlpHash using this function, use computeTxHash instead".}
    
  withTracker(v):
    var writer = initHashWriter(tracker)
    writer.append(v)
    writer.finish()

func encodeInt*(i: SomeUnsignedInt): RlpIntBuf =
  var buf: RlpIntBuf

  if i == typeof(i)(0):
    buf.add BLOB_START_MARKER
  elif i < typeof(i)(BLOB_START_MARKER):
    buf.add byte(i)
  else:
    let bytesNeeded = uint64(i).bytesNeeded

    buf.add(BLOB_START_MARKER + byte(bytesNeeded))
    buf.setLen(buf.len + bytesNeeded)
    buf.writeBigEndian(i, buf.len - 1, bytesNeeded)

  buf

macro encodeList*(args: varargs[untyped]): seq[byte] =
  var
    listLen = args.len
    writer = genSym(nskVar, "rlpWriter")
    body = newStmtList()
    append = bindSym("append", brForceOpen)

  for arg in args:
    body.add quote do:
      `append`(`writer`, `arg`)

  result = quote:
    var `writer` = initRlpList(`listLen`)
    `body`
    move(finish(`writer`))

proc getEncodedLength*[T](v: T): int =
  mixin append

  withTracker(v):
    return tracker.finish()

proc getEncodedLengthAndHash*[T](v: T): (int, Hash32) =
  mixin append

  withTracker(v):
    var writer = initHashWriter(tracker)
    writer.append(v)
    return (tracker.finish(), writer.finish())
