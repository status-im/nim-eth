## rlp

### Introduction

A Nim implementation of the Recursive Length Prefix encoding (RLP) as specified
in the Ethereum's [Yellow Paper](https://ethereum.github.io/yellowpaper/paper.pdf)
and [Wiki](https://github.com/ethereum/wiki/wiki/RLP).


### Reading RLP data

The `Rlp` type provided by this library represents a cursor over an RLP-encoded
byte stream.
``` nim
proc rlpFromBytes*(data: openArray[byte]): Rlp
```

### Streaming API

Once created, the `Rlp` object will offer procs such as `isList`, `isBlob`,
`getType`, `listLen`, `blobLen` to determine the type of the value under
the cursor. The contents of blobs can be extracted with procs such as
`toString`, `toBytes` and `toInt` without advancing the cursor.

Lists can be traversed with the standard `items` iterator, which will advance
the cursor to each sub-item position and yield the `Rlp` object at that point.
As an alternative, `listElem` can return a new `Rlp` object adjusted to a
particular sub-item position without advancing the original cursor.
Keep in mind that copying `Rlp` objects is cheap and you can create as many
cursors pointing to different positions in the RLP stream as necessary.

`skipElem` will advance the cursor to the next position in the current list.
`hasData` will indicate that there are no more bytes in the stream that can
be consumed.

Another way to extract data from the stream is through the universal `read`
proc that accepts a type as a parameter. You can pass any supported type
such as `string`, `int`, `seq[T]`, etc, including composite user-defined
types (see [Object Serialization](#object-serialization)). The cursor
will be advanced just past the end of the consumed object.

The `toXX` and `read` family of procs may raise a `RlpTypeMismatch` in case
of type mismatch with the stream contents under the cursor. A corrupted
RLP stream or an attempt to read past the stream end will be signaled
with the `MalformedRlpError` exception. If the RLP stream includes data
that cannot be processed on the current platform (e.g. an integer value
that is too large), the library will raise an `UnsupportedRlpError` exception.

### DOM API

Calling `Rlp.toNodes` at any position within the stream will return a tree
of `RlpNode` objects representing the collection of values starting at that
position:

``` nim
type
  RlpNodeType* = enum
    rlpBlob
    rlpList

  RlpNode* = object
    case kind*: RlpNodeType
    of rlpBlob:
      bytes*: seq[byte]
    of rlpList:
      elems*: seq[RlpNode]
```

As a short-cut, you can also call `decode` directly on a byte sequence to
avoid creating a `Rlp` object when obtaining the nodes.
For debugging purposes, you can also create a human readable representation
of the Rlp nodes by calling the `inspect` proc:

``` nim
proc inspect*(self: Rlp, indent = 0): string
```

### Creating RLP data

The `RlpWriter` type can be used to encode RLP data. Instances are created
with the `initRlpWriter` proc. This should be followed by one or more calls
to `append` which is overloaded to accept arbitrary values. Finally, you can
call `finish` to obtain the final `seq[byte]`.

If the end result should be a RLP list of particular length, you can replace
the initial call to `initRlpWriter` with `initRlpList(n)`. Calling `finish`
before writing the sufficient number of elements will then result in an assertion failure.

As an alternative short-cut, you can also call `encode` on an arbitrary value
(including sequences and user-defined types) to execute all of the steps at
once and directly obtain the final RLP bytes. `encodeList(varargs)` is another
short-cut for creating RLP lists.

### Buffered encoding (`RlpBufWriter`)

The `RlpBufWriter` encoder has no `startList`/`wrapEncoding`: the byte
length of every list must be known before its marker is written. The length
computation is handled by bookkeeping: the `RlpBuf` entry points run a
length-only pass that records the content length of every list boundary
in fixed-size inline storage, and the write pass consumes those records - so
the value is traversed exactly twice, regardless of nesting depth. Values
that exceed the bookkeeping (more boundaries than it can record) fall back
to a recursive length computation - still correct, slower for those
boundaries. The `RlpBuf` type provides the high-level entry points:

- `RlpBuf.encode(v)` - the RLP bytes, using an allocation-free `ArrayBuf`
  when the maximum encoded size is known at compile time, otherwise a `seq`
  (generic code over the result must handle both - `ArrayBuf.data()` yields
  the bytes).
- `RlpBuf.len(v)` - the length in bytes of the RLP encoding of `v`.
- `RlpBuf.computeHash(v)` - the keccak256 hash of the RLP encoding of `v`.

To encode with a `RlpBufWriter` directly, create it with one of the storages
(`RlpPreallocated`, `RlpHashBuf`, or `RlpLenBuf` for a length-only pass)
and call `append` (overloaded like the old API) on it.

For a type whose encoding is a plain list of its fields, the generic object
`append` precomputes the field length with a length-only pass and writes the
list marker. For a type whose encoding differs (a type-dependent field set,
a detached type byte, a nested list, ...), provide an `append` overload that
writes the list marker itself (via `withListLen`)
and an `appendFields` overload for the list content. See `appendFields`
below.

Because the value is traversed twice, `append`/`appendFields`/`appendItem`
overloads must be side-effect-free and must not contain control flow such as
`return`. The entry points (`RlpBuf.encode`/`len`/`computeHash`) are
`func`s, so the compiler rejects side effects - but it does not reject an
early `return` inside an inlined `withListLen` body: that would skip the
bookkeeping commit and silently corrupt the lengths of everything that
follows.

The `RlpBuf` entry points are the preferred way to encode: no length
book-keeping by the caller, purity enforced, and faster than the streaming
API for one-shot encoding. Reach for `RlpWriter`/`initRlpWriter` when
building a value incrementally (the `RlpBuf` writers have no incremental
mode with book-keeping), or when you need `encodeList`'s varargs shape.

### Custom field serialization (`appendFields`)

The `appendFields` proc is the extension point for custom serialization of
object fields with the `RlpBufWriter` API. By default it appends each field in
declaration order (honoring `rlpIgnore`/`rlpCustomSerialization` and omitting
trailing absent `Opt` fields), mirroring the generic field encoder. Override it
with a `proc appendFields(w: var RlpBufWriter, x: T)` for a type whose field
encoding differs from its field declaration. The override is picked up by the
generic object `append` and must be safe to run on a length-only writer (it is
run once for the length pass and once for the data pass), side-effect-free,
and without control flow such as `return`:

``` nim
type
  MyType = object
    a: uint64
    b: uint64
    c: string

proc appendFields*(w: var RlpBufWriter, x: MyType) =
  w.append(x.a)
  w.append((x.b, x.c))  # nested list of two
```

The built-in types with custom encodings (`Transaction`, `Receipt`,
`StoredReceipt`, `TransactionFrame`, `Authorization`, `BlockHashOrNumber`, ...)
provide `appendFields`/`append` overloads this way, so `RlpBuf.encode`/`len`/
`computeHash` produce the same bytes as the old `RlpWriter` API.

An override that emits more bytes than the default field-derived bound
accounts for (e.g. `appendAsBlob`, which adds a length prefix) must come
with a matching `RlpBuf.maxLen` override: `RlpBuf.encode` trusts `maxLen`
as a hard upper bound and writes without bounds checks, so an
under-estimate is memory-unsafe, not merely wasteful.

### Custom list-item serialization (`appendItem`)

The `appendItem` template is the extension point for custom serialization of
individual items in the default seq/openArray writer. By default it just calls
`append` on the item. Override it with a `proc appendItem(w: var RlpBufWriter,
item: T)` for a type whose list items need a different encoding than their
standalone encoding - the receipt case being the canonical example, where a
legacy receipt is appended as-is but a typed receipt is wrapped in an extra
blob layer. The override is picked up by the default seq/openArray `append`
and must be safe to run on a length-only writer, side-effect-free, and
without control flow such as `return`:

``` nim
proc appendItem*(w: var RlpBufWriter, rec: Receipt) =
  if rec.receiptType == LegacyReceipt:
    w.append(rec)
  else:
    w.appendAsBlob(rec)  # typed receipts are wrapped in a blob
```

With this override in place, `append(w, receipts)` for a `seq[Receipt]` needs
no dedicated overload - the generic seq writer applies `appendItem` to each
item.

### Object serialization

As previously explained, generic procs such as `read`, `append`, `encode` and
`decode` can be used with arbitrary used-defined object types. By default, the
library will serialize all of the fields of the object in declaration order
using the `fields` iterator, but you can exclude fields from serialization by
employing the `rlpIgnore` pragma:

``` nim
## example usage:

type
  Transaction = object
    sender: string
    receiver: string
    amount: uint64
    time {.rlpIgnore.}: DateTime

...

var t1 = rlp.read(Transaction)
var bytes = encode(t1)
var t2 = bytes.decode(Transaction)
```

In rare circumstances, you may need to serialize the same field type
differently depending on the enclosing object type. You can use the
`rlpCustomSerialization` pragma to achieve this.

### Acknowledging RLP object encoding (`isRlpObject`)

When a type is encoded with the generic field encoder, the library emits a
compile-time warning if no `isRlpObject` overload has been declared for it.
This catches the common mistake of forgetting to import a file that defines a
custom RLP serializer for a type, causing a silent fallback to the generic
field encoder.

To suppress the warning, declare an `isRlpObject` overload returning `true`
for your type. The recommended convention is to declare it in the same file
as the type's custom RLP serializer (its `append`/`read` overloads), so that
if the serializer's file is not imported, the overload disappears with it and
the warning fires again.

Types that intentionally use the generic field encoder should also declare
this overload (next to the type definition) to suppress the warning:

``` nim
type
  MyType = object
    x: uint64
    y: string

func isRlpObject*(T: type MyType): bool = true
```

### Optional fields

Optional fields use `Opt[T]` of `results`.
But the decoder and encoder assume optional fields are always added at the end of the RLP object.
You can never set a field to `None` unless all following fields are also `None`.

```nim
## Example

type
  RlpObject = object
    size: uint64
    color: Opt[uint64]
    width: Opt[uint64]
```

If `color` is `none`, `width` should also `none`. If `color` is `some`, `width` can be both.
If `color` is `none`, but `width` is some, it will raise assertion error.

### Contributing / Testing

To test the correctness of any modifications to the library, please execute
`nimble test` at the root of the repo.

