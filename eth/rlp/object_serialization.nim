# eth
# Copyright (c) 2019-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push gcsafe, raises: [].}

import stew/shims/[iterators, macros], pkg/results

export results

template rlpIgnore*() {.pragma.}
  ## Specifies that a certain field should be ignored for the purposes
  ## of RLP serialization

template rlpCustomSerialization*() {.pragma.}
  ## This pragma can be applied to a record field to enable the
  ## use of custom `read` and `append` overloads that also take
  ## a reference to the object holding the field.

template isRlpObject*(T: type): bool =
  ## Extension point for marking a type as a known RLP object whose object
  ## declaration in Nim matches its RLP serialization - fields are of the
  ## right type and in the right order.
  ##
  ## An overload of this helper should be provided for any object type that
  ## does not override `append` (and `maxLen` where applicable), that is used
  ## with the RLP library.
  false

template rlpObjectDiag*(T: type) =
  ## Emits a diagnostic when `T` is encoded with the generic field encoder
  ## but `isRlpObject(T)` has not been declared.
  ##
  ## The `isRlpObject(T)` expression is resolved at the call site (where user
  ## overloads are visible) rather than in this template's own scope.
  mixin isRlpObject
  when not isRlpObject(T):
    {.
      warning:
        "RLP object '" & $T & "' is encoded with the generic field " &
        "encoder. If it has a custom RLP serializer, make sure the file " &
        "defining it is imported, or declare 'isRlpObject(" & $T & ")' " &
        "to acknowledge the encoding."
    .}

template enumerateRlpFields*[T](x: T, op: untyped) =
  type RecordType {.used.} = type x
  for fieldName, field in fieldPairs(x):
    when not hasCustomPragmaFixed(RecordType, fieldName, rlpIgnore):
      op(RecordType, fieldName, field)

template enumerateRlpFieldTypes*(T: type, op: untyped) =
  for fieldName, FieldType in fieldTypePairs(T):
    when not hasCustomPragmaFixed(T, fieldName, rlpIgnore):
      op(T, fieldName, FieldType)

func rlpFieldsCount*(T: type): int =
  mixin enumerateRlpFieldTypes

  func helper(): int =
    template countFields(RT, n, x) {.used.} =
      inc result

    enumerateRlpFieldTypes(T, countFields)

  const res = helper()
  return res

func countOptionalFields*(T: type): int =
  mixin enumerateRlpFieldTypes

  # closure signature matches the one in object_serialization.nim
  template op(RT, fN, FieldType) {.used.} =
    when FieldType is Opt:
      inc result
    else: # this will count only optional fields at the end
      result = 0

  enumerateRlpFieldTypes(T, op)

proc validateOptionalFields*(obj: object | tuple) =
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
