{.push raises: [].}

import
  std/streams,
  ../../eth/rlp

proc toFile*(data: openArray[byte], fn: string) {.raises: [IOError, OSError].} =
  var s = newFileStream(fn, fmWrite)
  if data.len > 0:
    s.writeData(addr data[0], data.len)
  s.close()

proc toFile*(data: ArrayBuf, fn: string) {.raises: [IOError, OSError].} =
  toFile(data.data(), fn)

template checkRoundTrip*(payload: openArray[byte], T: type) =
  ## Decoding must be canonical: whenever `payload` decodes to a `T` without
  ## leftover bytes, encoding that `T` must give back `payload`.
  mixin read, append
  block:
    var
      reader = rlpFromBytes(payload)
      decoded: T
      isDecoded = false
    try:
      decoded = reader.read(T)
      isDecoded = not reader.hasData
    except RlpError:
      discard
    if isDecoded:
      doAssert RlpBuf.encode(decoded, seq[byte]) == @payload,
        "non-canonical " & $T & " decoding"
