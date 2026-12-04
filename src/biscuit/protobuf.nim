## A small Protocol Buffers wire-format reader and writer.
##
## It implements only what the Biscuit schema (`upstream/biscuit/schema.proto`,
## proto2) uses: varints, 64-bit-free scalar fields, length-delimited fields
## and nested messages. The wire format is
## https://protobuf.dev/programming-guides/encoding/.
##
## The reader is strict on purpose, because every byte it reads came from a
## token holder:
##
## - a varint longer than ten bytes, or whose tenth byte carries more than the
##   64th bit, is refused (it cannot be a 64-bit value);
## - a field number 0, a field number above 2^29 - 1, and the group wire
##   types 3 and 4 are refused;
## - a length that runs past the end of the enclosing message is refused;
## - the message decoders built on it (`format.nim`) refuse unknown fields and
##   a second occurrence of a non-repeated field, where protobuf itself would
##   skip the one and merge the other. A Biscuit is signed bytes, so a field
##   the schema does not name has no meaning anyone could rely on.
##
## Nothing here allocates more than the input it is given: a length is checked
## against the remaining input before any slice is taken.

type
  ProtobufError* = object of ValueError
    ## The input is not well-formed protobuf, or not the message expected.

  WireType* = enum
    wtVarint = 0
    wtFixed64 = 1
    wtLengthDelimited = 2
    wtStartGroup = 3
    wtEndGroup = 4
    wtFixed32 = 5

  ProtoReader* = object ## A cursor over one message's bytes: `data[pos ..< limit]`.
    data: string
    pos: int
    limit: int

const MaxFieldNumber = (1 shl 29) - 1

proc fail(msg: string) {.noreturn, raises: [ProtobufError].} =
  raise newException(ProtobufError, msg)

func initReader*(data: string): ProtoReader =
  ProtoReader(data: data, pos: 0, limit: data.len)

func atEnd*(r: ProtoReader): bool =
  r.pos >= r.limit

proc readVarint*(r: var ProtoReader): uint64 {.raises: [ProtobufError].} =
  ## A base-128 varint of at most ten bytes.
  var shift = 0
  for i in 0 ..< 10:
    if r.pos >= r.limit:
      fail("truncated varint")
    let b = uint64(uint8(r.data[r.pos]))
    inc r.pos
    if i == 9 and b > 1'u64:
      fail("varint does not fit in 64 bits")
    result = result or ((b and 0x7f'u64) shl shift)
    if (b and 0x80'u64) == 0:
      return
    shift += 7
  fail("varint longer than ten bytes")

proc readKey*(r: var ProtoReader): (int, WireType) {.raises: [ProtobufError].} =
  ## The next field's number and wire type.
  let key = r.readVarint()
  let field = key shr 3
  let wire = int(key and 7)
  if field == 0 or field > uint64(MaxFieldNumber):
    fail("invalid field number " & $field)
  case wire
  of 0:
    result = (int(field), wtVarint)
  of 1:
    result = (int(field), wtFixed64)
  of 2:
    result = (int(field), wtLengthDelimited)
  of 5:
    result = (int(field), wtFixed32)
  else:
    fail("unsupported wire type " & $wire & " for field " & $field)

proc readLengthDelimited*(r: var ProtoReader): string {.raises: [ProtobufError].} =
  ## The bytes of a length-delimited field.
  let n = r.readVarint()
  if n > uint64(r.limit - r.pos):
    fail("length-delimited field runs past the end of its message")
  let start = r.pos
  r.pos += int(n)
  result = r.data[start ..< r.pos]

proc expectWire*(field: int, got, want: WireType) {.raises: [ProtobufError].} =
  if got != want:
    fail("field " & $field & " has wire type " & $got & ", expected " & $want)

proc readUint32*(r: var ProtoReader): uint32 {.raises: [ProtobufError].} =
  ## A `uint32` field. Protobuf would truncate a larger value; that is refused.
  let v = r.readVarint()
  if v > uint64(high(uint32)):
    fail("uint32 field out of range")
  uint32(v)

proc readInt64*(r: var ProtoReader): int64 {.raises: [ProtobufError].} =
  ## An `int64` field: the varint is the two's complement of the value.
  cast[int64](r.readVarint())

proc readBool*(r: var ProtoReader): bool {.raises: [ProtobufError].} =
  ## A `bool` field. Only 0 and 1 are accepted.
  case r.readVarint()
  of 0'u64:
    false
  of 1'u64:
    true
  else:
    fail("bool field is neither 0 nor 1")

proc readEnum*(r: var ProtoReader): int32 {.raises: [ProtobufError].} =
  ## An enum field (an `int32` on the wire). Negative values are refused: no
  ## Biscuit enum has one.
  let v = r.readVarint()
  if v > uint64(high(int32)):
    fail("enum value out of range")
  int32(v)

type FieldSet* = object
  ## Which non-repeated fields of a message were seen, to refuse duplicates.
  seen: set[0 .. 31]

proc markOnce*(s: var FieldSet, field: int) {.raises: [ProtobufError].} =
  ## Records `field`; a second occurrence of the same field is refused.
  if field < 0 or field > 31:
    fail("field number " & $field & " out of the schema's range")
  if field in s.seen:
    fail("field " & $field & " occurs more than once")
  s.seen.incl field

func has*(s: FieldSet, field: int): bool =
  field in s.seen

proc require*(s: FieldSet, field: int, what: string) {.raises: [ProtobufError].} =
  ## A proto2 `required` field must be present.
  if field notin s.seen:
    fail("missing required field " & what)

# ---------------------------------------------------------------------------
# Writer
# ---------------------------------------------------------------------------

proc writeVarint*(buf: var string, v: uint64) =
  var x = v
  while x >= 0x80'u64:
    buf.add char((x and 0x7f'u64) or 0x80'u64)
    x = x shr 7
  buf.add char(x)

proc writeKey*(buf: var string, field: int, wire: WireType) =
  buf.writeVarint((uint64(field) shl 3) or uint64(ord(wire)))

proc writeVarintField*(buf: var string, field: int, v: uint64) =
  buf.writeKey(field, wtVarint)
  buf.writeVarint(v)

proc writeInt64Field*(buf: var string, field: int, v: int64) =
  buf.writeVarintField(field, cast[uint64](v))

proc writeBoolField*(buf: var string, field: int, v: bool) =
  buf.writeVarintField(field, if v: 1'u64 else: 0'u64)

proc writeBytesField*(buf: var string, field: int, v: string) =
  ## A length-delimited field: bytes, a string, or a nested message.
  buf.writeKey(field, wtLengthDelimited)
  buf.writeVarint(uint64(v.len))
  buf.add v
