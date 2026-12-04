## The protobuf codec and the schema decoders: exact values, every refusal
## the strict reader adds to protobuf, and property tests over mutated and
## random input.
##
## The property tests use a seeded generator (`std/random`), so a failure
## reproduces; each reports the seed and the iteration. No mocks: the inputs
## are real tokens minted by the library and the upstream sample tokens.

import std/[options, os, random, strutils, unittest]
import biscuit
import biscuit/protobuf

const samplesDir =
  currentSourcePath().parentDir.parentDir / "upstream/biscuit/samples/v3"

proc readerFor(bytes: string): ProtoReader =
  initReader(bytes)

proc refusesBiscuit(data: string): bool =
  try:
    discard decodeBiscuit(data)
    false
  except FormatError:
    true

proc blockRefusal(data: string): Option[FormatErrorKind] =
  var table = SymbolTable()
  try:
    discard decodeBlock(data, table, thirdParty = false, 0)
    none(FormatErrorKind)
  except FormatError as e:
    some(e.kind)

proc varintBytes(v: uint64): string =
  result.writeVarint(v)

suite "varints and scalar fields":
  test "round trip at the edges":
    for v in [
      0'u64,
      1,
      127,
      128,
      255,
      300,
      16383,
      16384,
      uint64(high(uint32)),
      uint64(high(int64)),
      high(uint64),
    ]:
      var r = readerFor(varintBytes(v))
      check r.readVarint() == v
      check r.atEnd
    for v in [0'i64, -1, 1, low(int64), high(int64), -300]:
      var b = ""
      b.writeInt64Field(2, v)
      var r = readerFor(b)
      let (field, wire) = r.readKey()
      check field == 2 and wire == wtVarint
      check r.readInt64() == v

  test "malformed varints are refused":
    # Eleven bytes.
    var r1 = readerFor(repeat('\x80', 10) & "\x01")
    expect ProtobufError:
      discard r1.readVarint()
    # Ten bytes whose last carries more than the 64th bit.
    var r2 = readerFor(repeat('\xff', 9) & "\x02")
    expect ProtobufError:
      discard r2.readVarint()
    # Truncated.
    var r3 = readerFor("\x80\x80")
    expect ProtobufError:
      discard r3.readVarint()

  test "keys: field 0, group wire types and unknown wire types are refused":
    for key in [
      0'u64 shl 3,
      (1'u64 shl 3) or 3,
      (1'u64 shl 3) or 4,
      (1'u64 shl 3) or 6,
      (1'u64 shl 32) shl 3,
    ]:
      var r = readerFor(varintBytes(key))
      expect ProtobufError:
        discard r.readKey()

  test "range checks of uint32, bool and enum fields":
    var r1 = readerFor(varintBytes(uint64(high(uint32)) + 1))
    expect ProtobufError:
      discard r1.readUint32()
    var r2 = readerFor(varintBytes(2))
    expect ProtobufError:
      discard r2.readBool()
    var r3 = readerFor(varintBytes(uint64(high(int32)) + 1))
    expect ProtobufError:
      discard r3.readEnum()

  test "a length past the end of the message is refused":
    var r = readerFor(varintBytes(5) & "abc")
    expect ProtobufError:
      discard r.readLengthDelimited()

suite "schema decoders":
  test "a block round-trips through the encoder":
    let b = parseBlockSource(
      """
      fact(1, -2, "s\"q", 2020-01-01T00:00:00Z, hex:00ff, true, {1, 2}, null, [1, "a"], {"k": [true], 3: null});
      head($x) <- fact($x, $y), $y.type() == "integer", [1].any($e -> $e == $x) trusting previous;
      check all fact($x), $x.matches("^a") || $x.length() > 2;
      reject if fact($x), ($x + 1).try_or(0) > 1;
      """
    )
    var it = initInterner(SymbolTable())
    let bytes = encodeBlock(b, it)
    var table = SymbolTable()
    let d = decodeBlock(bytes, table, thirdParty = false, 0)
    check printBlock(d.datalog) == printBlock(b)
    check d.datalog.version == DatalogV3_3
    check d.symbols == it.added

  test "unknown fields, repeated singular fields and missing required fields":
    var base = ""
    base.writeVarintField(3, 3) # version
    check blockRefusal(base).isNone
    var unknown = base
    unknown.writeVarintField(9, 1)
    check blockRefusal(unknown) == some(feBlockDeserialization)
    var twice = base
    twice.writeVarintField(3, 3)
    check blockRefusal(twice) == some(feBlockDeserialization)
    # A rule without a head.
    var noHead = base
    var rule = ""
    noHead.writeBytesField(5, rule)
    check blockRefusal(noHead) == some(feBlockDeserialization)

  test "versions: missing, out of range, and below what the content needs":
    check blockRefusal("").get == feVersion
    var v7 = ""
    v7.writeVarintField(3, 7)
    check blockRefusal(v7).get == feVersion
    # `reject if` declared as v3.0.
    var b = parseBlockSource("reject if true;")
    b.version = DatalogV3_0
    var it = initInterner(SymbolTable())
    check blockRefusal(encodeBlock(b, it)).get == feVersion

  test "symbol tables: default symbols, repeats and unknown references":
    var dup = ""
    dup.writeBytesField(1, "read") # a default symbol
    dup.writeVarintField(3, 3)
    check blockRefusal(dup).get == feSymbolTableOverlap
    var rep = ""
    rep.writeBytesField(1, "x")
    rep.writeBytesField(1, "x")
    rep.writeVarintField(3, 3)
    check blockRefusal(rep).get == feSymbolTableOverlap
    # A fact naming symbol 1024 with an empty table.
    var pred = ""
    pred.writeVarintField(1, 1024)
    var term = ""
    term.writeInt64Field(2, 1)
    pred.writeBytesField(2, term)
    var fact = ""
    fact.writeBytesField(1, pred)
    var unknown = ""
    unknown.writeVarintField(3, 3)
    unknown.writeBytesField(4, fact)
    check blockRefusal(unknown).get == feUnknownSymbol

  test "names the text cannot write are refused":
    # A predicate named `a b`.
    var pred = ""
    pred.writeVarintField(1, 1024)
    var term = ""
    term.writeInt64Field(2, 1)
    pred.writeBytesField(2, term)
    var fact = ""
    fact.writeBytesField(1, pred)
    var b = ""
    b.writeBytesField(1, "a b")
    b.writeVarintField(3, 3)
    b.writeBytesField(4, fact)
    check blockRefusal(b).get == feInvalidContent

  test "expressions no text writes are refused":
    # `1 +` with one operand.
    var value = ""
    var term = ""
    term.writeInt64Field(2, 1)
    value.writeBytesField(1, term)
    var add = ""
    var addOp = ""
    addOp.writeVarintField(1, uint64(ord(boAdd)))
    add.writeBytesField(3, addOp)
    var expr = ""
    expr.writeBytesField(1, value)
    expr.writeBytesField(1, add)
    var query = ""
    var head = ""
    head.writeVarintField(1, 27) # "query"
    query.writeBytesField(1, head)
    query.writeBytesField(3, expr)
    var check = ""
    check.writeBytesField(1, query)
    var b = ""
    b.writeVarintField(3, 3)
    b.writeBytesField(6, check)
    check blockRefusal(b).get == feInvalidContent

  test "sets of mixed kinds or holding sets are refused":
    proc setOf(items: seq[string]): string =
      var s = ""
      for i in items:
        s.writeBytesField(1, i)
      result.writeBytesField(7, s)

    var one = ""
    one.writeInt64Field(2, 1)
    var t = ""
    t.writeBoolField(6, true)
    for items in [@[one, t], @[setOf(@[one])]]:
      var pred = ""
      pred.writeVarintField(1, 27)
      pred.writeBytesField(2, setOf(items))
      var fact = ""
      fact.writeBytesField(1, pred)
      var b = ""
      b.writeVarintField(3, 3)
      b.writeBytesField(4, fact)
      check blockRefusal(b).get == feInvalidContent

  test "nesting beyond the limit is refused, not overflowed":
    var term = ""
    term.writeInt64Field(2, 1)
    for i in 0 .. MaxNesting + 5:
      var arr = ""
      arr.writeBytesField(1, term)
      term = ""
      term.writeBytesField(9, arr)
    var pred = ""
    pred.writeVarintField(1, 27)
    pred.writeBytesField(2, term)
    var fact = ""
    fact.writeBytesField(1, pred)
    var b = ""
    b.writeVarintField(3, 6)
    b.writeBytesField(4, fact)
    check blockRefusal(b).get == feInvalidContent

  test "Biscuit envelope: required fields and the proof's one value":
    check refusesBiscuit("")
    let root = generatePrivateKey()
    let t = mint(root, parseBlockSource("a(1);"))
    var c = t.container
    check not refusesBiscuit(encodeBiscuit(c))
    var twoProofs = encodeBiscuit(c)
    var proof = ""
    proof.writeBytesField(1, c.proof)
    proof.writeBytesField(2, "sig")
    twoProofs.writeBytesField(4, proof)
    check refusesBiscuit(twoProofs)

suite "property tests":
  let root = generatePrivateKey()
  let rootPublic = root.publicKey
  let base = mint(
      root, parseBlockSource("right(\"f\", \"read\"); n(1, [2], {\"k\": null});")
    )
    .append(
      parseBlockSource(
        "check if operation(\"read\"), time($t), $t < 2030-01-01T00:00:00Z;"
      )
    )
  let baseBytes = base.toBytes
  var printed: seq[string]
  for i in 0 ..< base.blockCount:
    printed.add base.printBlockSource(i)

  test "mutated tokens: refused with a FormatError or accepted unchanged":
    # Bit flips, byte changes, truncations, insertions and deletions. A
    # mutated token is either refused with a FormatError, or it is accepted
    # and holds exactly the Datalog of the original: every block is signed.
    var rng = initRand(20261204)
    var accepted = 0
    var refused = 0
    var mutated = 0
    for iteration in 0 ..< 20000:
      var m = baseBytes
      case rng.rand(4)
      of 0:
        let i = rng.rand(m.high)
        m[i] = char(uint8(m[i]) xor uint8(1 shl rng.rand(7)))
      of 1:
        m[rng.rand(m.high)] = char(rng.rand(255))
      of 2:
        m.setLen(rng.rand(m.high))
      of 3:
        m.insert($char(rng.rand(255)), rng.rand(m.len))
      else:
        let a = rng.rand(m.high)
        m.delete(a .. min(m.high, a + rng.rand(8)))
      if m == baseBytes:
        continue
      inc mutated
      try:
        let t = fromBytes(m, rootPublic)
        inc accepted
        check t.blockCount == base.blockCount
        for i in 0 ..< t.blockCount:
          if t.printBlockSource(i) != printed[i]:
            checkpoint "iteration " & $iteration
            fail()
      except FormatError:
        inc refused
    # Vacuity: nearly every mutation reaches a refusal; the few accepted
    # ones changed nothing the token signs (a length re-encoded, say).
    checkpoint "mutated " & $mutated & ", accepted " & $accepted & ", refused " &
      $refused
    check mutated > 19000
    check refused * 100 > mutated * 99

  test "random bytes never crash the decoders":
    var rng = initRand(42)
    for iteration in 0 ..< 20000:
      var s = newString(rng.rand(200))
      for c in s.mitems:
        c = char(rng.rand(255))
      try:
        discard decodeBiscuit(s)
      except FormatError:
        discard
      var table = SymbolTable()
      try:
        discard decodeBlock(s, table, thirdParty = rng.rand(1) == 1, 0)
      except FormatError:
        discard

  test "mutated blocks: refused, or decoded to a block that re-encodes to itself":
    # Decoding is a function of the bytes: whatever a mutated block decodes
    # to, encoding that and decoding again gives the same Datalog.
    var rng = initRand(7)
    var sources: seq[string]
    for f in walkFiles(samplesDir / "*.bc"):
      sources.add f
    check sources.len > 0
    var decoded = 0
    for iteration in 0 ..< 5000:
      let c =
        try:
          decodeBiscuit(readFile(sources[rng.rand(sources.high)]))
        except FormatError:
          continue
      var data = c.authority.data
      if data.len == 0:
        continue
      let i = rng.rand(data.high)
      data[i] = char(uint8(data[i]) xor uint8(1 shl rng.rand(7)))
      var table = SymbolTable()
      try:
        let d = decodeBlock(data, table, thirdParty = false, 0)
        inc decoded
        var it = initInterner(SymbolTable())
        let again = encodeBlock(d.datalog, it)
        var table2 = SymbolTable()
        let d2 = decodeBlock(again, table2, thirdParty = false, 0)
        if printBlock(d2.datalog) != printBlock(d.datalog):
          checkpoint "iteration " & $iteration
          fail()
      except FormatError:
        discard
    check decoded > 0
