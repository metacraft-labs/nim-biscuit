## The Biscuit serialization, format version 3: the protobuf messages of
## `upstream/biscuit/schema.proto`, the symbol and public-key tables that
## turn their integer references into values, and the signed payloads
## (Biscuit specification, "Format", "Symbol table", "Public key tables",
## "Signed payload generation").
##
## Decoding refuses, with a `FormatError` naming the reason:
##
## - malformed protobuf, unknown fields, repeated singular fields, a missing
##   required field, an enum value the schema does not define;
## - a block declaring a Datalog version outside 3.0-3.3, or using a
##   construct its declared version does not have;
## - a symbol table that repeats a default symbol, a symbol of an earlier
##   block or one of its own; a public-key table that repeats a key;
## - a reference to a symbol or a public key the visible tables do not hold;
## - a name (predicate, variable, closure parameter, external function) the
##   Datalog text cannot write, and an expression no text writes (a malformed
##   stack, a closure where no operation takes one): such a block could
##   neither be printed nor reviewed;
## - a set holding a variable, a set, or elements of different kinds;
## - terms and closures nested deeper than `MaxNesting`.
##
## Symbols: a first-party block sees the default table, then the symbols of
## every earlier first-party block, then its own. A third-party block (one
## with an external signature) sees the default table and its own symbols,
## and its symbols and public keys do not extend the token's tables.

import std/[options, tables]
import ./crypto
import ./datalog
import ./printer
import ./protobuf

type
  FormatErrorKind* = enum
    feDeserialization ## the token is not a well-formed `Biscuit` message
    feBlockDeserialization ## a block is not a well-formed `Block` message
    feSignatureDeserialization ## a signature has an impossible encoding
    feInvalidSignature ## a signature does not verify
    feInvalidKey ## a public or secret key has an invalid encoding
    feVersion ## an unsupported Datalog version
    feSignatureVersion ## an unsupported or disallowed signature payload version
    feSymbolTableOverlap
    feUnknownSymbol
    fePublicKeyTableOverlap
    feUnknownPublicKey
    feInvalidContent ## a name or expression the Datalog text cannot write
    feSealed ## appending to, or sealing, a sealed token

  FormatError* = object of CatchableError
    kind*: FormatErrorKind
    blockIndex*: int ## the block concerned, -1 when none is

const DefaultSymbols* = [
  "read", "write", "resource", "operation", "right", "time", "role", "owner", "tenant",
  "namespace", "user", "team", "service", "admin", "email", "group", "member",
  "ip_address", "client", "client_ip", "domain", "path", "version", "cluster", "node",
  "hostname", "nonce", "query",
]
  ## The default symbol table (specification, "Symbol table"), numbered from
  ## 0; symbols a token defines are numbered from `SymbolOffset`.

const SymbolOffset* = 1024'u64

proc formatError*(
    kind: FormatErrorKind, msg: string, blockIndex = -1
) {.noreturn, raises: [FormatError].} =
  var e = newException(FormatError, msg)
  e.kind = kind
  e.blockIndex = blockIndex
  raise e

# ---------------------------------------------------------------------------
# Symbol and public-key tables
# ---------------------------------------------------------------------------

type SymbolTable* = object ## The symbols after the default ones, in order.
  symbols*: seq[string]
  keys*: seq[PublicKey]

func defaultIndex(s: string): int =
  for i, d in DefaultSymbols:
    if d == s:
      return i
  -1

proc lookupSymbol(
    t: SymbolTable, id: uint64, blockIndex: int
): string {.raises: [FormatError].} =
  if id < SymbolOffset:
    if id < uint64(DefaultSymbols.len):
      return DefaultSymbols[int(id)]
  elif id - SymbolOffset < uint64(t.symbols.len):
    return t.symbols[int(id - SymbolOffset)]
  formatError(feUnknownSymbol, "unknown symbol " & $id, blockIndex)

proc lookupKey(
    t: SymbolTable, id: int64, blockIndex: int
): PublicKey {.raises: [FormatError].} =
  if id >= 0 and id < int64(t.keys.len):
    return t.keys[int(id)]
  formatError(feUnknownPublicKey, "unknown public key " & $id, blockIndex)

type Interner* = object
  ## Assigns symbol and key numbers while serializing a block: existing
  ## entries keep theirs, new ones are appended to the block's own table.
  base: SymbolTable
  index: Table[string, uint64]
  added*: seq[string]
  addedKeys*: seq[PublicKey]

func initInterner*(base: SymbolTable): Interner =
  result.base = base
  for i, s in base.symbols:
    result.index[s] = SymbolOffset + uint64(i)

proc intern(it: var Interner, s: string): uint64 =
  let d = defaultIndex(s)
  if d >= 0:
    return uint64(d)
  let known = it.index.getOrDefault(s, 0'u64)
  if known != 0'u64:
    return known
  let id = SymbolOffset + uint64(it.base.symbols.len + it.added.len)
  it.added.add s
  it.index[s] = id
  id

proc internKey(it: var Interner, k: PublicKey): int64 =
  for i, existing in it.base.keys:
    if existing == k:
      return int64(i)
  for i, existing in it.addedKeys:
    if existing == k:
      return int64(it.base.keys.len + i)
  it.addedKeys.add k
  int64(it.base.keys.len + it.addedKeys.len - 1)

# ---------------------------------------------------------------------------
# Decoding the Datalog messages
# ---------------------------------------------------------------------------

type Decoder = object
  table: SymbolTable
  blockIndex: int

template guard(d: Decoder, body: untyped): untyped =
  ## Turns a protobuf error inside a block into a block format error.
  try:
    body
  except ProtobufError as e:
    formatError(feBlockDeserialization, e.msg, d.blockIndex)

proc decodeName(d: Decoder, id: uint64): string {.raises: [FormatError].} =
  result = d.table.lookupSymbol(id, d.blockIndex)
  if not isValidName(result):
    formatError(feInvalidContent, "invalid name " & escapeString(result), d.blockIndex)

proc decodePublicKey(
    data: string, blockIndex: int
): PublicKey {.raises: [FormatError].} =
  var r = initReader(data)
  var seen: FieldSet
  var alg: int32
  var key: string
  try:
    while not r.atEnd:
      let (field, wire) = r.readKey()
      case field
      of 1:
        expectWire(field, wire, wtVarint)
        seen.markOnce(1)
        alg = r.readEnum()
      of 2:
        expectWire(field, wire, wtLengthDelimited)
        seen.markOnce(2)
        key = r.readLengthDelimited()
      else:
        raise newException(ProtobufError, "unknown PublicKey field " & $field)
    seen.require(1, "PublicKey.algorithm")
    seen.require(2, "PublicKey.key")
  except ProtobufError as e:
    formatError(feDeserialization, e.msg, blockIndex)
  if alg notin [0'i32, 1'i32]:
    formatError(feInvalidKey, "unknown key algorithm " & $alg, blockIndex)
  try:
    parsePublicKey(Algorithm(alg), key)
  except InvalidKeyError as e:
    formatError(feInvalidKey, e.msg, blockIndex)
  except CryptoError as e:
    formatError(feInvalidKey, e.msg, blockIndex)

proc decodeTerm(d: Decoder, data: string, depth: int): Term {.raises: [FormatError].}

proc decodeTermList(
    d: Decoder, data: string, depth: int
): seq[Term] {.raises: [FormatError].} =
  ## `TermSet` and `Array`: one repeated `Term` field 1.
  d.guard:
    var r = initReader(data)
    while not r.atEnd:
      let (field, wire) = r.readKey()
      if field != 1:
        raise newException(ProtobufError, "unknown field " & $field)
      expectWire(field, wire, wtLengthDelimited)
      result.add d.decodeTerm(r.readLengthDelimited(), depth + 1)

proc decodeMap(d: Decoder, data: string, depth: int): Term {.raises: [FormatError].} =
  var entries: seq[MapEntry]
  d.guard:
    var r = initReader(data)
    while not r.atEnd:
      let (field, wire) = r.readKey()
      if field != 1:
        raise newException(ProtobufError, "unknown Map field " & $field)
      expectWire(field, wire, wtLengthDelimited)
      var er = initReader(r.readLengthDelimited())
      var seen: FieldSet
      var key: MapKey
      var value: Term
      while not er.atEnd:
        let (f2, w2) = er.readKey()
        case f2
        of 1:
          expectWire(f2, w2, wtLengthDelimited)
          seen.markOnce(1)
          var kr = initReader(er.readLengthDelimited())
          var kseen: FieldSet
          while not kr.atEnd:
            let (f3, w3) = kr.readKey()
            expectWire(f3, w3, wtVarint)
            case f3
            of 1:
              kseen.markOnce(1)
              key = MapKey(kind: mkInteger, intKey: kr.readInt64())
            of 2:
              kseen.markOnce(2)
              key = MapKey(
                kind: mkString,
                strKey: d.table.lookupSymbol(kr.readVarint(), d.blockIndex),
              )
            else:
              raise newException(ProtobufError, "unknown MapKey field " & $f3)
          if kseen.has(1) == kseen.has(2):
            raise newException(ProtobufError, "MapKey must hold exactly one value")
        of 2:
          expectWire(f2, w2, wtLengthDelimited)
          seen.markOnce(2)
          value = d.decodeTerm(er.readLengthDelimited(), depth + 1)
        else:
          raise newException(ProtobufError, "unknown MapEntry field " & $f2)
      seen.require(1, "MapEntry.key")
      seen.require(2, "MapEntry.value")
      if value.kind == tkVariable:
        formatError(feInvalidContent, "a map value cannot be a variable", d.blockIndex)
      entries.add MapEntry(key: key, value: value)
  mapTerm(entries)

proc decodeTerm(d: Decoder, data: string, depth: int): Term {.raises: [FormatError].} =
  if depth > MaxNesting:
    formatError(feInvalidContent, "terms nested too deeply", d.blockIndex)
  var found = false
  d.guard:
    var r = initReader(data)
    while not r.atEnd:
      let (field, wire) = r.readKey()
      if found:
        raise newException(ProtobufError, "Term holds more than one value")
      found = true
      case field
      of 1:
        expectWire(field, wire, wtVarint)
        result = varTerm(d.decodeName(uint64(r.readUint32())))
      of 2:
        expectWire(field, wire, wtVarint)
        result = intTerm(r.readInt64())
      of 3:
        expectWire(field, wire, wtVarint)
        result = strTerm(d.table.lookupSymbol(r.readVarint(), d.blockIndex))
      of 4:
        expectWire(field, wire, wtVarint)
        result = dateTerm(r.readVarint())
      of 5:
        expectWire(field, wire, wtLengthDelimited)
        result = bytesTerm(r.readLengthDelimited())
      of 6:
        expectWire(field, wire, wtVarint)
        result = boolTerm(r.readBool())
      of 7:
        expectWire(field, wire, wtLengthDelimited)
        let elems = d.decodeTermList(r.readLengthDelimited(), depth)
        for e in elems:
          if e.kind in {tkVariable, tkSet}:
            formatError(
              feInvalidContent, "sets cannot contain variables or sets", d.blockIndex
            )
          if e.kind != elems[0].kind:
            formatError(
              feInvalidContent, "set elements must have the same type", d.blockIndex
            )
        result = setTerm(elems)
      of 8:
        expectWire(field, wire, wtLengthDelimited)
        if r.readLengthDelimited().len != 0:
          raise newException(ProtobufError, "unknown Empty field")
        result = nullTerm()
      of 9:
        expectWire(field, wire, wtLengthDelimited)
        let elems = d.decodeTermList(r.readLengthDelimited(), depth)
        for e in elems:
          if e.kind == tkVariable:
            formatError(
              feInvalidContent, "arrays cannot contain variables", d.blockIndex
            )
        result = arrayTerm(elems)
      of 10:
        expectWire(field, wire, wtLengthDelimited)
        result = d.decodeMap(r.readLengthDelimited(), depth)
      else:
        raise newException(ProtobufError, "unknown Term field " & $field)
    if not found:
      raise newException(ProtobufError, "empty Term")

proc decodePredicate(d: Decoder, data: string): Predicate {.raises: [FormatError].} =
  d.guard:
    var r = initReader(data)
    var seen: FieldSet
    while not r.atEnd:
      let (field, wire) = r.readKey()
      case field
      of 1:
        expectWire(field, wire, wtVarint)
        seen.markOnce(1)
        result.name = d.decodeName(r.readVarint())
      of 2:
        expectWire(field, wire, wtLengthDelimited)
        result.terms.add d.decodeTerm(r.readLengthDelimited(), 0)
      else:
        raise newException(ProtobufError, "unknown Predicate field " & $field)
    seen.require(1, "Predicate.name")

proc decodeFact(d: Decoder, data: string): Predicate {.raises: [FormatError].} =
  ## A `Fact`: a message holding one `Predicate`.
  d.guard:
    var r = initReader(data)
    var seen: FieldSet
    while not r.atEnd:
      let (field, wire) = r.readKey()
      if field != 1:
        raise newException(ProtobufError, "unknown Fact field " & $field)
      expectWire(field, wire, wtLengthDelimited)
      seen.markOnce(1)
      result = d.decodePredicate(r.readLengthDelimited())
    seen.require(1, "Fact.predicate")

proc decodeOps(
  d: Decoder, data: seq[string], depth: int
): seq[Op] {.raises: [FormatError].}

proc decodeOp(d: Decoder, data: string, depth: int): Op {.raises: [FormatError].} =
  var found = false
  d.guard:
    var r = initReader(data)
    while not r.atEnd:
      let (field, wire) = r.readKey()
      if found:
        raise newException(ProtobufError, "Op holds more than one operation")
      found = true
      expectWire(field, wire, wtLengthDelimited)
      let inner = r.readLengthDelimited()
      case field
      of 1:
        result = Op(kind: okValue, value: d.decodeTerm(inner, 0))
      of 2, 3:
        # OpUnary and OpBinary: kind (field 1) and, for Ffi only, ffiName.
        var ir = initReader(inner)
        var seen: FieldSet
        var kind: int32
        var ffi = none(uint64)
        while not ir.atEnd:
          let (f2, w2) = ir.readKey()
          expectWire(f2, w2, wtVarint)
          case f2
          of 1:
            seen.markOnce(1)
            kind = ir.readEnum()
          of 2:
            seen.markOnce(2)
            ffi = some(ir.readVarint())
          else:
            raise newException(ProtobufError, "unknown operation field " & $f2)
        seen.require(1, "operation kind")
        if field == 2:
          if kind > int32(high(UnaryOp)):
            raise newException(ProtobufError, "unknown unary operation " & $kind)
          result = Op(kind: okUnary, unary: UnaryOp(kind))
          if (result.unary == uoFfi) != ffi.isSome:
            formatError(
              feInvalidContent, "ffiName is set exactly on external calls", d.blockIndex
            )
        else:
          if kind > int32(high(BinaryOp)):
            raise newException(ProtobufError, "unknown binary operation " & $kind)
          result = Op(kind: okBinary, binary: BinaryOp(kind))
          if (result.binary == boFfi) != ffi.isSome:
            formatError(
              feInvalidContent, "ffiName is set exactly on external calls", d.blockIndex
            )
        if ffi.isSome:
          result.ffiName = d.decodeName(ffi.get)
      of 4:
        if depth >= MaxNesting:
          formatError(feInvalidContent, "closures nested too deeply", d.blockIndex)
        var cr = initReader(inner)
        var params: seq[string]
        var ops: seq[string]
        while not cr.atEnd:
          let (f2, w2) = cr.readKey()
          case f2
          of 1:
            if w2 == wtVarint:
              params.add d.decodeName(uint64(cr.readUint32()))
            else:
              # A packed repeated field.
              expectWire(f2, w2, wtLengthDelimited)
              var pr = initReader(cr.readLengthDelimited())
              while not pr.atEnd:
                params.add d.decodeName(uint64(pr.readUint32()))
          of 2:
            expectWire(f2, w2, wtLengthDelimited)
            ops.add cr.readLengthDelimited()
          else:
            raise newException(ProtobufError, "unknown OpClosure field " & $f2)
        for i in 0 ..< params.len:
          for j in i + 1 ..< params.len:
            if params[i] == params[j]:
              formatError(
                feInvalidContent,
                "repeated closure parameter $" & params[i],
                d.blockIndex,
              )
        result = Op(kind: okClosure, params: params, body: d.decodeOps(ops, depth + 1))
      else:
        raise newException(ProtobufError, "unknown Op field " & $field)
    if not found:
      raise newException(ProtobufError, "empty Op")

proc decodeOps(
    d: Decoder, data: seq[string], depth: int
): seq[Op] {.raises: [FormatError].} =
  for item in data:
    result.add d.decodeOp(item, depth)

proc decodeExpression(d: Decoder, data: string): Expression {.raises: [FormatError].} =
  var ops: seq[string]
  d.guard:
    var r = initReader(data)
    while not r.atEnd:
      let (field, wire) = r.readKey()
      if field != 1:
        raise newException(ProtobufError, "unknown Expression field " & $field)
      expectWire(field, wire, wtLengthDelimited)
      ops.add r.readLengthDelimited()
  result = d.decodeOps(ops, 0)
  # An expression that cannot be printed is one no text writes: refuse it
  # here, so that every check of a token can be shown to a reviewer and in
  # an error.
  try:
    discard printExpression(result)
  except PrintError as e:
    formatError(feInvalidContent, "malformed expression: " & e.msg, d.blockIndex)

proc decodeScope(d: Decoder, data: string): Scope {.raises: [FormatError].} =
  var found = false
  d.guard:
    var r = initReader(data)
    while not r.atEnd:
      let (field, wire) = r.readKey()
      if found:
        raise newException(ProtobufError, "Scope holds more than one value")
      found = true
      expectWire(field, wire, wtVarint)
      case field
      of 1:
        case r.readEnum()
        of 0:
          result = Scope(kind: skAuthority)
        of 1:
          result = Scope(kind: skPrevious)
        else:
          raise newException(ProtobufError, "unknown scope type")
      of 2:
        result = Scope(
          kind: skPublicKey, publicKey: d.table.lookupKey(r.readInt64(), d.blockIndex)
        )
      else:
        raise newException(ProtobufError, "unknown Scope field " & $field)
    if not found:
      raise newException(ProtobufError, "empty Scope")

proc decodeRule(
    d: Decoder, data: string, version: uint32
): Rule {.raises: [FormatError].} =
  d.guard:
    var r = initReader(data)
    var seen: FieldSet
    while not r.atEnd:
      let (field, wire) = r.readKey()
      expectWire(field, wire, wtLengthDelimited)
      let inner = r.readLengthDelimited()
      case field
      of 1:
        seen.markOnce(1)
        result.head = d.decodePredicate(inner)
      of 2:
        result.body.add d.decodePredicate(inner)
      of 3:
        result.expressions.add d.decodeExpression(inner)
      of 4:
        result.scopes.add d.decodeScope(inner)
      else:
        raise newException(ProtobufError, "unknown Rule field " & $field)
    seen.require(1, "Rule.head")

proc decodeCheck(
    d: Decoder, data: string, version: uint32
): (Check, bool) {.raises: [FormatError].} =
  ## The check, and whether its `kind` field was present.
  var check: Check
  var kindPresent = false
  d.guard:
    var r = initReader(data)
    var seen: FieldSet
    while not r.atEnd:
      let (field, wire) = r.readKey()
      case field
      of 1:
        expectWire(field, wire, wtLengthDelimited)
        check.queries.add d.decodeRule(r.readLengthDelimited(), version)
      of 2:
        expectWire(field, wire, wtVarint)
        seen.markOnce(2)
        kindPresent = true
        case r.readEnum()
        of 0:
          check.kind = ckOne
        of 1:
          check.kind = ckAll
        of 2:
          check.kind = ckReject
        else:
          raise newException(ProtobufError, "unknown check kind")
      else:
        raise newException(ProtobufError, "unknown Check field " & $field)
  (check, kindPresent)

type DecodedBlock* = object ## A decoded block and the tables it declared.
  datalog*: Block
  symbols*: seq[string] ## its `symbols` field
  publicKeys*: seq[PublicKey] ## its `publicKeys` field

proc decodeBlock*(
    data: string, token: var SymbolTable, thirdParty: bool, blockIndex: int
): DecodedBlock {.raises: [FormatError].} =
  ## Decodes a `Block`. For a first-party block, `token` holds the symbols
  ## and keys of the earlier first-party blocks and is extended with this
  ## block's; a third-party block sees only its own and leaves `token`
  ## unchanged.
  var
    facts, rules, checks, scopes, keys: seq[string]
    version = none(uint32)
    context = none(string)
    symbols: seq[string]
  try:
    var r = initReader(data)
    var seen: FieldSet
    while not r.atEnd:
      let (field, wire) = r.readKey()
      case field
      of 1:
        expectWire(field, wire, wtLengthDelimited)
        symbols.add r.readLengthDelimited()
      of 2:
        expectWire(field, wire, wtLengthDelimited)
        seen.markOnce(2)
        context = some(r.readLengthDelimited())
      of 3:
        expectWire(field, wire, wtVarint)
        seen.markOnce(3)
        version = some(r.readUint32())
      of 4:
        expectWire(field, wire, wtLengthDelimited)
        facts.add r.readLengthDelimited()
      of 5:
        expectWire(field, wire, wtLengthDelimited)
        rules.add r.readLengthDelimited()
      of 6:
        expectWire(field, wire, wtLengthDelimited)
        checks.add r.readLengthDelimited()
      of 7:
        expectWire(field, wire, wtLengthDelimited)
        scopes.add r.readLengthDelimited()
      of 8:
        expectWire(field, wire, wtLengthDelimited)
        keys.add r.readLengthDelimited()
      else:
        raise newException(ProtobufError, "unknown Block field " & $field)
  except ProtobufError as e:
    formatError(feBlockDeserialization, e.msg, blockIndex)

  let v = version.get(0)
  if v < MinDatalogVersion or v > MaxDatalogVersion:
    formatError(
      feVersion,
      "Datalog version " & $v & " is outside the supported range " & $MinDatalogVersion &
        "-" & $MaxDatalogVersion,
      blockIndex,
    )
  if thirdParty and v < DatalogV3_2:
    formatError(
      feVersion, "a third-party block needs Datalog version 3.2 or later", blockIndex
    )

  # The block's own tables.
  for i, s in symbols:
    if defaultIndex(s) >= 0:
      formatError(
        feSymbolTableOverlap,
        "symbol " & escapeString(s) & " is a default symbol",
        blockIndex,
      )
    for j in 0 ..< i:
      if symbols[j] == s:
        formatError(
          feSymbolTableOverlap, "symbol " & escapeString(s) & " repeated", blockIndex
        )
    if not thirdParty and s in token.symbols:
      formatError(
        feSymbolTableOverlap,
        "symbol " & escapeString(s) & " defined by an earlier block",
        blockIndex,
      )
  var publicKeys: seq[PublicKey]
  for k in keys:
    let key = decodePublicKey(k, blockIndex)
    if key in publicKeys or (not thirdParty and key in token.keys):
      formatError(
        fePublicKeyTableOverlap, "public key " & $key & " repeated", blockIndex
      )
    publicKeys.add key

  var visible: SymbolTable
  if thirdParty:
    visible = SymbolTable(symbols: symbols, keys: publicKeys)
  else:
    token.symbols.add symbols
    token.keys.add publicKeys
    visible = token
  let d = Decoder(table: visible, blockIndex: blockIndex)

  var b = Block(version: v, context: context)
  for f in facts:
    let p = d.decodeFact(f)
    for t in p.terms:
      if not t.isGround:
        formatError(feInvalidContent, "a fact cannot contain variables", blockIndex)
    b.facts.add p
  for r in rules:
    b.rules.add d.decodeRule(r, v)
  for c in checks:
    let (check, kindPresent) = d.decodeCheck(c, v)
    if kindPresent and v < DatalogV3_1:
      formatError(feVersion, "check kinds need Datalog version 3.1", blockIndex)
    b.checks.add check
  for s in scopes:
    b.scopes.add d.decodeScope(s)
  let needed = requiredVersion(b)
  if needed > v:
    formatError(
      feVersion,
      "the block uses constructs of Datalog version " & $needed & " but declares " & $v,
      blockIndex,
    )
  DecodedBlock(datalog: b, symbols: symbols, publicKeys: publicKeys)

# ---------------------------------------------------------------------------
# Encoding the Datalog messages
# ---------------------------------------------------------------------------

proc encodePublicKey*(k: PublicKey): string =
  result.writeVarintField(1, uint64(ord(k.algorithm)))
  result.writeBytesField(2, k.bytes)

proc encodeTerm(it: var Interner, t: Term): string {.raises: [].}

proc encodeTermList(it: var Interner, items: seq[Term]): string =
  for e in items:
    result.writeBytesField(1, it.encodeTerm(e))

proc encodeTerm(it: var Interner, t: Term): string {.raises: [].} =
  case t.kind
  of tkVariable:
    result.writeVarintField(1, it.intern(t.name))
  of tkInteger:
    result.writeInt64Field(2, t.intVal)
  of tkString:
    result.writeVarintField(3, it.intern(t.strVal))
  of tkDate:
    result.writeVarintField(4, t.dateVal)
  of tkBytes:
    result.writeBytesField(5, t.bytesVal)
  of tkBool:
    result.writeBoolField(6, t.boolVal)
  of tkSet:
    result.writeBytesField(7, it.encodeTermList(t.setVal))
  of tkNull:
    result.writeBytesField(8, "")
  of tkArray:
    result.writeBytesField(9, it.encodeTermList(t.arrayVal))
  of tkMap:
    var m = ""
    for e in t.mapVal:
      var key = ""
      case e.key.kind
      of mkInteger:
        key.writeInt64Field(1, e.key.intKey)
      of mkString:
        key.writeVarintField(2, it.intern(e.key.strKey))
      var entry = ""
      entry.writeBytesField(1, key)
      entry.writeBytesField(2, it.encodeTerm(e.value))
      m.writeBytesField(1, entry)
    result.writeBytesField(10, m)

proc encodePredicate(it: var Interner, p: Predicate): string =
  result.writeVarintField(1, it.intern(p.name))
  for t in p.terms:
    result.writeBytesField(2, it.encodeTerm(t))

proc encodeOps(it: var Interner, ops: seq[Op]): seq[string] {.raises: [].}

proc encodeOp(it: var Interner, op: Op): string =
  case op.kind
  of okValue:
    result.writeBytesField(1, it.encodeTerm(op.value))
  of okUnary:
    var u = ""
    u.writeVarintField(1, uint64(ord(op.unary)))
    if op.unary == uoFfi:
      u.writeVarintField(2, it.intern(op.ffiName))
    result.writeBytesField(2, u)
  of okBinary:
    var b = ""
    b.writeVarintField(1, uint64(ord(op.binary)))
    if op.binary == boFfi:
      b.writeVarintField(2, it.intern(op.ffiName))
    result.writeBytesField(3, b)
  of okClosure:
    var c = ""
    for p in op.params:
      c.writeVarintField(1, it.intern(p))
    for o in it.encodeOps(op.body):
      c.writeBytesField(2, o)
    result.writeBytesField(4, c)

proc encodeOps(it: var Interner, ops: seq[Op]): seq[string] {.raises: [].} =
  for op in ops:
    result.add it.encodeOp(op)

proc encodeScope(it: var Interner, s: Scope): string =
  case s.kind
  of skAuthority:
    result.writeVarintField(1, 0)
  of skPrevious:
    result.writeVarintField(1, 1)
  of skPublicKey:
    result.writeInt64Field(2, it.internKey(s.publicKey))

proc encodeRule(it: var Interner, r: Rule): string =
  result.writeBytesField(1, it.encodePredicate(r.head))
  for p in r.body:
    result.writeBytesField(2, it.encodePredicate(p))
  for e in r.expressions:
    var ex = ""
    for o in it.encodeOps(e):
      ex.writeBytesField(1, o)
    result.writeBytesField(3, ex)
  for s in r.scopes:
    result.writeBytesField(4, it.encodeScope(s))

proc encodeCheck(it: var Interner, c: Check): string =
  for q in c.queries:
    result.writeBytesField(1, it.encodeRule(q))
  # `kind` is omitted for `check if`, so that v3.0 blocks stay readable by
  # implementations that predate check kinds.
  case c.kind
  of ckOne:
    discard
  of ckAll:
    result.writeVarintField(2, 1)
  of ckReject:
    result.writeVarintField(2, 2)

proc encodeBlock*(b: Block, it: var Interner): string =
  ## Serializes `b` as a `Block`, interning its symbols and keys with `it`;
  ## the symbols and keys `it` adds become the block's tables.
  var facts, rules, checks, scopes: seq[string]
  for f in b.facts:
    var fact = ""
    fact.writeBytesField(1, it.encodePredicate(f))
    facts.add fact
  for r in b.rules:
    rules.add it.encodeRule(r)
  for c in b.checks:
    checks.add it.encodeCheck(c)
  for s in b.scopes:
    scopes.add it.encodeScope(s)
  for s in it.added:
    result.writeBytesField(1, s)
  if b.context.isSome:
    result.writeBytesField(2, b.context.get)
  result.writeVarintField(3, uint64(b.version))
  for f in facts:
    result.writeBytesField(4, f)
  for r in rules:
    result.writeBytesField(5, r)
  for c in checks:
    result.writeBytesField(6, c)
  for s in scopes:
    result.writeBytesField(7, s)
  for k in it.addedKeys:
    result.writeBytesField(8, encodePublicKey(k))

# ---------------------------------------------------------------------------
# The token messages
# ---------------------------------------------------------------------------

type
  ExternalSignature* = object
    publicKey*: PublicKey
    signature*: string

  SignedBlock* = object
    ## A `SignedBlock`: the serialized `Block`, the key that signs the next
    ## block, this block's signature, and its signature payload version.
    data*: string
    nextKey*: PublicKey
    signature*: string
    externalSignature*: Option[ExternalSignature]
    version*: uint32

  ProofKind* = enum
    proofSecret ## `nextSecret`: the token can be attenuated
    proofSeal ## `finalSignature`: the token is sealed

  SerializedBiscuit* = object
    rootKeyId*: Option[uint32]
    authority*: SignedBlock
    blocks*: seq[SignedBlock]
    proofKind*: ProofKind
    proof*: string ## the next secret key's bytes, or the final signature

proc decodeExternalSignature(
    data: string, blockIndex: int
): ExternalSignature {.raises: [FormatError].} =
  var r = initReader(data)
  var seen: FieldSet
  try:
    while not r.atEnd:
      let (field, wire) = r.readKey()
      expectWire(field, wire, wtLengthDelimited)
      case field
      of 1:
        seen.markOnce(1)
        result.signature = r.readLengthDelimited()
      of 2:
        seen.markOnce(2)
        result.publicKey = decodePublicKey(r.readLengthDelimited(), blockIndex)
      else:
        raise newException(ProtobufError, "unknown ExternalSignature field " & $field)
    seen.require(1, "ExternalSignature.signature")
    seen.require(2, "ExternalSignature.publicKey")
  except ProtobufError as e:
    formatError(feDeserialization, e.msg, blockIndex)

proc decodeSignedBlock(
    data: string, blockIndex: int
): SignedBlock {.raises: [FormatError].} =
  var r = initReader(data)
  var seen: FieldSet
  try:
    while not r.atEnd:
      let (field, wire) = r.readKey()
      case field
      of 1:
        expectWire(field, wire, wtLengthDelimited)
        seen.markOnce(1)
        result.data = r.readLengthDelimited()
      of 2:
        expectWire(field, wire, wtLengthDelimited)
        seen.markOnce(2)
        result.nextKey = decodePublicKey(r.readLengthDelimited(), blockIndex)
      of 3:
        expectWire(field, wire, wtLengthDelimited)
        seen.markOnce(3)
        result.signature = r.readLengthDelimited()
      of 4:
        expectWire(field, wire, wtLengthDelimited)
        seen.markOnce(4)
        result.externalSignature =
          some(decodeExternalSignature(r.readLengthDelimited(), blockIndex))
      of 5:
        expectWire(field, wire, wtVarint)
        seen.markOnce(5)
        result.version = r.readUint32()
      else:
        raise newException(ProtobufError, "unknown SignedBlock field " & $field)
    seen.require(1, "SignedBlock.block")
    seen.require(2, "SignedBlock.nextKey")
    seen.require(3, "SignedBlock.signature")
  except ProtobufError as e:
    formatError(feDeserialization, e.msg, blockIndex)

proc decodeBiscuit*(data: string): SerializedBiscuit {.raises: [FormatError].} =
  ## Decodes the `Biscuit` message, without checking any signature.
  var r = initReader(data)
  var seen: FieldSet
  try:
    while not r.atEnd:
      let (field, wire) = r.readKey()
      case field
      of 1:
        expectWire(field, wire, wtVarint)
        seen.markOnce(1)
        result.rootKeyId = some(r.readUint32())
      of 2:
        expectWire(field, wire, wtLengthDelimited)
        seen.markOnce(2)
        result.authority = decodeSignedBlock(r.readLengthDelimited(), 0)
      of 3:
        expectWire(field, wire, wtLengthDelimited)
        result.blocks.add decodeSignedBlock(
          r.readLengthDelimited(), result.blocks.len + 1
        )
      of 4:
        expectWire(field, wire, wtLengthDelimited)
        seen.markOnce(4)
        var pr = initReader(r.readLengthDelimited())
        var pseen: FieldSet
        while not pr.atEnd:
          let (f2, w2) = pr.readKey()
          expectWire(f2, w2, wtLengthDelimited)
          case f2
          of 1:
            pseen.markOnce(1)
            result.proofKind = proofSecret
          of 2:
            pseen.markOnce(2)
            result.proofKind = proofSeal
          else:
            raise newException(ProtobufError, "unknown Proof field " & $f2)
          result.proof = pr.readLengthDelimited()
        if pseen.has(1) == pseen.has(2):
          raise newException(ProtobufError, "Proof must hold exactly one value")
      else:
        raise newException(ProtobufError, "unknown Biscuit field " & $field)
    seen.require(2, "Biscuit.authority")
    seen.require(4, "Biscuit.proof")
  except ProtobufError as e:
    formatError(feDeserialization, e.msg)
  if result.authority.externalSignature.isSome:
    formatError(
      feDeserialization, "the authority block cannot carry an external signature", 0
    )

proc encodeSignedBlock(b: SignedBlock): string =
  result.writeBytesField(1, b.data)
  result.writeBytesField(2, encodePublicKey(b.nextKey))
  result.writeBytesField(3, b.signature)
  if b.externalSignature.isSome:
    var e = ""
    e.writeBytesField(1, b.externalSignature.get.signature)
    e.writeBytesField(2, encodePublicKey(b.externalSignature.get.publicKey))
    result.writeBytesField(4, e)
  if b.version > 0:
    result.writeVarintField(5, uint64(b.version))

proc encodeBiscuit*(t: SerializedBiscuit): string =
  if t.rootKeyId.isSome:
    result.writeVarintField(1, uint64(t.rootKeyId.get))
  result.writeBytesField(2, encodeSignedBlock(t.authority))
  for b in t.blocks:
    result.writeBytesField(3, encodeSignedBlock(b))
  var proof = ""
  proof.writeBytesField(if t.proofKind == proofSecret: 1 else: 2, t.proof)
  result.writeBytesField(4, proof)

# ---------------------------------------------------------------------------
# Third-party block messages
# ---------------------------------------------------------------------------

type
  ThirdPartyBlockRequest* = object
    ## What a third party needs to sign a block for a token: the signature of
    ## its last block, which binds the third-party block to that token.
    previousSignature*: string

  ThirdPartyBlockContents* = object
    ## A serialized `Block` and the third party's external signature.
    payload*: string
    externalSignature*: ExternalSignature

proc encodeThirdPartyBlockRequest*(r: ThirdPartyBlockRequest): string =
  result.writeBytesField(3, r.previousSignature)

proc decodeThirdPartyBlockRequest*(
    data: string
): ThirdPartyBlockRequest {.raises: [FormatError].} =
  ## Refuses the legacy fields: their presence means an outdated
  ## implementation made the request (specification, "Appending a
  ## third-party block").
  var r = initReader(data)
  var seen: FieldSet
  try:
    while not r.atEnd:
      let (field, wire) = r.readKey()
      case field
      of 3:
        expectWire(field, wire, wtLengthDelimited)
        seen.markOnce(3)
        result.previousSignature = r.readLengthDelimited()
      of 1, 2:
        raise
          newException(ProtobufError, "legacy ThirdPartyBlockRequest field " & $field)
      else:
        raise
          newException(ProtobufError, "unknown ThirdPartyBlockRequest field " & $field)
    seen.require(3, "ThirdPartyBlockRequest.previousSignature")
  except ProtobufError as e:
    formatError(feDeserialization, e.msg)

proc encodeThirdPartyBlockContents*(c: ThirdPartyBlockContents): string =
  result.writeBytesField(1, c.payload)
  var e = ""
  e.writeBytesField(1, c.externalSignature.signature)
  e.writeBytesField(2, encodePublicKey(c.externalSignature.publicKey))
  result.writeBytesField(2, e)

proc decodeThirdPartyBlockContents*(
    data: string
): ThirdPartyBlockContents {.raises: [FormatError].} =
  var r = initReader(data)
  var seen: FieldSet
  try:
    while not r.atEnd:
      let (field, wire) = r.readKey()
      expectWire(field, wire, wtLengthDelimited)
      case field
      of 1:
        seen.markOnce(1)
        result.payload = r.readLengthDelimited()
      of 2:
        seen.markOnce(2)
        result.externalSignature = decodeExternalSignature(r.readLengthDelimited(), -1)
      else:
        raise
          newException(ProtobufError, "unknown ThirdPartyBlockContents field " & $field)
    seen.require(1, "ThirdPartyBlockContents.payload")
    seen.require(2, "ThirdPartyBlockContents.externalSignature")
  except ProtobufError as e:
    formatError(feDeserialization, e.msg)

# ---------------------------------------------------------------------------
# Signed payloads (specification, "Signed payload generation")
# ---------------------------------------------------------------------------

func le32(v: uint32): string =
  result = newString(4)
  for i in 0 .. 3:
    result[i] = char((v shr (8 * i)) and 0xff)

func algorithmBytes(k: PublicKey): string =
  ## The algorithm as a little-endian 32-bit integer.
  le32(uint32(ord(k.algorithm)))

func blockPayloadV0*(data: string, nextKey: PublicKey, externalSig: string): string =
  ## Version 0: the block, the external signature if any, then the next
  ## key's algorithm and the next key. (The specification's prose lists the
  ## key before the algorithm; the samples are signed algorithm first, as
  ## here.)
  data & externalSig & algorithmBytes(nextKey) & nextKey.bytes

func blockPayloadV1*(
    data: string,
    nextKey: PublicKey,
    previousSignature: Option[string],
    externalSig: Option[string],
): string =
  ## Version 1. `previousSignature` is none for the authority block, which
  ## has no previous block.
  result =
    "\0BLOCK\0\0VERSION\0" & le32(1) & "\0PAYLOAD\0" & data & "\0ALGORITHM\0" &
    algorithmBytes(nextKey) & "\0NEXTKEY\0" & nextKey.bytes
  if previousSignature.isSome:
    result.add "\0PREVSIG\0" & previousSignature.get
  if externalSig.isSome:
    result.add "\0EXTERNALSIG\0" & externalSig.get

func externalPayloadV1*(data, previousSignature: string): string =
  ## What a third party signs: the block and the signature of the block it
  ## is appended after.
  "\0EXTERNAL\0\0VERSION\0" & le32(1) & "\0PAYLOAD\0" & data & "\0PREVSIG\0" &
    previousSignature

func sealPayload*(b: SignedBlock): string =
  ## What the final signature of a sealed token signs: the last block, its
  ## next key's algorithm and the key, and the last block's signature.
  b.data & algorithmBytes(b.nextKey) & b.nextKey.bytes & b.signature
