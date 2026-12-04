## A parser for the text form of Datalog: block sources, authorizer sources,
## and single facts, rules, checks, policies and expressions.
##
## It follows the grammar of the Biscuit specification ("Grammar") and the
## operator precedence it lists, lowest first: `||`, `&&`, the comparisons
## (which do not associate), `^`, `|`, `&`, `+ -`, `* /`, `!`, methods.
## `!` takes an additive expression as its operand, as the reference parser
## does: `!a + b` is `!(a + b)`.
##
## It refuses, with the position and a reason:
##
## - a rule whose head uses a variable no body predicate binds, and an
##   expression that uses a variable that neither a body predicate nor an
##   enclosing closure binds (neither could be evaluated);
## - a set holding a variable, another set, or elements of different kinds;
## - a date that is not a valid RFC 3339 date-time at or after 1970;
## - an integer outside 64 bits;
## - nesting deeper than `MaxNesting`.
##
## String escapes are the three the printer writes: `\\`, `\"` and `\n`.

import std/[sets, strutils, unicode]
import ./crypto
import ./datalog
import ./printer

type ParseError* = object of ValueError
  ## The text is not valid Datalog. `pos` is the byte offset of the problem.
  pos*: int

type Parser = object
  s: string
  pos: int
  depth: int

proc fail(p: Parser, msg: string) {.noreturn, raises: [ParseError].} =
  var e = newException(ParseError, msg & " (at byte " & $p.pos & ")")
  e.pos = p.pos
  raise e

func atEnd(p: Parser): bool =
  p.pos >= p.s.len

func peek(p: Parser, offset = 0): char =
  if p.pos + offset < p.s.len:
    p.s[p.pos + offset]
  else:
    '\0'

proc skipSpace(p: var Parser) =
  while p.pos < p.s.len and p.s[p.pos] in {' ', '\t', '\n', '\r'}:
    inc p.pos

func startsWithAt(p: Parser, lit: string): bool =
  p.s.continuesWith(lit, p.pos)

proc expect(p: var Parser, lit: string) =
  if not p.startsWithAt(lit):
    p.fail("expected '" & lit & "'")
  p.pos += lit.len

proc enter(p: var Parser) =
  inc p.depth
  if p.depth > MaxNesting:
    p.fail("nested deeper than " & $MaxNesting)

proc leave(p: var Parser) =
  dec p.depth

func isKeywordEnd(p: Parser, offset: int): bool =
  ## Whether the keyword ending at `p.pos + offset` is followed by
  ## whitespace or the end of the input.
  let i = p.pos + offset
  i >= p.s.len or p.s[i] in {' ', '\t', '\n', '\r'}

# ---------------------------------------------------------------------------
# Names and terms
# ---------------------------------------------------------------------------

proc nameLength(p: Parser): int =
  ## The byte length of the name starting at the cursor, 0 if none.
  var i = p.pos
  while i < p.s.len:
    let c = p.s[i]
    if c in {'a' .. 'z', 'A' .. 'Z', '0' .. '9', '_', ':'}:
      inc i
    elif ord(c) >= 0x80:
      var r: Rune
      var j = i
      fastRuneAt(p.s, j, r, true)
      if r.isAlpha:
        i = j
      else:
        break
    else:
      break
  i - p.pos

proc parseName(p: var Parser): string =
  let n = p.nameLength()
  if n == 0:
    p.fail("expected a name")
  result = p.s[p.pos ..< p.pos + n]
  p.pos += n

proc parseString(p: var Parser): string =
  p.expect("\"")
  while true:
    if p.atEnd:
      p.fail("unterminated string")
    let c = p.s[p.pos]
    if c == '"':
      inc p.pos
      break
    if c == '\\':
      case p.peek(1)
      of '\\':
        result.add '\\'
      of '"':
        result.add '"'
      of 'n':
        result.add '\n'
      else:
        p.fail("invalid escape in string")
      p.pos += 2
    else:
      result.add c
      inc p.pos
  if result.validateUtf8() >= 0:
    p.fail("string is not valid UTF-8")

func daysInMonth(y: int64, m: int): int =
  case m
  of 4, 6, 9, 11:
    30
  of 2:
    if (y mod 4 == 0 and y mod 100 != 0) or y mod 400 == 0: 29 else: 28
  else:
    31

func daysFromCivil(y0: int64, m, d: int): int64 =
  ## Days from 1970-01-01, by H. Hinnant's `days_from_civil`
  ## (https://howardhinnant.github.io/date_algorithms.html).
  let y =
    if m <= 2:
      y0 - 1
    else:
      y0
  let shifted =
    if y >= 0:
      y
    else:
      y - 399
  let era = shifted div 400
  let yoe = y - era * 400
  let mp = int64(
    if m > 2:
      m - 3
    else:
      m + 9
  )
  let doy = (153 * mp + 2) div 5 + int64(d) - 1
  let doe = yoe * 365 + yoe div 4 - yoe div 100 + doy
  era * 146097 + doe - 719468

proc tryParseDate(tok: string): (bool, uint64) =
  ## An RFC 3339 date-time (https://www.rfc-editor.org/rfc/rfc3339#section-5.6):
  ## `YYYY-MM-DDTHH:MM:SS`, optional fraction (dropped), `Z` or `±HH:MM`.
  ## The year may have more than four digits, as the printer writes years
  ## past 9999. Dates before 1970 are refused: a date term is unsigned.
  var i = 0
  proc digits(n: int, minLen = -1): (bool, int64) =
    var v: int64 = 0
    let start = i
    while i < tok.len and tok[i] in {'0' .. '9'} and (minLen >= 0 or i - start < n):
      if v > 1_000_000_000_000'i64:
        return (false, 0'i64)
      v = v * 10 + int64(ord(tok[i]) - ord('0'))
      inc i
    let count = i - start
    if minLen >= 0:
      (count >= minLen, v)
    else:
      (count == n, v)

  let (okY, year) = digits(0, 4)
  if not okY or i >= tok.len or tok[i] != '-':
    return (false, 0'u64)
  inc i
  let (okM, month) = digits(2)
  if not okM or i >= tok.len or tok[i] != '-':
    return (false, 0'u64)
  inc i
  let (okD, day) = digits(2)
  if not okD or i >= tok.len or tok[i] notin {'T', 't'}:
    return (false, 0'u64)
  inc i
  let (okH, hour) = digits(2)
  if not okH or i >= tok.len or tok[i] != ':':
    return (false, 0'u64)
  inc i
  let (okMi, minute) = digits(2)
  if not okMi or i >= tok.len or tok[i] != ':':
    return (false, 0'u64)
  inc i
  let (okS, second) = digits(2)
  if not okS:
    return (false, 0'u64)
  if i < tok.len and tok[i] == '.':
    inc i
    let start = i
    while i < tok.len and tok[i] in {'0' .. '9'}:
      inc i
    if i == start:
      return (false, 0'u64)
  var offset: int64 = 0
  if i < tok.len and tok[i] in {'Z', 'z'}:
    inc i
  elif i < tok.len and tok[i] in {'+', '-'}:
    let sign = if tok[i] == '-': -1'i64 else: 1'i64
    inc i
    let (okOh, oh) = digits(2)
    if not okOh or i >= tok.len or tok[i] != ':':
      return (false, 0'u64)
    inc i
    let (okOm, om) = digits(2)
    if not okOm or oh > 23 or om > 59:
      return (false, 0'u64)
    offset = sign * (oh * 3600 + om * 60)
  else:
    return (false, 0'u64)
  if i != tok.len:
    return (false, 0'u64)
  if month < 1 or month > 12 or day < 1 or day > daysInMonth(year, int(month)) or
      hour > 23 or minute > 59 or second > 59:
    return (false, 0'u64)
  # Seconds since the epoch, without overflow: the day count fits an int64
  # for any year of at most twelve digits, its seconds may not.
  let days = daysFromCivil(year, int(month), int(day))
  let within = hour * 3600 + minute * 60 + second - offset
  if days < 0:
    let secs = days * 86400 + within
    if secs < 0:
      return (false, 0'u64)
    return (true, uint64(secs))
  if uint64(days) > high(uint64) div 86400'u64:
    return (false, 0'u64)
  let base = uint64(days) * 86400'u64
  if within < 0:
    if uint64(-within) > base:
      return (false, 0'u64)
    return (true, base - uint64(-within))
  if uint64(within) > high(uint64) - base:
    return (false, 0'u64)
  (true, base + uint64(within))

proc parseTerm(
  p: var Parser, allowVariable: bool, inSet = false
): Term {.raises: [ParseError].}

proc parseNumberOrDate(p: var Parser): Term =
  # A date is tried first, as the reference parser does: its token runs to
  # the next delimiter.
  var j = p.pos
  while j < p.s.len and p.s[j] notin {',', ' ', ')', ']', ';', '}', '\t', '\n', '\r'}:
    inc j
  let (isDate, secs) = tryParseDate(p.s[p.pos ..< j])
  if isDate:
    p.pos = j
    return dateTerm(secs)
  var k = p.pos
  if p.s[k] == '-':
    inc k
  let digitsStart = k
  while k < p.s.len and p.s[k] in {'0' .. '9'}:
    inc k
  if k == digitsStart:
    p.fail("expected a number")
  try:
    result = intTerm(parseBiggestInt(p.s[p.pos ..< k]))
  except ValueError:
    p.fail("integer out of 64-bit range")
  p.pos = k

proc parseHex(p: var Parser): string =
  let start = p.pos
  while p.pos < p.s.len and p.s[p.pos] in HexDigits:
    inc p.pos
  let h = p.s[start ..< p.pos]
  if h.len == 0 or h.len mod 2 != 0:
    p.fail("expected an even number of hexadecimal digits")
  try:
    parseHexStr(h)
  except ValueError:
    p.fail("invalid hexadecimal")

proc parseBraced(p: var Parser): Term =
  ## `{,}` (the empty set), `{}` (the empty map), a set or a map.
  p.expect("{")
  p.skipSpace()
  if p.peek == ',':
    inc p.pos
    p.skipSpace()
    p.expect("}")
    return setTerm(@[])
  if p.peek == '}':
    inc p.pos
    return mapTerm(@[])
  let first = p.parseTerm(allowVariable = false, inSet = true)
  p.skipSpace()
  if p.peek == ':':
    # A map: keys are integers or strings.
    var entries: seq[MapEntry]
    var key = first
    while true:
      p.skipSpace()
      p.expect(":")
      p.skipSpace()
      let value = p.parseTerm(allowVariable = false)
      case key.kind
      of tkInteger:
        entries.add MapEntry(
          key: MapKey(kind: mkInteger, intKey: key.intVal), value: value
        )
      of tkString:
        entries.add MapEntry(
          key: MapKey(kind: mkString, strKey: key.strVal), value: value
        )
      else:
        p.fail("a map key is an integer or a string")
      p.skipSpace()
      if p.peek == ',':
        inc p.pos
        p.skipSpace()
        key = p.parseTerm(allowVariable = false)
        continue
      p.expect("}")
      return mapTerm(entries)
  var elems = @[first]
  while true:
    p.skipSpace()
    if p.peek == ',':
      inc p.pos
      p.skipSpace()
      elems.add p.parseTerm(allowVariable = false, inSet = true)
      continue
    p.expect("}")
    break
  for e in elems:
    if e.kind != elems[0].kind:
      p.fail("set elements must have the same type")
  setTerm(elems)

proc parseTerm(
    p: var Parser, allowVariable: bool, inSet = false
): Term {.raises: [ParseError].} =
  p.enter()
  defer:
    p.leave()
  p.skipSpace()
  let c = p.peek
  case c
  of '"':
    result = strTerm(p.parseString())
  of '$':
    if not allowVariable:
      p.fail("variables are not allowed here")
    inc p.pos
    result = varTerm(p.parseName())
  of '-', '0' .. '9':
    result = p.parseNumberOrDate()
  of '[':
    inc p.pos
    var elems: seq[Term]
    p.skipSpace()
    if p.peek == ']':
      inc p.pos
    else:
      while true:
        elems.add p.parseTerm(allowVariable = false)
        p.skipSpace()
        if p.peek == ',':
          inc p.pos
          continue
        p.expect("]")
        break
    result = arrayTerm(elems)
  of '{':
    result = p.parseBraced()
  else:
    if p.startsWithAt("hex:"):
      p.pos += 4
      result = bytesTerm(p.parseHex())
    elif p.startsWithAt("true") and p.nameLength() == 4:
      p.pos += 4
      result = boolTerm(true)
    elif p.startsWithAt("false") and p.nameLength() == 5:
      p.pos += 5
      result = boolTerm(false)
    elif p.startsWithAt("null") and p.nameLength() == 4:
      p.pos += 4
      result = nullTerm()
    else:
      p.fail("expected a term")
  if inSet and result.kind in {tkVariable, tkSet}:
    p.fail("sets cannot contain variables or sets")

proc parsePredicate(
    p: var Parser, allowVariables: bool, allowEmpty = false
): Predicate =
  p.skipSpace()
  result.name = p.parseName()
  p.skipSpace()
  p.expect("(")
  p.skipSpace()
  if p.peek == ')':
    if not allowEmpty:
      p.fail("a predicate has at least one term")
    inc p.pos
    return
  while true:
    result.terms.add p.parseTerm(allowVariables)
    p.skipSpace()
    if p.peek == ',':
      inc p.pos
      continue
    p.expect(")")
    break

# ---------------------------------------------------------------------------
# Expressions
# ---------------------------------------------------------------------------

type
  ExprKind = enum
    exValue
    exUnary
    exBinary
    exClosure

  Expr = ref object
    case kind: ExprKind
    of exValue:
      value: Term
    of exUnary:
      unary: UnaryOp
      operand: Expr
    of exBinary:
      binary: BinaryOp
      left, right: Expr
    of exClosure:
      params: seq[string]
      body: Expr
    ffiName: string

proc toOps(e: Expr, ops: var seq[Op]) =
  case e.kind
  of exValue:
    ops.add Op(kind: okValue, value: e.value)
  of exUnary:
    e.operand.toOps(ops)
    ops.add Op(kind: okUnary, unary: e.unary, ffiName: e.ffiName)
  of exBinary:
    e.left.toOps(ops)
    e.right.toOps(ops)
    ops.add Op(kind: okBinary, binary: e.binary, ffiName: e.ffiName)
  of exClosure:
    var body: seq[Op]
    e.body.toOps(body)
    ops.add Op(kind: okClosure, params: e.params, body: body)

proc parseExpr(p: var Parser): Expr {.raises: [ParseError].}

proc binary(op: BinaryOp, l, r: Expr, ffi = ""): Expr =
  Expr(kind: exBinary, binary: op, left: l, right: r, ffiName: ffi)

proc lazy(op: BinaryOp, l, r: Expr): Expr =
  binary(op, l, Expr(kind: exClosure, body: r))

proc parseExprTerm(p: var Parser): Expr =
  p.skipSpace()
  if p.peek == '(':
    inc p.pos
    let inner = p.parseExpr()
    p.skipSpace()
    p.expect(")")
    return Expr(kind: exUnary, unary: uoParens, operand: inner)
  Expr(kind: exValue, value: p.parseTerm(allowVariable = true))

proc parseMethods(p: var Parser): Expr =
  ## A term or parenthesised expression, then any `.meth(...)` calls.
  result = p.parseExprTerm()
  while p.peek == '.':
    inc p.pos
    let name = p.parseName()
    p.expect("(")
    p.skipSpace()
    var ffi = ""
    var meth = name
    if name.startsWith("extern::"):
      ffi = name["extern::".len .. ^1]
      meth = "extern"
      if not isValidName(ffi):
        p.fail("invalid external function name")
    if p.peek == ')':
      inc p.pos
      case meth
      of "length":
        result = Expr(kind: exUnary, unary: uoLength, operand: result)
      of "type":
        result = Expr(kind: exUnary, unary: uoTypeOf, operand: result)
      of "extern":
        result = Expr(kind: exUnary, unary: uoFfi, operand: result, ffiName: ffi)
      else:
        p.fail("unknown meth ." & name & "()")
      continue
    case meth
    of "all", "any":
      p.expect("$")
      let param = p.parseName()
      p.skipSpace()
      p.expect("->")
      let body = p.parseExpr()
      p.skipSpace()
      p.expect(")")
      let op = if meth == "all": boAll else: boAny
      result = binary(op, result, Expr(kind: exClosure, params: @[param], body: body))
      continue
    else:
      discard
    let arg = p.parseExpr()
    p.skipSpace()
    p.expect(")")
    case meth
    of "contains":
      result = binary(boContains, result, arg)
    of "starts_with":
      result = binary(boPrefix, result, arg)
    of "ends_with":
      result = binary(boSuffix, result, arg)
    of "matches":
      result = binary(boRegex, result, arg)
    of "intersection":
      result = binary(boIntersection, result, arg)
    of "union":
      result = binary(boUnion, result, arg)
    of "get":
      result = binary(boGet, result, arg)
    of "try_or":
      result = binary(boTryOr, Expr(kind: exClosure, body: result), arg)
    of "extern":
      result = binary(boFfi, result, arg, ffi)
    else:
      p.fail("unknown meth ." & name & "(...)")

proc parseUnary(p: var Parser): Expr {.raises: [ParseError].}

proc levelOperator(p: Parser, level: int): (bool, BinaryOp) =
  ## The operator of precedence `level` at the cursor, if any. `&` and `|`
  ## are not the first character of `&&` and `||`.
  let c = p.peek
  let n = p.peek(1)
  case level
  of 7:
    if c == '*':
      return (true, boMul)
    if c == '/':
      return (true, boDiv)
  of 6:
    if c == '+':
      return (true, boAdd)
    if c == '-':
      return (true, boSub)
  of 5:
    if c == '&' and n != '&':
      return (true, boBitwiseAnd)
  of 4:
    if c == '|' and n != '|':
      return (true, boBitwiseOr)
  of 3:
    if c == '^':
      return (true, boBitwiseXor)
  else:
    discard
  (false, boAdd)

proc parseLevel(p: var Parser, level: int): Expr =
  ## Levels 7 (`* /`) down to 3 (`^`), each left associative; level 8 is
  ## `!` and the meth calls.
  if level == 8:
    return p.parseUnary()
  result = p.parseLevel(level + 1)
  while true:
    let save = p.pos
    p.skipSpace()
    let (found, op) = p.levelOperator(level)
    if not found:
      p.pos = save
      return
    inc p.pos
    let rhs = p.parseLevel(level + 1)
    result = binary(op, result, rhs)

proc parseUnary(p: var Parser): Expr {.raises: [ParseError].} =
  p.enter()
  defer:
    p.leave()
  p.skipSpace()
  if p.peek == '!' and p.peek(1) != '=':
    inc p.pos
    # The operand of `!` is an additive expression.
    let operand = p.parseLevel(6)
    return Expr(kind: exUnary, unary: uoNegate, operand: operand)
  p.parseMethods()

proc comparisonOperator(p: Parser): (int, BinaryOp) =
  ## The comparison operator at the cursor and its width, 0 if none.
  const ops = [
    ("<=", boLessOrEqual),
    (">=", boGreaterOrEqual),
    ("===", boEqual),
    ("!==", boNotEqual),
    ("==", boHeterogeneousEqual),
    ("!=", boHeterogeneousNotEqual),
    ("<", boLessThan),
    (">", boGreaterThan),
  ]
  if p.startsWithAt("<-"):
    return (0, boEqual)
  for (lit, op) in ops:
    if p.startsWithAt(lit):
      return (lit.len, op)
  (0, boEqual)

proc parseComparison(p: var Parser): Expr =
  ## Comparisons do not associate: `a < b < c` is refused by the caller,
  ## which finds `< c` where it expects `,` or the end.
  result = p.parseLevel(3)
  let save = p.pos
  p.skipSpace()
  let (width, op) = p.comparisonOperator()
  if width == 0:
    p.pos = save
    return
  p.pos += width
  let rhs = p.parseLevel(3)
  result = binary(op, result, rhs)

proc parseAnd(p: var Parser): Expr =
  result = p.parseComparison()
  while true:
    let save = p.pos
    p.skipSpace()
    if not p.startsWithAt("&&"):
      p.pos = save
      return
    p.pos += 2
    result = lazy(boLazyAnd, result, p.parseComparison())

proc parseExpr(p: var Parser): Expr {.raises: [ParseError].} =
  p.enter()
  defer:
    p.leave()
  result = p.parseAnd()
  while true:
    let save = p.pos
    p.skipSpace()
    if not p.startsWithAt("||"):
      p.pos = save
      return
    p.pos += 2
    result = lazy(boLazyOr, result, p.parseAnd())

# ---------------------------------------------------------------------------
# Variable checks
# ---------------------------------------------------------------------------

proc checkExpressionVariables(p: Parser, ops: seq[Op], bound: HashSet[string]) =
  for op in ops:
    case op.kind
    of okValue:
      if op.value.kind == tkVariable and op.value.name notin bound:
        p.fail("variable $" & op.value.name & " is not bound by a body predicate")
    of okClosure:
      # A parameter that shadows a variable is refused when the closure is
      # applied (an execution error), as the upstream samples expect.
      var inner = bound
      for param in op.params:
        inner.incl param
      p.checkExpressionVariables(op.body, inner)
    else:
      discard

proc checkRuleVariables(p: Parser, r: Rule, hasHead: bool) =
  var bound: HashSet[string]
  for pred in r.body:
    for t in pred.terms:
      if t.kind == tkVariable:
        bound.incl t.name
  if hasHead:
    for t in r.head.terms:
      if t.kind == tkVariable and t.name notin bound:
        p.fail(
          "rule head contains variables that are not used in predicates of the rule's body: $" &
            t.name
        )
  for e in r.expressions:
    p.checkExpressionVariables(e, bound)

# ---------------------------------------------------------------------------
# Rules, checks, policies, sources
# ---------------------------------------------------------------------------

proc parsePublicKeyText(p: var Parser): PublicKey =
  var alg: Algorithm
  if p.startsWithAt("ed25519/"):
    p.pos += "ed25519/".len
    alg = algEd25519
  elif p.startsWithAt("secp256r1/"):
    p.pos += "secp256r1/".len
    alg = algSecp256r1
  else:
    p.fail("expected a public key")
  let bytes = p.parseHex()
  try:
    parsePublicKey(alg, bytes)
  except CatchableError as e:
    p.fail("invalid public key: " & e.msg)

proc parseScopeList(p: var Parser): seq[Scope] =
  while true:
    p.skipSpace()
    if p.startsWithAt("authority") and p.nameLength() == "authority".len:
      p.pos += "authority".len
      result.add Scope(kind: skAuthority)
    elif p.startsWithAt("previous") and p.nameLength() == "previous".len:
      p.pos += "previous".len
      result.add Scope(kind: skPrevious)
    else:
      result.add Scope(kind: skPublicKey, publicKey: p.parsePublicKeyText())
    let save = p.pos
    p.skipSpace()
    if p.peek == ',':
      inc p.pos
      continue
    p.pos = save
    break

proc isPredicateStart(p: Parser): bool =
  ## Whether the cursor is at `name (`: a predicate, not an expression.
  let n = p.nameLength()
  if n == 0:
    return false
  var i = p.pos + n
  while i < p.s.len and p.s[i] in {' ', '\t', '\n', '\r'}:
    inc i
  i < p.s.len and p.s[i] == '('

proc parseRuleBody(p: var Parser, r: var Rule) =
  while true:
    p.skipSpace()
    if p.isPredicateStart():
      r.body.add p.parsePredicate(allowVariables = true)
    else:
      var ops: seq[Op]
      p.parseExpr().toOps(ops)
      r.expressions.add ops
    let save = p.pos
    p.skipSpace()
    if p.peek == ',':
      inc p.pos
      continue
    p.pos = save
    break
  let save = p.pos
  p.skipSpace()
  if p.startsWithAt("trusting") and p.isKeywordEnd("trusting".len):
    p.pos += "trusting".len
    r.scopes = p.parseScopeList()
  else:
    p.pos = save

proc parseQueries(p: var Parser): seq[Rule] =
  while true:
    var q = Rule(head: Predicate(name: "query"))
    p.parseRuleBody(q)
    p.checkRuleVariables(q, hasHead = false)
    result.add q
    let save = p.pos
    p.skipSpace()
    if p.startsWithAt("or") and p.isKeywordEnd(2):
      p.pos += 2
      continue
    p.pos = save
    break

proc parseRuleAfterHead(p: var Parser, head: Predicate): Rule =
  p.skipSpace()
  p.expect("<-")
  result.head = head
  p.parseRuleBody(result)
  p.checkRuleVariables(result, hasHead = true)

proc atCheck(p: Parser): bool =
  (p.startsWithAt("check if") and p.isKeywordEnd(8)) or
    (p.startsWithAt("check all") and p.isKeywordEnd(9)) or
    (p.startsWithAt("reject if") and p.isKeywordEnd(9))

proc atPolicy(p: Parser): bool =
  (p.startsWithAt("allow if") and p.isKeywordEnd(8)) or
    (p.startsWithAt("deny if") and p.isKeywordEnd(7))

proc parseCheckHere(p: var Parser): Check =
  if p.startsWithAt("check if"):
    p.pos += 8
    result.kind = ckOne
  elif p.startsWithAt("check all"):
    p.pos += 9
    result.kind = ckAll
  else:
    p.expect("reject if")
    result.kind = ckReject
  result.queries = p.parseQueries()

proc parsePolicyHere(p: var Parser): Policy =
  if p.startsWithAt("allow if"):
    p.pos += 8
    result.kind = pkAllow
  else:
    p.expect("deny if")
    result.kind = pkDeny
  result.queries = p.parseQueries()

proc skipSpaceAndComments(p: var Parser) =
  while true:
    p.skipSpace()
    if p.startsWithAt("//"):
      while p.pos < p.s.len and p.s[p.pos] != '\n':
        inc p.pos
    elif p.startsWithAt("/*"):
      let close = p.s.find("*/", p.pos + 2)
      if close < 0:
        p.fail("unterminated comment")
      p.pos = close + 2
    else:
      return

proc endElement(p: var Parser) =
  p.skipSpace()
  if p.atEnd:
    return
  p.expect(";")

type SourceElements* = object ## What a source text declares, in order.
  scopes*: seq[Scope]
  facts*: seq[Predicate]
  rules*: seq[Rule]
  checks*: seq[Check]
  policies*: seq[Policy]

proc parseSource(text: string, allowPolicies, allowScopes: bool): SourceElements =
  var p = Parser(s: text)
  p.skipSpaceAndComments()
  if allowScopes and p.startsWithAt("trusting") and p.isKeywordEnd("trusting".len):
    p.pos += "trusting".len
    result.scopes = p.parseScopeList()
    p.endElement()
  while true:
    p.skipSpaceAndComments()
    if p.atEnd:
      break
    if p.atCheck():
      result.checks.add p.parseCheckHere()
    elif p.atPolicy():
      if not allowPolicies:
        p.fail("a block cannot contain policies")
      result.policies.add p.parsePolicyHere()
    else:
      let head = p.parsePredicate(allowVariables = true, allowEmpty = true)
      let save = p.pos
      p.skipSpace()
      if p.startsWithAt("<-"):
        result.rules.add p.parseRuleAfterHead(head)
      else:
        p.pos = save
        if head.terms.len == 0:
          p.fail("a fact has at least one term")
        for t in head.terms:
          if not t.isGround:
            p.fail("variables are not allowed in facts")
        result.facts.add head
    p.endElement()

proc parseBlockSource*(text: string): Block {.raises: [ParseError].} =
  ## A block's source: an optional `trusting` clause, then facts, rules and
  ## checks, each ended by `;`. The version is the lowest that has every
  ## construct used.
  let e =
    try:
      parseSource(text, allowPolicies = false, allowScopes = true)
    except ParseError as err:
      raise err
    except CatchableError as err:
      raise newException(ParseError, err.msg)
  result = Block(facts: e.facts, rules: e.rules, checks: e.checks, scopes: e.scopes)
  result.version = max(requiredVersion(result), MinDatalogVersion)

proc parseAuthorizerSource*(text: string): SourceElements {.raises: [ParseError].} =
  ## An authorizer's source: facts, rules, checks and policies, each ended
  ## by `;`.
  try:
    parseSource(text, allowPolicies = true, allowScopes = false)
  except ParseError as err:
    raise err
  except CatchableError as err:
    raise newException(ParseError, err.msg)

template single(text: string, body: untyped): untyped =
  var p {.inject.} = Parser(s: text)
  p.skipSpace()
  let r = body
  p.skipSpace()
  if not p.atEnd:
    p.fail("unexpected trailing text")
  r

proc parseFact*(text: string): Predicate {.raises: [ParseError].} =
  try:
    single(text):
      let f = p.parsePredicate(allowVariables = false)
      f
  except ParseError as err:
    raise err
  except CatchableError as err:
    raise newException(ParseError, err.msg)

proc parseRule*(text: string): Rule {.raises: [ParseError].} =
  try:
    single(text):
      let head = p.parsePredicate(allowVariables = true, allowEmpty = true)
      p.parseRuleAfterHead(head)
  except ParseError as err:
    raise err
  except CatchableError as err:
    raise newException(ParseError, err.msg)

proc parseCheck*(text: string): Check {.raises: [ParseError].} =
  try:
    single(text):
      if not p.atCheck():
        p.fail("expected check if, check all or reject if")
      p.parseCheckHere()
  except ParseError as err:
    raise err
  except CatchableError as err:
    raise newException(ParseError, err.msg)

proc parsePolicy*(text: string): Policy {.raises: [ParseError].} =
  try:
    single(text):
      if not p.atPolicy():
        p.fail("expected allow if or deny if")
      p.parsePolicyHere()
  except ParseError as err:
    raise err
  except CatchableError as err:
    raise newException(ParseError, err.msg)

proc parseExpression*(text: string): Expression {.raises: [ParseError].} =
  ## A single expression, as its machine operations.
  try:
    single(text):
      var ops: seq[Op]
      p.parseExpr().toOps(ops)
      ops
  except ParseError as err:
    raise err
  except CatchableError as err:
    raise newException(ParseError, err.msg)
