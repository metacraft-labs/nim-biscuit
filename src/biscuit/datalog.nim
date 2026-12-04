## The Biscuit Datalog language: its values, rules and checks, the expression
## machine, and the evaluator that saturates a world of facts.
##
## The semantics are those of the Biscuit specification
## (https://github.com/eclipse-biscuit/biscuit/blob/main/SPECIFICATIONS.md,
## "Logic language", "Expressions", "Datalog fact generation"), for Datalog
## versions 3.0 to 3.3. Where the specification is silent this module
## follows the behaviour the upstream samples record, and where following it
## would accept something this module cannot evaluate, it refuses instead:
##
## - every operation on operands it is not defined for is an
##   `InvalidType` error, never `false`;
## - an invalid regular expression is an `InvalidRegex` error, never a
##   non-match (a `reject if` whose pattern does not compile must not pass);
## - integer arithmetic that overflows is an `Overflow` error.
##
## Values are kept as values: a string term holds its text, not an index
## into a symbol table. Symbol tables exist only in the serialized form
## (`format.nim`), so a third-party block, whose symbols are numbered
## independently of the token's, needs no translation here.
##
## No state is global: a world, its limits and the external functions it may
## call all belong to the caller.

import std/[algorithm, hashes, monotimes, options, sets, strutils, tables, times]
import pkg/regex
import ./crypto

type
  TermKind* = enum
    ## The order is the order of the schema's `Term` variants, and the order
    ## in which values of different kinds sort.
    tkVariable
    tkInteger
    tkString
    tkDate
    tkBytes
    tkBool
    tkSet
    tkNull
    tkArray
    tkMap

  MapKeyKind* = enum
    mkInteger
    mkString

  MapKey* = object
    case kind*: MapKeyKind
    of mkInteger:
      intKey*: int64
    of mkString:
      strKey*: string

  MapEntry* = object
    key*: MapKey
    value*: Term

  Term* = object
    ## A Datalog value, or a variable. Sets and maps are kept sorted by
    ## `cmp` and without duplicates; build them with `setTerm` and `mapTerm`.
    case kind*: TermKind
    of tkVariable:
      name*: string
    of tkInteger:
      intVal*: int64
    of tkString:
      strVal*: string
    of tkDate:
      dateVal*: uint64 ## seconds since 1970-01-01T00:00:00Z
    of tkBytes:
      bytesVal*: string
    of tkBool:
      boolVal*: bool
    of tkSet:
      setVal*: seq[Term]
    of tkNull:
      discard
    of tkArray:
      arrayVal*: seq[Term]
    of tkMap:
      mapVal*: seq[MapEntry]

  Predicate* = object
    name*: string
    terms*: seq[Term]

  UnaryOp* = enum
    ## The order is the schema's `OpUnary.Kind`.
    uoNegate
    uoParens
    uoLength
    uoTypeOf
    uoFfi

  BinaryOp* = enum
    ## The order is the schema's `OpBinary.Kind`.
    boLessThan
    boGreaterThan
    boLessOrEqual
    boGreaterOrEqual
    boEqual
    boContains
    boPrefix
    boSuffix
    boRegex
    boAdd
    boSub
    boMul
    boDiv
    boAnd
    boOr
    boIntersection
    boUnion
    boBitwiseAnd
    boBitwiseOr
    boBitwiseXor
    boNotEqual
    boHeterogeneousEqual
    boHeterogeneousNotEqual
    boLazyAnd
    boLazyOr
    boAll
    boAny
    boGet
    boFfi
    boTryOr

  OpKind* = enum
    okValue
    okUnary
    okBinary
    okClosure

  Op* = object
    ## One instruction of the expression machine (specification,
    ## "Execution"). `ffiName` names the external function of `uoFfi` and
    ## `boFfi`, and is empty otherwise.
    ffiName*: string
    case kind*: OpKind
    of okValue:
      value*: Term
    of okUnary:
      unary*: UnaryOp
    of okBinary:
      binary*: BinaryOp
    of okClosure:
      params*: seq[string]
      body*: seq[Op]

  Expression* = seq[Op]

  ScopeKind* = enum
    skAuthority
    skPrevious
    skPublicKey

  Scope* = object ## A `trusting` annotation element.
    kind*: ScopeKind
    publicKey*: PublicKey ## for `skPublicKey`

  Rule* = object
    ## A rule; a check's or a policy's query is a rule whose head is unused.
    head*: Predicate
    body*: seq[Predicate]
    expressions*: seq[Expression]
    scopes*: seq[Scope]

  CheckKind* = enum
    ckOne ## `check if`
    ckAll ## `check all`
    ckReject ## `reject if`

  Check* = object
    kind*: CheckKind
    queries*: seq[Rule]

  PolicyKind* = enum
    pkAllow
    pkDeny

  Policy* = object
    kind*: PolicyKind
    queries*: seq[Rule]

  Block* = object ## The Datalog content of one block, or of an authorizer.
    facts*: seq[Predicate]
    rules*: seq[Rule]
    checks*: seq[Check]
    scopes*: seq[Scope] ## block-level `trusting`
    context*: Option[string]
    version*: uint32 ## the Datalog version (3 to 6) the block declares

  ExecutionErrorKind* = enum
    ## Why an expression could not be evaluated.
    eeInvalidType ## an operation applied to operands it is not defined for
    eeOverflow ## integer arithmetic outside 64 bits
    eeDivideByZero
    eeInvalidStack ## a malformed expression
    eeShadowedVariable ## a closure parameter that hides a bound variable
    eeUnknownVariable ## a variable no predicate binds
    eeUndefinedExtern ## an external function the authorizer does not provide
    eeExternEvalError ## an external function that failed
    eeInvalidRegex ## a pattern that does not compile, or is too complex
    eeTooDeep ## closures nested beyond `MaxNesting`

  ExecutionError* = object of CatchableError
    ## An expression failed: the authorization fails with this error.
    kind*: ExecutionErrorKind

  RunLimitKind* = enum
    rlTooManyFacts
    rlTooManyIterations
    rlTimeout

  RunLimitError* = object of CatchableError ## A run limit stopped the evaluation.
    limit*: RunLimitKind

  RunLimits* = object ## The evaluation limits of the schema's `RunLimits` message.
    maxFacts*: int ## facts in the world after a productive iteration
    maxIterations*: int ## rule-application rounds
    maxTime*: Duration ## for saturation and for checks and policies together

  ExternFunc* = proc(left: Term, right: Option[Term]): Term {.closure.}
    ## A host function called by `.extern::name()` (`right` is none) or
    ## `.extern::name(arg)`. It raises any `CatchableError` to fail; the
    ## failure becomes an `ExternEvalError`.

  ExternFuncs* = Table[string, ExternFunc]

const
  AuthorizerBlockId* = high(int)
    ## The block id of the authorizer's own facts, rules, checks and policies.
  MaxNesting* = 64
    ## The deepest nesting of terms and closures accepted anywhere: decoding,
    ## parsing and evaluation recurse over it.
  MaxRegexRepetition = 1000
    ## The largest product of counted repetitions (`{n}`, `{n,m}`) a regular
    ## expression may contain; the regex engine expands them into states.
  MaxRegexLength = 4096

func defaultRunLimits*(): RunLimits =
  ## 1000 facts, 100 iterations and 250 ms. The time limit is generous on
  ## purpose: a limit a slow host reaches on a small world would refuse a
  ## token for a reason that has nothing to do with what it says, and a test
  ## expecting a refusal could pass for that wrong reason. Callers with
  ## stricter needs pass their own limits.
  RunLimits(
    maxFacts: 1000, maxIterations: 100, maxTime: initDuration(milliseconds = 250)
  )

proc execError(kind: ExecutionErrorKind, msg = "") {.noreturn.} =
  var e = newException(
    ExecutionError,
    if msg.len > 0:
      msg
    else:
      $kind,
  )
  e.kind = kind
  raise e

proc limitError(limit: RunLimitKind) {.noreturn.} =
  var e = newException(RunLimitError, "run limit reached: " & $limit)
  e.limit = limit
  raise e

# ---------------------------------------------------------------------------
# Terms: construction, order, equality, hashing
# ---------------------------------------------------------------------------

func intTerm*(v: int64): Term =
  Term(kind: tkInteger, intVal: v)

func strTerm*(v: string): Term =
  Term(kind: tkString, strVal: v)

func dateTerm*(v: uint64): Term =
  Term(kind: tkDate, dateVal: v)

func bytesTerm*(v: string): Term =
  Term(kind: tkBytes, bytesVal: v)

func boolTerm*(v: bool): Term =
  Term(kind: tkBool, boolVal: v)

func nullTerm*(): Term =
  Term(kind: tkNull)

func varTerm*(name: string): Term =
  Term(kind: tkVariable, name: name)

func arrayTerm*(v: seq[Term]): Term =
  Term(kind: tkArray, arrayVal: v)

func cmp*(a, b: Term): int {.raises: [].}

func cmp*(a, b: MapKey): int =
  if a.kind != b.kind:
    return cmp(ord(a.kind), ord(b.kind))
  case a.kind
  of mkInteger:
    cmp(a.intKey, b.intKey)
  of mkString:
    cmp(a.strKey, b.strKey)

func cmpSeq(a, b: seq[Term]): int =
  for i in 0 ..< min(a.len, b.len):
    let c = cmp(a[i], b[i])
    if c != 0:
      return c
  cmp(a.len, b.len)

func cmp*(a, b: Term): int {.raises: [].} =
  ## A total order: by kind (in `TermKind` order), then by value. Strings and
  ## bytes compare bytewise.
  if a.kind != b.kind:
    return cmp(ord(a.kind), ord(b.kind))
  case a.kind
  of tkVariable:
    cmp(a.name, b.name)
  of tkInteger:
    cmp(a.intVal, b.intVal)
  of tkString:
    cmp(a.strVal, b.strVal)
  of tkDate:
    cmp(a.dateVal, b.dateVal)
  of tkBytes:
    cmp(a.bytesVal, b.bytesVal)
  of tkBool:
    cmp(a.boolVal, b.boolVal)
  of tkSet:
    cmpSeq(a.setVal, b.setVal)
  of tkNull:
    0
  of tkArray:
    cmpSeq(a.arrayVal, b.arrayVal)
  of tkMap:
    for i in 0 ..< min(a.mapVal.len, b.mapVal.len):
      var c = cmp(a.mapVal[i].key, b.mapVal[i].key)
      if c == 0:
        c = cmp(a.mapVal[i].value, b.mapVal[i].value)
      if c != 0:
        return c
    cmp(a.mapVal.len, b.mapVal.len)

func `==`*(a, b: Term): bool =
  cmp(a, b) == 0

func `==`*(a, b: MapKey): bool =
  cmp(a, b) == 0

func hash*(t: Term): Hash {.raises: [].}

func hash*(k: MapKey): Hash =
  case k.kind
  of mkInteger:
    !$(hash(0) !& hash(k.intKey))
  of mkString:
    !$(hash(1) !& hash(k.strKey))

func hash*(t: Term): Hash {.raises: [].} =
  var h: Hash = hash(ord(t.kind))
  case t.kind
  of tkVariable:
    h = h !& hash(t.name)
  of tkInteger:
    h = h !& hash(t.intVal)
  of tkString:
    h = h !& hash(t.strVal)
  of tkDate:
    h = h !& hash(t.dateVal)
  of tkBytes:
    h = h !& hash(t.bytesVal)
  of tkBool:
    h = h !& hash(t.boolVal)
  of tkSet:
    for e in t.setVal:
      h = h !& hash(e)
  of tkNull:
    discard
  of tkArray:
    for e in t.arrayVal:
      h = h !& hash(e)
  of tkMap:
    for e in t.mapVal:
      h = h !& hash(e.key) !& hash(e.value)
  !$h

func `==`*(a, b: Predicate): bool =
  a.name == b.name and a.terms == b.terms

func hash*(p: Predicate): Hash =
  !$(hash(p.name) !& hash(p.terms))

func cmpEntryKey(a, b: MapEntry): int =
  cmp(a.key, b.key)

func setTerm*(elements: seq[Term]): Term =
  ## A set: sorted, without duplicates. The caller ensures the elements are
  ## of one kind and are neither variables nor sets (`format.nim` and
  ## `parser.nim` refuse the others).
  var s = elements
  s.sort(cmp)
  var unique: seq[Term]
  for e in s:
    if unique.len == 0 or unique[^1] != e:
      unique.add e
  Term(kind: tkSet, setVal: unique)

func mapTerm*(entries: seq[MapEntry]): Term =
  ## A map, sorted by key. For a repeated key the last entry wins, as when a
  ## map literal or a decoded map assigns a key twice.
  var byKey: seq[MapEntry]
  for e in entries:
    var replaced = false
    for i in 0 ..< byKey.len:
      if byKey[i].key == e.key:
        byKey[i] = e
        replaced = true
        break
    if not replaced:
      byKey.add e
  byKey.sort(cmpEntryKey)
  Term(kind: tkMap, mapVal: byKey)

func isGround*(t: Term): bool =
  ## Whether `t` contains no variable.
  case t.kind
  of tkVariable:
    false
  of tkSet:
    true # sets never hold variables
  of tkArray:
    for e in t.arrayVal:
      if not e.isGround:
        return false
    true
  of tkMap:
    for e in t.mapVal:
      if not e.value.isGround:
        return false
    true
  else:
    true

func typeName*(t: Term): string =
  ## The name `.type()` returns (specification, "Operations").
  case t.kind
  of tkVariable: "variable"
  of tkInteger: "integer"
  of tkString: "string"
  of tkDate: "date"
  of tkBytes: "bytes"
  of tkBool: "bool"
  of tkSet: "set"
  of tkNull: "null"
  of tkArray: "array"
  of tkMap: "map"

func ruleVariablesBound*(r: Rule): bool =
  ## Whether every variable of `r`'s head appears in a predicate of its
  ## body. A rule that fails this could produce a fact with a variable in
  ## it; a token carrying one is refused (specification, "Terminology": a
  ## rule is safe when every head variable appears in the body).
  for t in r.head.terms:
    if t.kind == tkVariable:
      var found = false
      for p in r.body:
        for bt in p.terms:
          if bt.kind == tkVariable and bt.name == t.name:
            found = true
      if not found:
        return false
  true

# ---------------------------------------------------------------------------
# Datalog versions
# ---------------------------------------------------------------------------

const
  DatalogV3_0* = 3'u32
  DatalogV3_1* = 4'u32
  DatalogV3_2* = 5'u32
  DatalogV3_3* = 6'u32
  MinDatalogVersion* = DatalogV3_0
  MaxDatalogVersion* = DatalogV3_3

func termVersion(t: Term): uint32 =
  case t.kind
  of tkNull, tkArray, tkMap:
    DatalogV3_3
  of tkSet:
    var v = DatalogV3_0
    for e in t.setVal:
      v = max(v, termVersion(e))
    v
  else:
    DatalogV3_0

func opsVersion(ops: seq[Op]): uint32 =
  result = DatalogV3_0
  for op in ops:
    case op.kind
    of okValue:
      result = max(result, termVersion(op.value))
    of okClosure:
      result = DatalogV3_3
    of okUnary:
      if op.unary in {uoTypeOf, uoFfi}:
        result = DatalogV3_3
    of okBinary:
      case op.binary
      of boBitwiseAnd, boBitwiseOr, boBitwiseXor, boNotEqual:
        result = max(result, DatalogV3_1)
      of boHeterogeneousEqual, boHeterogeneousNotEqual, boLazyAnd, boLazyOr, boAll,
          boAny, boGet, boFfi, boTryOr:
        result = DatalogV3_3
      else:
        discard

func predicateVersion(p: Predicate): uint32 =
  result = DatalogV3_0
  for t in p.terms:
    result = max(result, termVersion(t))

func ruleVersion(r: Rule): uint32 =
  result = predicateVersion(r.head)
  for p in r.body:
    result = max(result, predicateVersion(p))
  for e in r.expressions:
    result = max(result, opsVersion(e))
  if r.scopes.len > 0:
    result = max(result, DatalogV3_1)

func requiredVersion*(b: Block): uint32 =
  ## The lowest Datalog version that has every construct `b` uses:
  ## v3.1 for scopes, `check all`, bitwise operators and `!==`; v3.3 for
  ## `reject if`, null, arrays, maps, closures, `.type()`, external
  ## functions, `==`/`!=`, `&&`/`||`, `.all()`, `.any()`, `.get()` and
  ## `.try_or()`.
  result = DatalogV3_0
  if b.scopes.len > 0:
    result = DatalogV3_1
  for f in b.facts:
    result = max(result, predicateVersion(f))
  for r in b.rules:
    result = max(result, ruleVersion(r))
  for c in b.checks:
    case c.kind
    of ckOne:
      discard
    of ckAll:
      result = max(result, DatalogV3_1)
    of ckReject:
      result = max(result, DatalogV3_3)
    for q in c.queries:
      result = max(result, ruleVersion(q))

# ---------------------------------------------------------------------------
# Checked integer arithmetic
# ---------------------------------------------------------------------------

proc checkedAdd(a, b: int64): int64 =
  if (b > 0 and a > high(int64) - b) or (b < 0 and a < low(int64) - b):
    execError(eeOverflow)
  a + b

proc checkedSub(a, b: int64): int64 =
  if (b < 0 and a > high(int64) + b) or (b > 0 and a < low(int64) + b):
    execError(eeOverflow)
  a - b

proc checkedMul(a, b: int64): int64 =
  if a == 0 or b == 0:
    return 0
  # The product wraps in unsigned arithmetic; it is exact exactly when
  # dividing it back gives the other factor, and low(int64) * -1 is the one
  # product that division cannot detect.
  if (a == -1 and b == low(int64)) or (b == -1 and a == low(int64)):
    execError(eeOverflow)
  let p = cast[int64](cast[uint64](a) * cast[uint64](b))
  if p div b != a:
    execError(eeOverflow)
  p

proc checkedDiv(a, b: int64): int64 =
  if b == 0:
    execError(eeDivideByZero)
  if a == low(int64) and b == -1:
    execError(eeOverflow)
  a div b # truncates toward zero, as the reference implementation does

# ---------------------------------------------------------------------------
# Regular expressions
# ---------------------------------------------------------------------------

proc checkRegexComplexity(pattern: string) =
  ## Refuses a pattern whose counted repetitions could expand to a large
  ## automaton. It multiplies every `{n}`, `{n,}` and `{n,m}` it finds,
  ## nested or not, which over-approximates the expansion; a pattern that
  ## needs more is refused, not evaluated.
  if pattern.len > MaxRegexLength:
    execError(eeInvalidRegex, "regular expression longer than " & $MaxRegexLength)
  var product = 1
  var i = 0
  while i < pattern.len:
    if pattern[i] == '\\':
      i += 2
      continue
    if pattern[i] == '{':
      var j = i + 1
      var first = 0
      var second = -1
      var digits = 0
      while j < pattern.len and pattern[j] in {'0' .. '9'}:
        first = min(first * 10 + (ord(pattern[j]) - ord('0')), 1_000_000)
        inc j
        inc digits
      if digits > 0 and j < pattern.len and pattern[j] == ',':
        inc j
        var d2 = 0
        var v = 0
        while j < pattern.len and pattern[j] in {'0' .. '9'}:
          v = min(v * 10 + (ord(pattern[j]) - ord('0')), 1_000_000)
          inc j
          inc d2
        if d2 > 0:
          second = v
      if digits > 0 and j < pattern.len and pattern[j] == '}':
        product = min(product * max(max(first, second), 1), 1_000_000_000)
        if product > MaxRegexRepetition:
          execError(eeInvalidRegex, "regular expression repetition too large")
    inc i

proc regexMatches(text, pattern: string): bool =
  ## Whether `pattern` matches anywhere in `text` (an unanchored search, as
  ## the reference implementation's `is_match`). The engine is nim-regex,
  ## which runs in time linear in the input and whose syntax follows Rust's
  ## `regex` crate.
  checkRegexComplexity(pattern)
  var compiled: Regex2
  try:
    compiled = re2(pattern)
  except RegexError as e:
    execError(eeInvalidRegex, "invalid regular expression: " & e.msg)
  except CatchableError as e:
    execError(eeInvalidRegex, "invalid regular expression: " & e.msg)
  try:
    result = text.contains(compiled)
  except CatchableError as e:
    execError(eeInvalidRegex, "regular expression failed: " & e.msg)

# ---------------------------------------------------------------------------
# The expression machine
# ---------------------------------------------------------------------------

type
  EvalContext* = object ## What an expression may use besides its variables.
    externs*: ptr ExternFuncs
    deadline*: MonoTime

  StackElem = object
    isClosure: bool
    term: Term
    params: seq[string]
    body: seq[Op]

proc checkDeadline*(ctx: EvalContext) =
  ## Raises `RunLimitError(rlTimeout)` once the deadline has passed.
  if getMonoTime() >= ctx.deadline:
    limitError(rlTimeout)

proc evaluate*(
  ops: seq[Op], values: Table[string, Term], ctx: EvalContext, depth = 0
): Term

proc applyClosure(
    body: seq[Op], values: Table[string, Term], ctx: EvalContext, depth: int
): Term =
  ctx.checkDeadline()
  evaluate(body, values, ctx, depth + 1)

proc iterateClosure(
    op: BinaryOp,
    items: seq[Term],
    param: string,
    body: seq[Op],
    values: Table[string, Term],
    ctx: EvalContext,
    depth: int,
): Term =
  ## `.all()` and `.any()` over `items`, each bound to `param` in turn. Each
  ## application must give a boolean.
  var bound = values
  for item in items:
    bound[param] = item
    let r = applyClosure(body, bound, ctx, depth)
    if r.kind != tkBool:
      execError(eeInvalidType, "the closure of ." & $op & "() must give a boolean")
    if op == boAll and not r.boolVal:
      return boolTerm(false)
    if op == boAny and r.boolVal:
      return boolTerm(true)
  boolTerm(op == boAll)

proc evaluateWithClosure(
    op: BinaryOp,
    operand: Term,
    params: seq[string],
    body: seq[Op],
    values: Table[string, Term],
    ctx: EvalContext,
    depth: int,
): Term =
  ## The operations whose other operand is a closure: `&&`, `||`, `.all()`,
  ## `.any()` and `.try_or()`.
  case op
  of boTryOr:
    if params.len != 0:
      execError(eeInvalidType)
    try:
      result = applyClosure(body, values, ctx, depth)
    except ExecutionError:
      # Only expression errors fall back; a run limit stops the evaluation.
      result = operand
  of boLazyAnd, boLazyOr:
    if params.len != 0 or operand.kind != tkBool:
      execError(eeInvalidType)
    if op == boLazyAnd and not operand.boolVal:
      return boolTerm(false)
    if op == boLazyOr and operand.boolVal:
      return boolTerm(true)
    # The right operand must give a boolean (specification, "short
    # circuiting and"); the reference implementation passes any value on.
    result = applyClosure(body, values, ctx, depth)
    if result.kind != tkBool:
      execError(eeInvalidType, "the right operand of " & $op & " must give a boolean")
  of boAll, boAny:
    if params.len != 1:
      execError(eeInvalidType)
    case operand.kind
    of tkSet:
      result = iterateClosure(op, operand.setVal, params[0], body, values, ctx, depth)
    of tkArray:
      result = iterateClosure(op, operand.arrayVal, params[0], body, values, ctx, depth)
    of tkMap:
      # A map's elements are `[key, value]` arrays (specification, "any").
      var items: seq[Term]
      for e in operand.mapVal:
        let k =
          case e.key.kind
          of mkInteger:
            intTerm(e.key.intKey)
          of mkString:
            strTerm(e.key.strKey)
        items.add arrayTerm(@[k, e.value])
      result = iterateClosure(op, items, params[0], body, values, ctx, depth)
    else:
      execError(eeInvalidType)
  else:
    execError(eeInvalidType)

proc callExtern(ctx: EvalContext, name: string, left: Term, right: Option[Term]): Term =
  if ctx.externs.isNil or name notin ctx.externs[]:
    execError(eeUndefinedExtern, "undefined external function " & name)
  let f = ctx.externs[][name]
  try:
    result = f(left, right)
  except CatchableError as e:
    execError(eeExternEvalError, "external function " & name & " failed: " & e.msg)
  if not result.isGround:
    execError(eeExternEvalError, "external function " & name & " returned a variable")

proc evalUnary(op: Op, value: Term, ctx: EvalContext): Term =
  case op.unary
  of uoNegate:
    if value.kind != tkBool:
      execError(eeInvalidType)
    boolTerm(not value.boolVal)
  of uoParens:
    value
  of uoLength:
    case value.kind
    of tkString:
      # Bytes of the UTF-8 encoding (specification, "length").
      intTerm(int64(value.strVal.len))
    of tkBytes:
      intTerm(int64(value.bytesVal.len))
    of tkSet:
      intTerm(int64(value.setVal.len))
    of tkArray:
      intTerm(int64(value.arrayVal.len))
    of tkMap:
      intTerm(int64(value.mapVal.len))
    else:
      execError(eeInvalidType)
  of uoTypeOf:
    if value.kind == tkVariable:
      execError(eeInvalidType)
    strTerm(value.typeName)
  of uoFfi:
    callExtern(ctx, op.ffiName, value, none(Term))

func setContains(s: seq[Term], t: Term): bool =
  s.binarySearch(t, cmp) >= 0

func isSubset(sub, sup: seq[Term]): bool =
  for e in sub:
    if not sup.setContains(e):
      return false
  true

proc evalBinary(op: Op, left, right: Term, ctx: EvalContext): Term =
  ## A binary operation on two values (specification, "Operations"). Every
  ## combination not listed is `InvalidType`, except the lenient `==` and
  ## `!=`, which compare values of different kinds as unequal.
  let lk = left.kind
  let rk = right.kind
  case op.binary
  of boLessThan, boGreaterThan, boLessOrEqual, boGreaterOrEqual:
    var c: int
    if lk == tkInteger and rk == tkInteger:
      c = cmp(left.intVal, right.intVal)
    elif lk == tkDate and rk == tkDate:
      c = cmp(left.dateVal, right.dateVal)
    else:
      execError(eeInvalidType)
    case op.binary
    of boLessThan:
      boolTerm(c < 0)
    of boGreaterThan:
      boolTerm(c > 0)
    of boLessOrEqual:
      boolTerm(c <= 0)
    else:
      boolTerm(c >= 0)
  of boEqual, boNotEqual:
    # Strict equality: values of different kinds are a type error.
    if lk != rk or lk == tkVariable:
      execError(eeInvalidType)
    boolTerm((left == right) == (op.binary == boEqual))
  of boHeterogeneousEqual, boHeterogeneousNotEqual:
    if lk == tkVariable or rk == tkVariable:
      execError(eeInvalidType)
    let equal = lk == rk and left == right
    boolTerm(equal == (op.binary == boHeterogeneousEqual))
  of boContains:
    case lk
    of tkString:
      if rk != tkString:
        execError(eeInvalidType)
      boolTerm(right.strVal.len == 0 or strutils.find(left.strVal, right.strVal) >= 0)
    of tkSet:
      case rk
      of tkSet:
        boolTerm(isSubset(right.setVal, left.setVal))
      of tkInteger, tkDate, tkBool, tkString, tkBytes:
        boolTerm(left.setVal.setContains(right))
      else:
        execError(eeInvalidType)
    of tkArray:
      if rk == tkVariable:
        execError(eeInvalidType)
      boolTerm(right in left.arrayVal)
    of tkMap:
      # Whether the argument is a key; false for an argument that cannot
      # be one (specification, "contains").
      var found = false
      for e in left.mapVal:
        if (
          e.key.kind == mkInteger and rk == tkInteger and e.key.intKey == right.intVal
        ) or (
          e.key.kind == mkString and rk == tkString and e.key.strKey == right.strVal
        ):
          found = true
          break
      boolTerm(found)
    else:
      execError(eeInvalidType)
  of boPrefix, boSuffix:
    if lk == tkString and rk == tkString:
      if op.binary == boPrefix:
        boolTerm(
          left.strVal.len >= right.strVal.len and
            left.strVal[0 ..< right.strVal.len] == right.strVal
        )
      else:
        boolTerm(
          left.strVal.len >= right.strVal.len and
            left.strVal[left.strVal.len - right.strVal.len .. ^1] == right.strVal
        )
    elif lk == tkArray and rk == tkArray:
      let a = left.arrayVal
      let b = right.arrayVal
      if b.len > a.len:
        return boolTerm(false)
      let offset =
        if op.binary == boPrefix:
          0
        else:
          a.len - b.len
      for i in 0 ..< b.len:
        if a[offset + i] != b[i]:
          return boolTerm(false)
      boolTerm(true)
    else:
      execError(eeInvalidType)
  of boRegex:
    if lk != tkString or rk != tkString:
      execError(eeInvalidType)
    boolTerm(regexMatches(left.strVal, right.strVal))
  of boAdd:
    if lk == tkInteger and rk == tkInteger:
      intTerm(checkedAdd(left.intVal, right.intVal))
    elif lk == tkString and rk == tkString:
      strTerm(left.strVal & right.strVal)
    else:
      execError(eeInvalidType)
  of boSub, boMul, boDiv, boBitwiseAnd, boBitwiseOr, boBitwiseXor:
    if lk != tkInteger or rk != tkInteger:
      execError(eeInvalidType)
    let a = left.intVal
    let b = right.intVal
    case op.binary
    of boSub:
      intTerm(checkedSub(a, b))
    of boMul:
      intTerm(checkedMul(a, b))
    of boDiv:
      intTerm(checkedDiv(a, b))
    of boBitwiseAnd:
      intTerm(a and b)
    of boBitwiseOr:
      intTerm(a or b)
    else:
      intTerm(a xor b)
  of boAnd, boOr:
    # The eager boolean operators of Datalog v3.0 to v3.2.
    if lk != tkBool or rk != tkBool:
      execError(eeInvalidType)
    if op.binary == boAnd:
      boolTerm(left.boolVal and right.boolVal)
    else:
      boolTerm(left.boolVal or right.boolVal)
  of boIntersection, boUnion:
    if lk != tkSet or rk != tkSet:
      execError(eeInvalidType)
    var elems: seq[Term]
    if op.binary == boIntersection:
      for e in left.setVal:
        if right.setVal.setContains(e):
          elems.add e
    else:
      elems = left.setVal & right.setVal
    setTerm(elems)
  of boGet:
    if lk == tkArray and rk == tkInteger:
      # Out of bounds, a negative index included, gives null.
      if right.intVal >= 0 and right.intVal < int64(left.arrayVal.len):
        left.arrayVal[int(right.intVal)]
      else:
        nullTerm()
    elif lk == tkMap and rk in {tkInteger, tkString}:
      for e in left.mapVal:
        if (
          e.key.kind == mkInteger and rk == tkInteger and e.key.intKey == right.intVal
        ) or (
          e.key.kind == mkString and rk == tkString and e.key.strKey == right.strVal
        ):
          return e.value
      nullTerm()
    else:
      execError(eeInvalidType)
  of boFfi:
    callExtern(ctx, op.ffiName, left, some(right))
  of boLazyAnd, boLazyOr, boAll, boAny, boTryOr:
    # Their other operand must be a closure (`evaluateWithClosure`).
    execError(eeInvalidType)

proc evaluate*(
    ops: seq[Op], values: Table[string, Term], ctx: EvalContext, depth = 0
): Term =
  ## Runs the expression machine over `ops` with the variables `values`
  ## bound, and returns the one value left on the stack (specification,
  ## "Execution").
  if depth > MaxNesting:
    execError(eeTooDeep)
  var stack: seq[StackElem]
  for i, op in ops:
    # One expression can be long enough to run past the time limit on its
    # own (a long chain of string concatenations copies a growing string at
    # every step), so the deadline is checked inside it too.
    if (i and 63) == 63:
      ctx.checkDeadline()
    case op.kind
    of okValue:
      if op.value.kind == tkVariable:
        if op.value.name notin values:
          execError(eeUnknownVariable, "unknown variable $" & op.value.name)
        stack.add StackElem(term: values[op.value.name])
      else:
        stack.add StackElem(term: op.value)
    of okUnary:
      if stack.len < 1 or stack[^1].isClosure:
        execError(eeInvalidStack)
      let v = stack.pop().term
      stack.add StackElem(term: evalUnary(op, v, ctx))
    of okBinary:
      if stack.len < 2:
        execError(eeInvalidStack)
      let right = stack.pop()
      let left = stack.pop()
      if not left.isClosure and not right.isClosure:
        stack.add StackElem(term: evalBinary(op, left.term, right.term, ctx))
      elif left.isClosure and right.isClosure:
        execError(eeInvalidStack)
      else:
        let closure = if left.isClosure: left else: right
        let operand = if left.isClosure: right.term else: left.term
        # Shadowing is refused (specification, "Closures").
        for p in closure.params:
          if p in values:
            execError(
              eeShadowedVariable, "closure parameter $" & p & " shadows a variable"
            )
        stack.add StackElem(
          term: evaluateWithClosure(
            op.binary, operand, closure.params, closure.body, values, ctx, depth
          )
        )
    of okClosure:
      stack.add StackElem(isClosure: true, params: op.params, body: op.body)
  if stack.len != 1 or stack[0].isClosure:
    execError(eeInvalidStack)
  stack[0].term

# ---------------------------------------------------------------------------
# Origins and the fact store
# ---------------------------------------------------------------------------

type
  Origin* = seq[int]
    ## The ids of the blocks a fact depends on, sorted, without duplicates.
    ## `AuthorizerBlockId` stands for the authorizer.

  TrustedOrigins* = seq[int] ## The block ids a rule may read facts from, sorted.

  FactGroup = object
    origin: Origin
    facts: seq[Predicate]
    index: HashSet[Predicate]

  World* = object
    ## Facts tagged with their origins, and rules with the block they come
    ## from and the origins they trust.
    groups: Table[(string, int), seq[FactGroup]]
    count: int
    rules*: seq[WorldRule]
    iterations*: int ## rule-application rounds run so far

  WorldRule* = object
    rule*: Rule
    blockId*: int
    trusted*: TrustedOrigins

func cmpOrigin*(a, b: Origin): int =
  for i in 0 ..< min(a.len, b.len):
    if a[i] != b[i]:
      return cmp(a[i], b[i])
  cmp(a.len, b.len)

func originUnion*(a, b: Origin): Origin =
  var i, j = 0
  while i < a.len or j < b.len:
    if j >= b.len or (i < a.len and a[i] < b[j]):
      result.add a[i]
      inc i
    elif i >= a.len or b[j] < a[i]:
      result.add b[j]
      inc j
    else:
      result.add a[i]
      inc i
      inc j

func originWith*(a: Origin, id: int): Origin =
  originUnion(a, @[id])

func trusts*(trusted: TrustedOrigins, origin: Origin): bool =
  ## Whether every block of `origin` is trusted.
  for id in origin:
    if trusted.binarySearch(id) < 0:
      return false
  true

func trustedOrigins*(
    scopes: seq[Scope],
    defaults: TrustedOrigins,
    currentBlock: int,
    blocksByExternalKey: seq[(PublicKey, int)],
): TrustedOrigins =
  ## The origins a rule or check of block `currentBlock` trusts
  ## (specification, "Scope annotations"). With no annotation, `defaults`
  ## and the current block and the authorizer; otherwise the current block,
  ## the authorizer, and what each annotation adds: `authority` block 0,
  ## `previous` every block up to the current one (ignored in the
  ## authorizer), a public key every block carrying an external signature by
  ## it.
  var ids: Origin
  if scopes.len == 0:
    ids = defaults
  for s in scopes:
    case s.kind
    of skAuthority:
      ids = ids.originWith(0)
    of skPrevious:
      if currentBlock != AuthorizerBlockId:
        for i in 0 .. currentBlock:
          ids = ids.originWith(i)
    of skPublicKey:
      for (key, blockId) in blocksByExternalKey:
        if key == s.publicKey:
          ids = ids.originWith(blockId)
  ids = ids.originWith(currentBlock).originWith(AuthorizerBlockId)
  ids

func defaultTrustedOrigins*(): TrustedOrigins =
  ## The authority block and the authorizer.
  @[0, AuthorizerBlockId]

proc addFact*(w: var World, origin: Origin, fact: Predicate): bool =
  ## Adds `fact` with `origin`; false if it was already there with that
  ## origin.
  let key = (fact.name, fact.terms.len)
  if key notin w.groups:
    w.groups[key] = @[]
  for g in w.groups[key].mitems:
    if g.origin == origin:
      if fact in g.index:
        return false
      g.index.incl fact
      g.facts.add fact
      inc w.count
      return true
  var g = FactGroup(origin: origin)
  g.index.incl fact
  g.facts.add fact
  w.groups[key].add g
  inc w.count
  true

func factCount*(w: World): int =
  w.count

iterator allFacts*(w: World): (Origin, Predicate) =
  for groups in w.groups.values:
    for g in groups:
      for f in g.facts:
        yield (g.origin, f)

func cmpGroup(a, b: FactGroup): int =
  cmpOrigin(a.origin, b.origin)

func cmpFactTerms(a, b: Predicate): int =
  cmpSeq(a.terms, b.terms)

proc candidates(
    w: World, p: Predicate, trusted: TrustedOrigins
): seq[(Origin, Predicate)] =
  ## The facts with `p`'s name and arity whose origin is trusted, in a
  ## deterministic order: by origin, then by value.
  let key = (p.name, p.terms.len)
  if key notin w.groups:
    return
  var groups = w.groups[key]
  groups.sort(cmpGroup)
  for g in groups:
    if trusted.trusts(g.origin):
      var facts = g.facts
      facts.sort(cmpFactTerms)
      for f in facts:
        result.add (g.origin, f)

func hasFact*(w: World, origin: Origin, fact: Predicate): bool =
  let key = (fact.name, fact.terms.len)
  if key notin w.groups:
    return false
  for g in w.groups[key]:
    if g.origin == origin:
      return fact in g.index
  false

# ---------------------------------------------------------------------------
# Rule application
# ---------------------------------------------------------------------------

type MatchVisitor = proc(origin: Origin, bindings: Table[string, Term]): bool
  ## Called for each combination of facts that matches a rule body; returns
  ## false to stop the enumeration.

proc matchBody(
    body: seq[Predicate],
    cands: seq[seq[(Origin, Predicate)]],
    depth: int,
    bindings: Table[string, Term],
    origin: Origin,
    ctx: EvalContext,
    steps: var int,
    visit: MatchVisitor,
): bool =
  ## Enumerates the combinations of facts matching `body[depth .. ^1]`
  ## given `bindings`, depth first, in candidate order. Returns false when
  ## `visit` asked to stop.
  if depth == body.len:
    return visit(origin, bindings)
  let pred = body[depth]
  for (factOrigin, fact) in cands[depth]:
    inc steps
    if (steps and 255) == 0:
      ctx.checkDeadline()
    var b = bindings
    var ok = true
    for i in 0 ..< pred.terms.len:
      let t = pred.terms[i]
      if t.kind == tkVariable:
        if t.name in b:
          if b[t.name] != fact.terms[i]:
            ok = false
            break
        else:
          b[t.name] = fact.terms[i]
      elif t != fact.terms[i]:
        ok = false
        break
    if ok and
        not matchBody(
          body, cands, depth + 1, b, originUnion(origin, factOrigin), ctx, steps, visit
        ):
      return false
  true

proc expressionsHold(
    rule: Rule, bindings: Table[string, Term], ctx: EvalContext
): bool =
  ## Whether every expression of `rule` is true for `bindings`. An
  ## expression that gives a non-boolean is a type error.
  for e in rule.expressions:
    let r = evaluate(e, bindings, ctx)
    if r.kind != tkBool:
      execError(eeInvalidType, "an expression must give a boolean")
    if not r.boolVal:
      return false
  true

proc forEachMatch(
    w: World, rule: Rule, trusted: TrustedOrigins, ctx: EvalContext, visit: MatchVisitor
) =
  var cands: seq[seq[(Origin, Predicate)]]
  for p in rule.body:
    cands.add w.candidates(p, trusted)
  var steps = 0
  discard
    matchBody(rule.body, cands, 0, initTable[string, Term](), @[], ctx, steps, visit)

func substitute(head: Predicate, bindings: Table[string, Term]): Option[Predicate] =
  var p = head
  for t in p.terms.mitems:
    if t.kind == tkVariable:
      if t.name notin bindings:
        return none(Predicate)
      t = bindings[t.name]
  some(p)

type FactSink = proc(origin: Origin, fact: Predicate)
  ## Receives each fact a rule produces, as the join finds it.

proc applyRule(
    w: World,
    rule: Rule,
    blockId: int,
    trusted: TrustedOrigins,
    ctx: EvalContext,
    sink: FactSink,
) =
  ## Passes `sink` each fact `rule` of block `blockId` produces from the
  ## trusted facts of `w`. A produced fact's origin is the union of the
  ## origins of the facts it was produced from and `blockId` (specification,
  ## "Datalog fact generation"). The facts are streamed rather than
  ## collected, so that the caller can enforce the fact limit inside the
  ## join: one rule joining several large relations would otherwise hold
  ## every combination it found in memory until the time limit stopped it.
  w.forEachMatch(
    rule,
    trusted,
    ctx,
    proc(origin: Origin, bindings: Table[string, Term]): bool =
      if expressionsHold(rule, bindings, ctx):
        let f = substitute(rule.head, bindings)
        if f.isSome:
          sink(originWith(origin, blockId), f.get)
      true,
  )

proc queryMatch*(
    w: World, rule: Rule, trusted: TrustedOrigins, ctx: EvalContext
): bool =
  ## Whether some combination of trusted facts matches `rule`'s body with
  ## every expression true (`check if`, `reject if`, policies).
  var found = false
  w.forEachMatch(
    rule,
    trusted,
    ctx,
    proc(origin: Origin, bindings: Table[string, Term]): bool =
      if expressionsHold(rule, bindings, ctx):
        found = true
        return false
      true,
  )
  found

proc queryMatchAll*(
    w: World, rule: Rule, trusted: TrustedOrigins, ctx: EvalContext
): bool =
  ## Whether at least one combination of trusted facts matches `rule`'s body
  ## and every one that does satisfies every expression (`check all`).
  var found = false
  var allHold = true
  w.forEachMatch(
    rule,
    trusted,
    ctx,
    proc(origin: Origin, bindings: Table[string, Term]): bool =
      found = true
      if not expressionsHold(rule, bindings, ctx):
        allHold = false
        return false
      true,
  )
  found and allHold

proc saturate*(w: var World, limits: RunLimits, ctx: EvalContext) =
  ## Applies every rule until no new fact appears. Raises `RunLimitError`
  ## when a productive round brings the world to `limits.maxFacts` facts,
  ## when `limits.maxIterations` rounds have run, or at `ctx.deadline`; the
  ## facts of an interrupted round are not added.
  var rounds = 0
  # The sink below needs the world, which a closure cannot capture as a
  # `var` parameter; it only reads it while the round runs.
  let world = addr w
  while true:
    var fresh: seq[(Origin, Predicate)]
    var seen: HashSet[(Origin, Predicate)]
    # Checked per produced fact, so a round that would exceed the limit
    # stops as soon as it reaches it, and the memory a round holds is
    # bounded by `maxFacts` new facts whatever the join's size.
    proc collect(origin: Origin, fact: Predicate) =
      if not world[].hasFact(origin, fact) and (origin, fact) notin seen:
        seen.incl (origin, fact)
        fresh.add (origin, fact)
        if world[].count + fresh.len >= limits.maxFacts:
          limitError(rlTooManyFacts)

    for r in w.rules:
      w.applyRule(r.rule, r.blockId, r.trusted, ctx, collect)
    if fresh.len == 0:
      break
    for (origin, fact) in fresh:
      discard w.addFact(origin, fact)
    inc rounds
    inc w.iterations
    if rounds >= limits.maxIterations:
      limitError(rlTooManyIterations)
    ctx.checkDeadline()
