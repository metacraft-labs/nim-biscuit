## The text form of Datalog: terms, predicates, expressions, rules, checks,
## policies, blocks and authorizers, as the Biscuit specification's grammar
## writes them ("Grammar"), in the layout the upstream samples use.
##
## The printer's output parses back (`parser.nim`) to the same value, and
## printing that value again gives the same text. Two things make that hold
## where a naive printer would break it:
##
## - **Strings are escaped.** `\` is written `\\`, `"` is written `\"` and a
##   line feed `\n`: the three escapes the grammar has. A string chosen by a
##   token holder therefore cannot close its quotes and become Datalog. Names
##   (predicates, variables, external functions) have no escapes; the decoder
##   and the parser accept only names the grammar can write.
## - **Parentheses follow precedence.** An expression is a sequence of stack
##   operations, so a token can carry one that no parenthesis-free text
##   writes (`(1 + 2) * 3` without a `Parens` operation). The printer adds
##   the parentheses such an expression needs, and writes the ones a
##   `Parens` operation records, so the reparsed expression computes the same
##   value. It adds none an expression parsed from text does not already
##   carry.
##
## One construct prints in a form that reparses as a different operation:
## the eager `And` and `Or` of Datalog v3.0 to v3.2 print as `&&` and `||`,
## the text that wrote them, which v3.3 parses as the short-circuiting
## operators. The two differ only when the right operand fails to evaluate.

import std/[strutils, unicode]
import ./crypto
import ./datalog

type PrintError* = object of ValueError
  ## A value that has no text form: a malformed expression.

# ---------------------------------------------------------------------------
# Names, strings, dates
# ---------------------------------------------------------------------------

func isNameRune(r: Rune): bool =
  if r.int < 0x80:
    let c = char(r.int)
    c in {'a' .. 'z', 'A' .. 'Z', '0' .. '9', '_', ':'}
  else:
    r.isAlpha

func isValidName*(s: string): bool =
  ## Whether `s` can be written as a predicate, variable or function name:
  ## one or more letters (any Unicode letter), ASCII digits, `_` or `:`. A
  ## name may start with a digit, as variables such as `$0` do.
  if s.len == 0 or s.validateUtf8() >= 0:
    return false
  for r in s.runes:
    if not r.isNameRune:
      return false
  true

func escapeString*(s: string): string =
  ## The quoted form of a string term.
  result = newStringOfCap(s.len + 2)
  result.add '"'
  for c in s:
    case c
    of '\\':
      result.add "\\\\"
    of '"':
      result.add "\\\""
    of '\n':
      result.add "\\n"
    else:
      result.add c
  result.add '"'

func civilFromDays(days: int64): (int64, int, int) =
  ## The proleptic Gregorian date `days` after 1970-01-01, by H. Hinnant's
  ## `civil_from_days` (https://howardhinnant.github.io/date_algorithms.html).
  let z = days + 719468
  let shifted =
    if z >= 0:
      z
    else:
      z - 146096
  let era = shifted div 146097
  let doe = z - era * 146097
  let yoe = (doe - doe div 1460 + doe div 36524 - doe div 146096) div 365
  let y = yoe + era * 400
  let doy = doe - (365 * yoe + yoe div 4 - yoe div 100)
  let mp = (5 * doy + 2) div 153
  let d = int(doy - (153 * mp + 2) div 5 + 1)
  let m = int(
    if mp < 10:
      mp + 3
    else:
      mp - 9
  )
  let year =
    if m <= 2:
      y + 1
    else:
      y
  (year, m, d)

func formatDate*(seconds: uint64): string =
  ## RFC 3339 in UTC, to the second (`2020-12-21T09:23:12Z`). A year past
  ## 9999 is written with as many digits as it needs; the parser reads it
  ## back.
  let days = int64(seconds div 86400)
  let rem = int(seconds mod 86400)
  let (y, m, d) = civilFromDays(days)
  ($y).align(4, '0') & "-" & ($m).align(2, '0') & "-" & ($d).align(2, '0') & "T" &
    ($(rem div 3600)).align(2, '0') & ":" & ($((rem div 60) mod 60)).align(2, '0') & ":" &
    ($(rem mod 60)).align(2, '0') & "Z"

# ---------------------------------------------------------------------------
# Terms and predicates
# ---------------------------------------------------------------------------

func printTerm*(t: Term): string =
  case t.kind
  of tkVariable:
    "$" & t.name
  of tkInteger:
    $t.intVal
  of tkString:
    escapeString(t.strVal)
  of tkDate:
    formatDate(t.dateVal)
  of tkBytes:
    "hex:" & t.bytesVal.toHex.toLowerAscii
  of tkBool:
    if t.boolVal: "true" else: "false"
  of tkSet:
    if t.setVal.len == 0:
      "{,}"
    else:
      var parts: seq[string]
      for e in t.setVal:
        parts.add printTerm(e)
      "{" & parts.join(", ") & "}"
  of tkNull:
    "null"
  of tkArray:
    var parts: seq[string]
    for e in t.arrayVal:
      parts.add printTerm(e)
    "[" & parts.join(", ") & "]"
  of tkMap:
    var parts: seq[string]
    for e in t.mapVal:
      let k =
        case e.key.kind
        of mkInteger:
          $e.key.intKey
        of mkString:
          escapeString(e.key.strKey)
      parts.add k & ": " & printTerm(e.value)
    "{" & parts.join(", ") & "}"

func printPredicate*(p: Predicate): string =
  var parts: seq[string]
  for t in p.terms:
    parts.add printTerm(t)
  p.name & "(" & parts.join(", ") & ")"

# ---------------------------------------------------------------------------
# Expressions
# ---------------------------------------------------------------------------

const
  PrecLazyOr = 0
  PrecLazyAnd = 1
  PrecComparison = 2
  PrecXor = 3
  PrecBitOr = 4
  PrecBitAnd = 5
  PrecAdditive = 6
  PrecMultiplicative = 7
  PrecNegate = 8
  PrecAtom = 9 ## a term, a parenthesised expression or a method call

type
  Printed = object
    text: string
    prec: int
    isNegate: bool
    isDate: bool ## a bare date literal, which a method call cannot follow

  PrintedElem = object
    isClosure: bool
    params: seq[string]
    body: Printed
    value: Printed

func infix(op: BinaryOp): (string, int) =
  case op
  of boLessThan:
    ("<", PrecComparison)
  of boGreaterThan:
    (">", PrecComparison)
  of boLessOrEqual:
    ("<=", PrecComparison)
  of boGreaterOrEqual:
    (">=", PrecComparison)
  of boEqual:
    ("===", PrecComparison)
  of boNotEqual:
    ("!==", PrecComparison)
  of boHeterogeneousEqual:
    ("==", PrecComparison)
  of boHeterogeneousNotEqual:
    ("!=", PrecComparison)
  of boAdd:
    ("+", PrecAdditive)
  of boSub:
    ("-", PrecAdditive)
  of boMul:
    ("*", PrecMultiplicative)
  of boDiv:
    ("/", PrecMultiplicative)
  of boAnd, boLazyAnd:
    ("&&", PrecLazyAnd)
  of boOr, boLazyOr:
    ("||", PrecLazyOr)
  of boBitwiseAnd:
    ("&", PrecBitAnd)
  of boBitwiseOr:
    ("|", PrecBitOr)
  of boBitwiseXor:
    ("^", PrecXor)
  else:
    ("", -1)

func methodName(op: Op): string =
  case op.kind
  of okUnary:
    case op.unary
    of uoLength:
      "length"
    of uoTypeOf:
      "type"
    of uoFfi:
      "extern::" & op.ffiName
    else:
      ""
  of okBinary:
    case op.binary
    of boContains:
      "contains"
    of boPrefix:
      "starts_with"
    of boSuffix:
      "ends_with"
    of boRegex:
      "matches"
    of boIntersection:
      "intersection"
    of boUnion:
      "union"
    of boAll:
      "all"
    of boAny:
      "any"
    of boGet:
      "get"
    of boTryOr:
      "try_or"
    of boFfi:
      "extern::" & op.ffiName
    else:
      ""
  else:
    ""

func paren(p: Printed): string =
  "(" & p.text & ")"

func asReceiver(p: Printed): string =
  ## A method call binds tighter than any operator, and a date literal
  ## would swallow the `.` that follows it.
  if p.prec < PrecAtom or p.isNegate or p.isDate: p.paren else: p.text

func asOperand(p: Printed, prec: int, right: bool): string =
  ## Operand of an infix operator of precedence `prec`. Operators associate
  ## to the left, so a right operand of the same precedence needs
  ## parentheses; comparisons do not associate at all. `!` takes an additive
  ## expression as its operand, so a negation next to `+ - * /` is
  ## parenthesised.
  if p.isNegate and prec >= PrecAdditive:
    return p.paren
  let needs =
    if right or prec == PrecComparison:
      p.prec <= prec
    else:
      p.prec < prec
  if needs: p.paren else: p.text

func printClosure(params: seq[string], body: Printed): string =
  if params.len == 0:
    body.text
  else:
    var ps: seq[string]
    for p in params:
      ps.add "$" & p
    ps.join(", ") & " -> " & body.text

proc printOps(ops: seq[Op]): Printed {.raises: [PrintError].}

proc fail(msg: string) {.noreturn, raises: [PrintError].} =
  raise newException(PrintError, msg)

proc printOps(ops: seq[Op]): Printed {.raises: [PrintError].} =
  var stack: seq[PrintedElem]
  for op in ops:
    case op.kind
    of okValue:
      stack.add PrintedElem(
        value: Printed(
          text: printTerm(op.value), prec: PrecAtom, isDate: op.value.kind == tkDate
        )
      )
    of okClosure:
      stack.add PrintedElem(isClosure: true, params: op.params, body: printOps(op.body))
    of okUnary:
      if stack.len < 1 or stack[^1].isClosure:
        fail("malformed expression")
      let v = stack.pop().value
      case op.unary
      of uoNegate:
        # `!` parses an additive expression as its operand.
        let inner = if v.prec < PrecAdditive: v.paren else: v.text
        stack.add PrintedElem(
          value: Printed(text: "!" & inner, prec: PrecNegate, isNegate: true)
        )
      of uoParens:
        stack.add PrintedElem(value: Printed(text: v.paren, prec: PrecAtom))
      of uoLength, uoTypeOf, uoFfi:
        stack.add PrintedElem(
          value:
            Printed(text: v.asReceiver & "." & op.methodName & "()", prec: PrecAtom)
        )
    of okBinary:
      if stack.len < 2:
        fail("malformed expression")
      let right = stack.pop()
      let left = stack.pop()
      let (symbol, prec) = infix(op.binary)
      if op.binary == boTryOr:
        # `x.try_or(y)` is a closure for `x` and a value for `y`.
        if not left.isClosure or right.isClosure or left.params.len != 0:
          fail("malformed try_or")
        stack.add PrintedElem(
          value: Printed(
            text: left.body.asReceiver & ".try_or(" & right.value.text & ")",
            prec: PrecAtom,
          )
        )
      elif op.binary in {boLazyAnd, boLazyOr}:
        if left.isClosure or not right.isClosure or right.params.len != 0:
          fail("malformed lazy operator")
        stack.add PrintedElem(
          value: Printed(
            text:
              left.value.asOperand(prec, false) & " " & symbol & " " &
              right.body.asOperand(prec, true),
            prec: prec,
          )
        )
      elif op.binary in {boAll, boAny}:
        if left.isClosure or not right.isClosure:
          fail("malformed ." & op.methodName & "()")
        stack.add PrintedElem(
          value: Printed(
            text:
              left.value.asReceiver & "." & op.methodName & "(" &
              printClosure(right.params, right.body) & ")",
            prec: PrecAtom,
          )
        )
      else:
        if left.isClosure or right.isClosure:
          fail("closure operand for " & $op.binary)
        if prec >= 0:
          stack.add PrintedElem(
            value: Printed(
              text:
                left.value.asOperand(prec, false) & " " & symbol & " " &
                right.value.asOperand(prec, true),
              prec: prec,
            )
          )
        else:
          stack.add PrintedElem(
            value: Printed(
              text:
                left.value.asReceiver & "." & op.methodName & "(" & right.value.text &
                ")",
              prec: PrecAtom,
            )
          )
  if stack.len != 1 or stack[0].isClosure:
    fail("malformed expression")
  stack[0].value

proc printExpression*(e: Expression): string {.raises: [PrintError].} =
  printOps(e).text

# ---------------------------------------------------------------------------
# Rules, checks, policies, blocks
# ---------------------------------------------------------------------------

func printScope*(s: Scope): string =
  case s.kind
  of skAuthority:
    "authority"
  of skPrevious:
    "previous"
  of skPublicKey:
    $s.publicKey

func printScopes(scopes: seq[Scope]): string =
  var parts: seq[string]
  for s in scopes:
    parts.add printScope(s)
  parts.join(", ")

proc printRuleBody*(r: Rule): string {.raises: [PrintError].} =
  var parts: seq[string]
  for p in r.body:
    parts.add printPredicate(p)
  for e in r.expressions:
    parts.add printExpression(e)
  result = parts.join(", ")
  if r.scopes.len > 0:
    result.add " trusting " & printScopes(r.scopes)

proc printRule*(r: Rule): string {.raises: [PrintError].} =
  printPredicate(r.head) & " <- " & printRuleBody(r)

proc printQueries(queries: seq[Rule]): string {.raises: [PrintError].} =
  var parts: seq[string]
  for q in queries:
    parts.add printRuleBody(q)
  parts.join(" or ")

proc printCheck*(c: Check): string {.raises: [PrintError].} =
  let prefix =
    case c.kind
    of ckOne: "check if "
    of ckAll: "check all "
    of ckReject: "reject if "
  prefix & printQueries(c.queries)

proc printPolicy*(p: Policy): string {.raises: [PrintError].} =
  (if p.kind == pkAllow: "allow if " else: "deny if ") & printQueries(p.queries)

proc printBlock*(b: Block): string {.raises: [PrintError].} =
  ## A block's source: its `trusting` clause if it has one, then its facts,
  ## rules and checks, one per line, each ending in `;`.
  if b.scopes.len > 0:
    result.add "trusting " & printScopes(b.scopes) & ";\n"
  for f in b.facts:
    result.add printPredicate(f) & ";\n"
  for r in b.rules:
    result.add printRule(r) & ";\n"
  for c in b.checks:
    result.add printCheck(c) & ";\n"

proc printAuthorizer*(
    facts: seq[Predicate], rules: seq[Rule], checks: seq[Check], policies: seq[Policy]
): string {.raises: [PrintError].} =
  ## An authorizer's source: facts, rules, checks and policies, one per line,
  ## each group followed by an empty line except the policies.
  for f in facts:
    result.add printPredicate(f) & ";\n"
  if facts.len > 0:
    result.add "\n"
  for r in rules:
    result.add printRule(r) & ";\n"
  if rules.len > 0:
    result.add "\n"
  for c in checks:
    result.add printCheck(c) & ";\n"
  if checks.len > 0:
    result.add "\n"
  for p in policies:
    result.add printPolicy(p) & ";\n"
