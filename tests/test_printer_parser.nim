## The printer and the parser: escaping, precedence, dates, and the
## refusals of the parser. The property test builds random expressions as
## machine operations without any `Parens` operation, prints them, parses
## the text back and requires the same value or the same error, and the
## same text when printed again.

import std/[monotimes, random, strutils, tables, times, unittest]
import biscuit

proc evalOps(ops: seq[Op]): (bool, Term, ExecutionErrorKind) =
  var externs = initTable[string, ExternFunc]()
  let ctx = EvalContext(
    externs: addr externs, deadline: getMonoTime() + initDuration(seconds = 5)
  )
  try:
    (true, evaluate(ops, initTable[string, Term](), ctx), eeInvalidType)
  except ExecutionError as e:
    (false, nullTerm(), e.kind)

suite "strings":
  test "quotes, backslashes and line feeds are escaped and round-trip":
    for s in [
      "a\"b", "back\\slash", "line\nfeed", "tab\tstays", "\"); allow if true; //",
      "é😁", "", "\\\"", "ends with \\",
    ]:
      let fact = Predicate(name: "f", terms: @[strTerm(s)])
      let text = printPredicate(fact)
      let reparsed = parseFact(text)
      check reparsed == fact
      check printPredicate(reparsed) == text

  test "a string cannot become Datalog":
    var a = newAuthorizer()
    a.facts.add Predicate(name: "user", terms: @[strTerm("x\"); allow if true; //")])
    a.policies.add parsePolicy("deny if true")
    let text = a.source
    let again = newAuthorizer(text)
    check again.policies.len == 1
    check again.facts.len == 1
    check again.source == text

  test "invalid escapes are refused":
    expect ParseError:
      discard parseFact("f(\"\\t\")")

suite "dates":
  test "RFC 3339 round trips, offsets and limits":
    check printTerm(parseFact("d(2020-12-21T09:23:12Z)").terms[0]) ==
      "2020-12-21T09:23:12Z"
    check parseFact("d(2020-12-21T10:23:12+01:00)") ==
      parseFact("d(2020-12-21T09:23:12Z)")
    check parseFact("d(2024-02-29T00:00:00Z)").terms[0].dateVal == 1709164800'u64
    check printTerm(dateTerm(0)) == "1970-01-01T00:00:00Z"
    let far = dateTerm(high(uint64))
    check parseFact(printPredicate(Predicate(name: "d", terms: @[far]))).terms[0] == far
    for bad in [
      "d(2023-02-29T00:00:00Z)", "d(1969-12-31T23:59:59Z)", "d(2020-13-01T00:00:00Z)",
      "d(2020-01-01T24:00:00Z)", "d(2020-01-01 00:00:00Z)",
    ]:
      expect ParseError:
        discard parseFact(bad)

suite "parser refusals":
  test "what cannot be evaluated is refused at parse time":
    for bad in [
      "h($x) <- f($y)", # head variable unbound
      "check if f($x), $y > 1", # expression variable unbound
      "f($x)", # variable in a fact
      "check if {1, \"a\"}.contains(1)", # mixed set
      "check if {{1}}.contains(1)", # set in a set
      "check if 9223372036854775808 > 0", # integer out of range
      "check if 1 < 2 < 3", # comparisons do not associate
    ]:
      checkpoint bad
      expect ParseError:
        if bad.startsWith("check"):
          discard parseCheck(bad)
        elif "<-" in bad:
          discard parseRule(bad)
        else:
          discard parseFact(bad)

  test "nesting is bounded":
    expect ParseError:
      discard parseExpression(repeat("(", 200) & "1" & repeat(")", 200))

  test "a block cannot hold a policy":
    expect ParseError:
      discard parseBlockSource("allow if true;")

suite "precedence":
  test "expressions without Parens operations print with the parentheses they need":
    proc v(i: int64): Op =
      Op(kind: okValue, value: intTerm(i))

    proc b(o: BinaryOp): Op =
      Op(kind: okBinary, binary: o)

    let cases = [
      (@[v(1), v(2), b(boAdd), v(3), b(boMul)], "(1 + 2) * 3"),
      (@[v(1), v(2), v(3), b(boSub), b(boSub)], "1 - (2 - 3)"),
      (@[v(1), v(2), b(boSub), v(3), b(boSub)], "1 - 2 - 3"),
      (@[v(1), v(2), b(boLessThan), v(3), b(boLessThan)], "(1 < 2) < 3"),
    ]
    for (ops, text) in cases:
      check printExpression(ops) == text

  test "random expressions round-trip through text":
    var rng = initRand(1204)
    const intOps = [boAdd, boSub, boMul, boDiv, boBitwiseAnd, boBitwiseOr, boBitwiseXor]
    const cmpOps = [
      boLessThan, boGreaterThan, boLessOrEqual, boGreaterOrEqual, boEqual, boNotEqual,
      boHeterogeneousEqual, boHeterogeneousNotEqual,
    ]

    proc genInt(depth: int): seq[Op] =
      if depth <= 0 or rng.rand(3) == 0:
        return @[Op(kind: okValue, value: intTerm(int64(rng.rand(20) - 10)))]
      result = genInt(depth - 1) & genInt(depth - 1)
      result.add Op(kind: okBinary, binary: intOps[rng.rand(intOps.high)])

    proc genBool(depth: int): seq[Op] =
      if depth <= 0:
        return @[Op(kind: okValue, value: boolTerm(rng.rand(1) == 1))]
      case rng.rand(4)
      of 0:
        result = @[Op(kind: okValue, value: boolTerm(rng.rand(1) == 1))]
      of 1:
        result = genInt(depth) & genInt(depth)
        result.add Op(kind: okBinary, binary: cmpOps[rng.rand(cmpOps.high)])
      of 2:
        result = genBool(depth - 1)
        result.add Op(kind: okUnary, unary: uoNegate)
      else:
        if depth <= 0:
          return @[Op(kind: okValue, value: boolTerm(true))]
        let lazy = rng.rand(1) == 1
        result = genBool(depth - 1)
        if lazy:
          result.add Op(kind: okClosure, body: genBool(depth - 1))
          result.add Op(
            kind: okBinary, binary: if rng.rand(1) == 1: boLazyAnd else: boLazyOr
          )
        else:
          result.add genBool(depth - 1)
          result.add Op(kind: okBinary, binary: if rng.rand(1) == 1: boAnd else: boOr)

    var compared = 0
    for iteration in 0 ..< 3000:
      let ops = genBool(4)
      let text = printExpression(ops)
      let reparsed = parseExpression(text)
      check printExpression(reparsed) == text
      let a = evalOps(ops)
      let b = evalOps(reparsed)
      # The eager `And`/`Or` print as `&&`/`||` and reparse as the lazy
      # operators, which do not evaluate a right operand they do not need:
      # an error there is the one difference allowed.
      let eager = block:
        var found = false
        proc scan(xs: seq[Op]) =
          for x in xs:
            if x.kind == okBinary and x.binary in {boAnd, boOr}:
              found = true
            if x.kind == okClosure:
              scan(x.body)

        scan(ops)
        found
      if a[0] and b[0]:
        if a[1] != b[1]:
          checkpoint "iteration " & $iteration & ": " & text
          fail()
        inc compared
      elif not a[0] and not b[0]:
        if a[2] != b[2] and not eager:
          checkpoint "iteration " & $iteration & ": " & text
          fail()
        inc compared
      elif not eager:
        checkpoint "iteration " & $iteration & ": " & text
        fail()
    check compared > 2500

suite "parser robustness":
  test "random text raises only ParseError":
    # Text drawn from the grammar's own characters and keywords, so that
    # most inputs get past the first token. Anything but a ParseError (an
    # overflow, an index error) fails the run.
    var rng = initRand(99)
    const pieces = [
      "check if ", "reject if ", "allow if ", "deny if ", "trusting ", "<-", "(", ")",
      "[", "]", "{", "}", ",", ";", ":", "$x", "$y", "f", "g", "1", "-",
      "9999999999999", "2020-01-01T00:00:00Z", "99999999999999-12-31T23:59:59Z", "hex:",
      "00", "\"", "\\", "true", "null", ".length()", ".contains(", ".any($p -> ", "&&",
      "||", "!", "===", "<", "+", "*", "/", " ", "\n", "//", "/*", "*/", "ed25519/",
      "previous",
    ]
    var accepted = 0
    for iteration in 0 ..< 20000:
      var text = ""
      for _ in 0 .. rng.rand(30):
        text.add pieces[rng.rand(pieces.high)]
      try:
        discard parseAuthorizerSource(text)
        inc accepted
      except ParseError:
        discard
      try:
        discard parseBlockSource(text)
      except ParseError:
        discard
    checkpoint "accepted " & $accepted
