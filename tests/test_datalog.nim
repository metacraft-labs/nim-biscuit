## The evaluator: every operation on the operands it is defined for and the
## errors for the others, the evaluation limits (each test names the limit
## that must refuse, and a control shows the same world passes under the
## default limits), check kinds, and scopes.
##
## No mocks. Tokens are minted with real keys; `.extern::` functions are
## ordinary Nim closures, which is what the authorizer calls in production.

import std/[monotimes, options, strutils, tables, times, unittest]
import biscuit

proc eval(text: string, externs: ExternFuncs = initTable[string, ExternFunc]()): Term =
  var ex = externs
  let ctx =
    EvalContext(externs: addr ex, deadline: getMonoTime() + initDuration(seconds = 10))
  evaluate(parseExpression(text), initTable[string, Term](), ctx)

proc errorOf(
    text: string, externs: ExternFuncs = initTable[string, ExternFunc]()
): ExecutionErrorKind =
  try:
    discard eval(text, externs)
  except ExecutionError as e:
    return e.kind
  raise newException(AssertionDefect, "no error from " & text)

suite "expressions":
  test "true for every operation on its defined operands":
    for text in [
      "1 + 2 * 3 - 4 / 2 === 5", "7 / -2 === -3", "-7 / 2 === -3", "6 & 3 === 2",
      "6 | 3 === 7", "6 ^ 3 === 5", "1 < 2", "2 > 1", "1 <= 1", "2 >= 2",
      "2020-01-01T00:00:00Z < 2020-01-01T00:00:01Z", "1 !== 2",
      "\"a\" + \"b\" === \"ab\"", "\"abc\".starts_with(\"ab\")",
      "\"abc\".ends_with(\"bc\")", "\"abc\".contains(\"b\")", "\"abc\".contains(\"\")",
      "\"é\".length() === 2", "hex:0102.length() === 2", "{1, 2}.contains(1)",
      "{1, 2}.contains({2})", "{1, 2}.intersection({2, 3}) === {2}",
      "{1}.union({2}) === {1, 2}", "{1, 2}.length() === 2",
      "[1, \"a\"].contains(\"a\")", "[1, 2, 3].starts_with([1, 2])",
      "[1, 2, 3].ends_with([3])", "[1, 2].get(1) === 2", "[1, 2].get(2) === null",
      "[1, 2].get(-1) === null", "{\"a\": 1}.get(\"a\") === 1",
      "{\"a\": 1}.get(\"b\") === null", "{1: 2}.contains(1)", "!{1: 2}.contains(\"1\")",
      "{\"a\": 1}.length() === 1", "[1, 2].all($x -> $x > 0)",
      "[1, 2].any($x -> $x > 1)", "{1, 2}.all($x -> $x > 0)",
      "{\"a\": 1}.all($kv -> $kv.get(0) == \"a\" && $kv.get(1) == 1)", "1 == 1",
      "1 != \"1\"", "null == null", "null != 1", "[1] == [1]", "{1} != [1]",
      "1.type() == \"integer\"", "\"\".type() == \"string\"",
      "(2020-01-01T00:00:00Z).type() == \"date\"", "hex:00.type() == \"bytes\"",
      "true.type() == \"bool\"", "{1}.type() == \"set\"", "null.type() == \"null\"",
      "[].type() == \"array\"", "{}.type() == \"map\"", "true && true", "false || true",
      "!false", "\"file123.txt\".matches(\"file[0-9]+.txt\")",
      "!\"file1\".matches(\"^file[0-9]+[.]txt$\")", "(1 / 0 === 1).try_or(true)",
      "false && 1 / 0 === 1 || true", "true || \"x\".intersection(\"x\")",
    ]:
      checkpoint text
      check eval(text) == boolTerm(true)

  test "integer overflow is an error, never a wrapped value":
    check errorOf("9223372036854775807 + 1 > 0") == eeOverflow
    check errorOf("-9223372036854775808 - 1 > 0") == eeOverflow
    check errorOf("10000000000 * 10000000000 > 0") == eeOverflow
    check errorOf("-9223372036854775808 * -1 > 0") == eeOverflow
    check errorOf("-9223372036854775808 / -1 > 0") == eeOverflow
    check errorOf("1 / 0 > 0") == eeDivideByZero
    check eval("-9223372036854775807 - 1 === -9223372036854775808") == boolTerm(true)

  test "operations on other operands are type errors":
    for text in [
      "1 === \"1\"", "1 !== true", "1 < \"a\"", "1 + \"a\"", "\"a\" - \"b\"", "!1",
      "1.length() > 0", "{1}.contains(null)", "true & false", "1.starts_with(1)",
      "{1}.intersection([1]) === {1}", "1.get(0) == null", "[1].all($x -> 1)",
      "(true && 1) === 1",
    ]:
      checkpoint text
      check errorOf(text) == eeInvalidType

  test "a pattern that does not compile, or is too complex, is an error":
    check errorOf("\"a\".matches(\"(\")") == eeInvalidRegex
    check errorOf("\"a\".matches(\"(a{100}){100}\")") == eeInvalidRegex
    check eval("\"aaa\".matches(\"a{3}\")") == boolTerm(true)

  test "laziness: the right operand of && and || runs only when needed":
    check eval("false && 1 / 0 === 1") == boolTerm(false)
    check eval("true || 1 / 0 === 1") == boolTerm(true)
    check errorOf("true && 1 / 0 === 1") == eeDivideByZero

  test "try_or catches expression errors of its receiver only":
    check eval("(1 / 0).try_or(7) === 7") == boolTerm(true)
    check errorOf("true.try_or(1 / 0)") == eeDivideByZero

  test "a closure parameter that shadows a variable is refused":
    check errorOf("[1].any($x -> [2].any($x -> $x > 0))") == eeShadowedVariable

  test "external functions":
    var externs = initTable[string, ExternFunc]()
    externs["double"] = proc(left: Term, right: Option[Term]): Term =
      intTerm(left.intVal * 2)
    externs["fails"] = proc(left: Term, right: Option[Term]): Term =
      raise newException(ValueError, "no")
    check eval("2.extern::double() === 4", externs) == boolTerm(true)
    check errorOf("2.extern::missing() === 4", externs) == eeUndefinedExtern
    check errorOf("2.extern::fails(1) === 4", externs) == eeExternEvalError

suite "limits":
  let root = generatePrivateKey()
  let token = mint(root, parseBlockSource("ok(true);"))

  proc authorizeWith(source: string, limits: RunLimits): AuthorizationResult =
    var a = newAuthorizer(source, limits)
    a.authorize(token)

  # 40 facts and a rule joining them pairwise: 1600 new facts in one round.
  var crossSource = ""
  for i in 0 ..< 40:
    crossSource.add "a(" & $i & ");\n"
  crossSource.add "pair($x, $y) <- a($x), a($y);\nallow if true;\n"

  # A chain of 30 edges: its transitive closure grows by one length per
  # round, 30 rounds and 465 facts in all.
  var chainSource = ""
  for i in 0 ..< 30:
    chainSource.add "edge(" & $i & ", " & $(i + 1) & ");\n"
  chainSource.add "path($x, $y) <- edge($x, $y);\n"
  chainSource.add "path($x, $z) <- path($x, $y), edge($y, $z);\nallow if true;\n"

  # The fact and iteration tests isolate one limit each, so they lift the
  # time limit out of the way: with the default 250 ms a loaded test host can
  # hit the timeout first and report rlTimeout (or refuse the control) for a
  # reason unrelated to the limit under test. The "timeout" test below keeps
  # the clock in play.
  proc withoutClock(limits: RunLimits): RunLimits =
    result = limits
    result.maxTime = initDuration(seconds = 60)

  test "too many facts":
    let r = authorizeWith(crossSource, withoutClock(defaultRunLimits()))
    check r.kind == akRunLimit
    check r.runLimit == rlTooManyFacts
    # Control: the same world fits a larger fact limit and is allowed.
    var big = withoutClock(defaultRunLimits())
    big.maxFacts = 5000
    check authorizeWith(crossSource, big).kind == akAllowed

  test "too many iterations":
    var few = withoutClock(defaultRunLimits())
    few.maxIterations = 10
    let r = authorizeWith(chainSource, few)
    check r.kind == akRunLimit
    check r.runLimit == rlTooManyIterations
    # Control: the default 100 rounds are enough.
    check authorizeWith(chainSource, withoutClock(defaultRunLimits())).kind == akAllowed

  test "timeout":
    var none = defaultRunLimits()
    none.maxTime = initDuration()
    let r = authorizeWith("allow if true;", none)
    check r.kind == akRunLimit
    check r.runLimit == rlTimeout
    check authorizeWith("allow if true;", defaultRunLimits()).kind == akAllowed

  test "the fact limit holds inside one join":
    # One rule joining 200 facts three ways finds 8 million combinations in
    # its first round. The fact limit must stop it as soon as the round
    # reaches 1000 new facts, long before the (generous) time limit; were
    # the limit checked only after the join, the round would hold every
    # combination it found in memory until the timeout.
    var src = ""
    for i in 0 ..< 200:
      src.add "f(" & $i & ");\n"
    src.add "r($a, $b, $c) <- f($a), f($b), f($c);\nallow if true;\n"
    var slow = defaultRunLimits()
    slow.maxTime = initDuration(seconds = 2)
    let r = authorizeWith(src, slow)
    check r.kind == akRunLimit
    check r.runLimit == rlTooManyFacts
    # Control: a two-way join of the same facts, 40000 new facts, fits a
    # larger fact limit and is allowed.
    var pairs = ""
    for i in 0 ..< 200:
      pairs.add "f(" & $i & ");\n"
    pairs.add "r($a, $b) <- f($a), f($b);\nallow if true;\n"
    var big = slow
    big.maxFacts = 50_000
    check authorizeWith(pairs, big).kind == akAllowed

  test "the time limit holds inside one expression":
    # 200 concatenations in one expression: the deadline is checked while
    # it runs, not only between rules.
    var text = "\"a\""
    for i in 0 ..< 200:
      text.add " + \"a\""
    text.add " === \"" & "a".repeat(201) & "\""
    let e = parseExpression(text)
    var ex = initTable[string, ExternFunc]()
    let expired = EvalContext(externs: addr ex, deadline: getMonoTime())
    expect RunLimitError:
      discard evaluate(e, initTable[string, Term](), expired)
    # Control: with time left it evaluates to true.
    let open = EvalContext(
      externs: addr ex, deadline: getMonoTime() + initDuration(seconds = 10)
    )
    check evaluate(e, initTable[string, Term](), open) == boolTerm(true)

  test "an expired token is refused by its check, not by a limit":
    let expiring =
      mint(root, parseBlockSource("check if time($t), $t <= 2018-12-20T00:00:00Z;"))
    var a = newAuthorizer("time(2020-12-21T09:23:12Z);\nallow if true;\n")
    let r = a.authorize(expiring)
    check r.kind == akUnauthorized
    check r.failedChecks.len == 1
    check r.failedChecks[0].rule == "check if time($t), $t <= 2018-12-20T00:00:00Z"
    var b = newAuthorizer("time(2018-12-19T00:00:00Z);\nallow if true;\n")
    check b.authorize(expiring).kind == akAllowed

suite "checks, policies and scopes":
  let root = generatePrivateKey()

  test "check all needs a match, and every match":
    let t = mint(root, parseBlockSource("check all op($o), $o.starts_with(\"r\");"))
    check newAuthorizer("op(\"read\");\nallow if true;").authorize(t).kind == akAllowed
    check newAuthorizer("op(\"read\");\nop(\"write\");\nallow if true;")
      .authorize(t).kind == akUnauthorized
    check newAuthorizer("allow if true;").authorize(t).kind == akUnauthorized

  test "reject if with a pattern that does not compile refuses":
    let t = mint(root, parseBlockSource("reject if name($n), $n.matches(\"(\");"))
    let r = newAuthorizer("name(\"x\");\nallow if true;").authorize(t)
    check r.kind == akExecutionError
    check r.executionError == eeInvalidRegex

  test "policies: the first that matches decides; none matching refuses":
    let t = mint(root, parseBlockSource("u(1);"))
    let deny = newAuthorizer("deny if u(1);\nallow if true;").authorize(t)
    check deny.kind == akUnauthorized
    check deny.policyKind == pkDeny and deny.policyIndex == 0
    check newAuthorizer("allow if u(2);").authorize(t).kind == akNoMatchingPolicy

  test "a block's facts are invisible to the authority and the authorizer":
    let t = mint(root, parseBlockSource("right(\"f1\");")).append(
        parseBlockSource("right(\"f2\");")
      )
    var a = newAuthorizer("check if right(\"f2\");\nallow if true;")
    let r = a.authorize(t)
    check r.kind == akUnauthorized
    check r.failedChecks[0].origin == fcAuthorizer
    var trusting =
      newAuthorizer("check if right(\"f2\") trusting previous;\nallow if true;")
    # `previous` is ignored in the authorizer.
    check trusting.authorize(t).kind == akUnauthorized

  test "trusting previous sees earlier blocks, never later ones":
    # Block 1 trusts the blocks before it; block 2's fact must stay invisible
    # to it, or a holder could satisfy an earlier block's check by appending.
    let t = mint(root, parseBlockSource("f(\"b0\");"))
      .append(
        parseBlockSource(
          "check if f(\"b0\") trusting previous;\ncheck if f(\"b2\") trusting previous;"
        )
      )
      .append(parseBlockSource("f(\"b2\");"))
    let r = newAuthorizer("allow if true;").authorize(t)
    check r.kind == akUnauthorized
    check r.failedChecks.len == 1
    check r.failedChecks[0].blockId == 1
    check r.failedChecks[0].rule == "check if f(\"b2\") trusting previous"

  test "trusting a public key sees the blocks it signed":
    let third = generatePrivateKey()
    let base = mint(
      root,
      parseBlockSource("check if group(\"admin\") trusting " & $third.publicKey & ";"),
    )
    let contents = createThirdPartyBlock(
      base.thirdPartyRequest, parseBlockSource("group(\"admin\");"), third
    )
    let t = base.appendThirdParty(contents)
    check newAuthorizer("allow if true;").authorize(t).kind == akAllowed
    # The same fact in a first-party block is not trusted.
    let plain = base.append(parseBlockSource("group(\"admin\");"))
    check newAuthorizer("allow if true;").authorize(plain).kind == akUnauthorized
