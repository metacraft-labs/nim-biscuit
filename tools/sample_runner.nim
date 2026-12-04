## Runs every upstream Biscuit sample of format version 3 and compares what
## this library does with what the sample manifest records.
##
## Usage: `sample_runner --samples <dir> [--report <file.json>]`, where
## `<dir>` holds `samples.json` and the `.bc` tokens
## (`upstream/biscuit/samples/v3`).
##
## For each test case it decodes the token with the manifest's root key and
## compares, for each validation the manifest lists:
##
## - the outcome: the token refused with the error class recorded, or the
##   authorization result (the matched policy and every failed check, its
##   block, index and text), or the execution error or run limit;
## - each block's symbols, public keys, external key, version and source as
##   the printer writes it, and that this source parses back to itself;
## - the revocation identifiers;
## - the authorizer code: it parses, and the printer writes it back
##   byte for byte;
## - the world after authorization: every fact with its origin, every rule
##   and check by block, and the policies.
##
## The error messages of the manifest are those of the reference
## implementation and are not compared; the error class is. One field is
## mapped: the reference always reports block 0 in `InvalidBlockRule`, so
## that index is compared as 0, and checked separately against the block
## that holds the rule (`resultJson`, `invalidRuleProblems`).
##
## Vacuity guard: the run fails unless the number of test cases and of
## validations it executed equals the number the manifest lists, and the
## directory holds exactly the tokens the manifest names.
##
## It prints one line per validation and writes a JSON report.

import std/[algorithm, json, options, os, sequtils, strutils, tables]
import biscuit

type ValidationReport = object
  testcase: string
  validation: string
  passed: bool
  problems: seq[string]

proc hexDecode(s: string): string =
  parseHexStr(s)

proc hexEncode(s: string): string =
  s.toHex.toLowerAscii

proc originJson(o: Origin): JsonNode =
  ## The manifest lists the authorizer (`null`) first.
  result = newJArray()
  if AuthorizerBlockId in o:
    result.add newJNull()
  for id in o:
    if id != AuthorizerBlockId:
      result.add %id

proc cmpOriginJson(a, b: JsonNode): int =
  ## The manifest's order: `null` (the authorizer) before any block id.
  for i in 0 ..< min(a.len, b.len):
    let x =
      if a[i].kind == JNull:
        -1
      else:
        a[i].getInt
    let y =
      if b[i].kind == JNull:
        -1
      else:
        b[i].getInt
    if x != y:
      return cmp(x, y)
  cmp(a.len, b.len)

proc expectedOutcome(node: JsonNode): string =
  ## A compact description of the manifest's result.
  $node

proc failedChecksJson(r: AuthorizationResult): JsonNode =
  result = newJArray()
  for c in r.failedChecks:
    case c.origin
    of fcBlock:
      result.add %*{
        "Block": {"block_id": c.blockId, "check_id": c.checkId, "rule": c.rule}
      }
    of fcAuthorizer:
      result.add %*{"Authorizer": {"check_id": c.checkId, "rule": c.rule}}

proc executionName(k: ExecutionErrorKind): string =
  case k
  of eeInvalidType: "InvalidType"
  of eeOverflow: "Overflow"
  of eeDivideByZero: "DivideByZero"
  of eeInvalidStack: "InvalidStack"
  of eeShadowedVariable: "ShadowedVariable"
  of eeUnknownVariable: "UnknownVariable"
  of eeUndefinedExtern: "UndefinedExtern"
  of eeExternEvalError: "ExternEvalError"
  of eeInvalidRegex: "InvalidRegex"
  of eeTooDeep: "TooDeep"

proc runLimitName(k: RunLimitKind): string =
  case k
  of rlTooManyFacts: "TooManyFacts"
  of rlTooManyIterations: "TooManyIterations"
  of rlTimeout: "Timeout"

proc resultJson(r: AuthorizationResult): JsonNode =
  ## The authorization result in the manifest's shape.
  case r.kind
  of akAllowed:
    %*{"Ok": r.policyIndex}
  of akUnauthorized:
    let policy =
      if r.policyKind == pkAllow:
        %*{"Allow": r.policyIndex}
      else:
        %*{"Deny": r.policyIndex}
    %*{
      "Err": {
        "FailedLogic":
          {"Unauthorized": {"policy": policy, "checks": failedChecksJson(r)}}
      }
    }
  of akNoMatchingPolicy:
    %*{"Err": {"FailedLogic": {"NoMatchingPolicy": {"checks": failedChecksJson(r)}}}}
  of akInvalidBlockRule:
    # The manifest records the reference implementation's error, whose block
    # index is the constant 0: biscuit-rust constructs this error in one
    # place, `load_and_translate_block` in
    # biscuit-auth/src/token/builder/authorizer.rs (line 485 at
    # biscuit-auth-6.0.0, line 491 at 7.0.0-alpha.4), as
    # `InvalidBlockRule(0, ...)` although the block's index is in scope there.
    # The library reports the index of the block that holds the rule; the
    # comparison maps it to the reference's constant here, and
    # `invalidRuleProblems` checks the library's index against the block
    # that really holds the rule instead.
    %*{"Err": {"FailedLogic": {"InvalidBlockRule": [0, r.invalidRule]}}}
  of akExecutionError:
    %*{"Err": {"Execution": executionName(r.executionError)}}
  of akRunLimit:
    %*{"Err": {"RunLimit": runLimitName(r.runLimit)}}

proc invalidRuleProblems(t: Biscuit, r: AuthorizationResult): seq[string] =
  ## For an `InvalidBlockRule` result: the library's block index must be the
  ## index of the one block whose rules include the rule it names (found
  ## here by the rule's text, independently of how the authorizer found
  ## it). This is what keeps `resultJson`'s mapping of the index to the
  ## reference's constant from hiding a wrong index.
  if r.kind != akInvalidBlockRule:
    return
  var holders: seq[int]
  for i, b in t.blocks:
    for rule in b.rules:
      var text = ""
      try:
        text = printRule(rule)
      except PrintError:
        discard
      if text == r.invalidRule:
        holders.add i
        break
  if holders.len != 1:
    result.add "the invalid rule " & escapeString(r.invalidRule) & " is in blocks " &
      $holders & ", expected exactly one"
  elif r.invalidRuleBlock != holders[0]:
    result.add "the invalid rule is reported in block " & $r.invalidRuleBlock &
      ", but block " & $holders[0] & " holds it"

proc formatClass(e: ref FormatError): seq[string] =
  ## The manifest's error class path for a format error.
  case e.kind
  of feInvalidSignature:
    @["Format", "Signature", "InvalidSignature"]
  of feSignatureDeserialization:
    @["Format", "BlockSignatureDeserializationError"]
  of feDeserialization:
    @["Format", "DeserializationError"]
  of feBlockDeserialization:
    @["Format", "BlockDeserializationError"]
  of feVersion:
    @["Format", "Version"]
  of feSymbolTableOverlap:
    @["Format", "SymbolTableOverlap"]
  of feUnknownSymbol:
    @["Format", "UnknownSymbol"]
  of fePublicKeyTableOverlap:
    @["Format", "PublicKeyTableOverlap"]
  of feUnknownPublicKey:
    @["Format", "UnknownExternalKey"]
  else:
    @["Format", $e.kind]

proc expectedClass(node: JsonNode): seq[string] =
  ## The path of object keys from the result down to the first non-object,
  ## e.g. `Err/Format/Signature/InvalidSignature`.
  var n = node
  while n.kind == JObject and n.len == 1:
    for k, v in n.pairs:
      result.add k
      n = v

proc ffiSampleExterns(): ExternFuncs =
  ## The external function the upstream generator registers for the sample
  ## `test035_ffi`: it returns a single argument unchanged, and for two
  ## strings "equal strings" or "different strings". The manifest does not
  ## record it; it is the generator's (biscuit-rust,
  ## biscuit-auth/examples/testcases.rs, `fn ffi`).
  result["test"] = proc(left: Term, right: Option[Term]): Term =
    if right.isNone:
      return left
    if left.kind == tkString and right.get.kind == tkString:
      if left.strVal == right.get.strVal:
        return strTerm("equal strings")
      return strTerm("different strings")
    raise newException(ValueError, "unsupported operands")

proc worldJson(t: Biscuit, a: Authorizer, r: AuthorizationResult): JsonNode =
  var groups = initOrderedTable[string, (JsonNode, seq[string])]()
  for wf in r.facts:
    let o = originJson(wf.origin)
    let key = $o
    if key notin groups:
      groups[key] = (o, @[])
    groups[key][1].add printPredicate(wf.fact)
  var facts: seq[JsonNode]
  for (o, fs) in groups.values:
    facts.add %*{"origin": o, "facts": fs.sorted()}
  facts.sort(
    proc(a, b: JsonNode): int =
      result = cmpOriginJson(a["origin"], b["origin"])
      if result == 0:
        result = cmp($a["facts"], $b["facts"])
  )
  var rules = newJArray()
  var checks = newJArray()
  for i, b in t.blocks:
    var rs: seq[string]
    for rule in b.rules:
      rs.add printRule(rule)
    if rs.len > 0:
      rules.add %*{"origin": i, "rules": rs.sorted()}
    var cs: seq[string]
    for c in b.checks:
      cs.add printCheck(c)
    if cs.len > 0:
      checks.add %*{"origin": i, "checks": cs.sorted()}
  var ars: seq[string]
  for rule in a.rules:
    ars.add printRule(rule)
  if ars.len > 0:
    rules.add %*{"origin": newJInt(-1), "rules": ars.sorted()}
  var acs: seq[string]
  for c in a.checks:
    acs.add printCheck(c)
  if acs.len > 0:
    checks.add %*{"origin": newJInt(-1), "checks": acs.sorted()}
  var policies: seq[string]
  for p in a.policies:
    policies.add printPolicy(p)
  %*{"facts": facts, "rules": rules, "checks": checks, "policies": policies}

proc normalizeWorld(expected: JsonNode): JsonNode =
  ## The manifest writes the authorizer's rules and checks with origin
  ## 18446744073709551615 (the reference implementation's `usize::MAX`);
  ## std/json reads that as a big number string, mapped to -1 here.
  result = expected.copy
  for section in ["rules", "checks"]:
    if result.hasKey(section):
      for g in result[section].items:
        let o = g["origin"]
        if o.kind == JString or (o.kind == JInt and o.getBiggestInt < 0) or
            (o.kind == JFloat):
          g["origin"] = newJInt(-1)

proc compareJson(name: string, got, want: JsonNode, problems: var seq[string]) =
  if got != want:
    problems.add name & ": expected " & $want & ", got " & $got

proc runValidation(
    testcase: JsonNode, data: string, root: PublicKey, name: string, v: JsonNode
): ValidationReport =
  result = ValidationReport(testcase: testcase["filename"].getStr, validation: name)
  var problems: seq[string]
  let expected = v["result"]
  var t: Biscuit
  try:
    t = fromBytes(data, root)
  except FormatError as e:
    let got = @["Err"] & formatClass(e)
    let want = expectedClass(expected)
    if got != want:
      problems.add "token refused as " & got.join("/") & " (" & e.msg & "), expected " &
        expectedOutcome(expected)
    result.problems = problems
    result.passed = problems.len == 0
    return
  if expected.hasKey("Err") and expected["Err"].hasKey("Format"):
    problems.add "token accepted, expected " & expectedOutcome(expected)

  # The blocks as the manifest describes them.
  let blocks = testcase["token"]
  if blocks.len != t.blockCount:
    problems.add "the token has " & $t.blockCount & " blocks, the manifest " &
      $blocks.len
  else:
    for i in 0 ..< t.blockCount:
      let mb = blocks[i]
      compareJson(
        "block " & $i & " symbols", %t.blockSymbols[i], mb["symbols"], problems
      )
      compareJson(
        "block " & $i & " public keys",
        %t.blockPublicKeys[i].mapIt($it),
        mb["public_keys"],
        problems,
      )
      let ext = t.externalKey(i)
      compareJson(
        "block " & $i & " external key",
        if ext.isSome:
          %($ext.get)
        else:
          newJNull(),
        mb["external_key"],
        problems,
      )
      compareJson(
        "block " & $i & " version", %int(t.blocks[i].version), mb["version"], problems
      )
      let code = t.printBlockSource(i)
      compareJson("block " & $i & " source", %code, mb["code"], problems)
      try:
        let reparsed = parseBlockSource(code)
        if printBlock(reparsed) != code:
          problems.add "block " & $i & " source does not print back to itself"
      except ParseError as e:
        # The parser refuses an unsafe rule, as the authorizer does; a block
        # holding one must be refused for that reason, and no other.
        var unsafe = false
        for rule in t.blocks[i].rules:
          if not ruleVariablesBound(rule):
            unsafe = true
        if not unsafe or not expected.hasKey("Err") or
            not expected["Err"].hasKey("FailedLogic") or
            not expected["Err"]["FailedLogic"].hasKey("InvalidBlockRule"):
          problems.add "block " & $i & " source does not parse: " & e.msg

  compareJson(
    "revocation ids",
    %t.revocationIds.mapIt(hexEncode(it)),
    v["revocation_ids"],
    problems,
  )

  let code = v["authorizer_code"].getStr
  var a: Authorizer
  try:
    a = newAuthorizer(code)
  except ParseError as e:
    problems.add "authorizer code does not parse: " & e.msg
    result.problems = problems
    result.passed = false
    return
  if a.source != code:
    problems.add "authorizer code prints back as " & escapeString(a.source)
  if testcase["filename"].getStr == "test035_ffi.bc":
    a.externs = ffiSampleExterns()

  let r = a.authorize(t)
  compareJson("result", resultJson(r), expected, problems)
  problems.add invalidRuleProblems(t, r)
  if v.hasKey("world") and v["world"].kind == JObject:
    compareJson("world", worldJson(t, a, r), normalizeWorld(v["world"]), problems)
  result.problems = problems
  result.passed = problems.len == 0

proc main(): int =
  var samplesDir = ""
  var reportPath = ""
  var i = 1
  while i <= paramCount():
    case paramStr(i)
    of "--samples":
      inc i
      samplesDir = paramStr(i)
    of "--report":
      inc i
      reportPath = paramStr(i)
    else:
      stderr.writeLine "usage: sample_runner --samples <dir> [--report <file>]"
      return 2
    inc i
  if samplesDir.len == 0:
    stderr.writeLine "usage: sample_runner --samples <dir> [--report <file>]"
    return 2

  let manifest = parseFile(samplesDir / "samples.json")
  let root = parsePublicKey(algEd25519, hexDecode(manifest["root_public_key"].getStr))
  let cases = manifest["testcases"]
  var expectedValidations = 0
  for tc in cases:
    expectedValidations += tc["validations"].len

  var reports: seq[ValidationReport]
  var executedCases = 0
  for tc in cases:
    let file = samplesDir / tc["filename"].getStr
    let data = readFile(file)
    inc executedCases
    for name, v in tc["validations"].pairs:
      let rep =
        try:
          runValidation(tc, data, root, name, v)
        except CatchableError as e:
          ValidationReport(
            testcase: tc["filename"].getStr,
            validation: name,
            passed: false,
            problems: @["unexpected exception: " & e.msg],
          )
      reports.add rep
      let label = rep.testcase & (if name.len > 0: " [" & name & "]" else: "")
      if rep.passed:
        echo "PASS ", label
      else:
        echo "FAIL ", label
        for p in rep.problems:
          echo "     ", p

  # The vacuity guard.
  var guard: seq[string]
  if cases.len == 0:
    guard.add "the manifest lists no test case"
  for tc in cases:
    # A test case with no validation would count as passed having run
    # nothing; every upstream test case has at least one.
    if tc["validations"].len == 0:
      guard.add tc["filename"].getStr & " lists no validation"
  if executedCases != cases.len:
    guard.add "executed " & $executedCases & " test cases, the manifest lists " &
      $cases.len
  if reports.len != expectedValidations:
    guard.add "executed " & $reports.len & " validations, the manifest lists " &
      $expectedValidations
  var tokens: seq[string]
  for kind, path in walkDir(samplesDir):
    if kind == pcFile and path.endsWith(".bc"):
      tokens.add path.extractFilename
  var named = cases.mapIt(it["filename"].getStr)
  if tokens.sorted() != named.sorted():
    guard.add "the directory's tokens differ from the manifest's"

  let passed = reports.countIt(it.passed)
  let casesPassed = block:
    var n = 0
    for tc in cases:
      let f = tc["filename"].getStr
      if reports.filterIt(it.testcase == f).allIt(it.passed):
        inc n
    n
  echo ""
  echo "samples: ",
    casesPassed, "/", cases.len, " test cases, ", passed, "/", reports.len,
    " validations passed (manifest: ", cases.len, " test cases, ", expectedValidations,
    " validations)"
  for g in guard:
    echo "VACUITY GUARD: ", g

  if reportPath.len > 0:
    var arr = newJArray()
    for r in reports:
      arr.add %*{
        "testcase": r.testcase,
        "validation": r.validation,
        "passed": r.passed,
        "problems": r.problems,
      }
    let report = %*{
      "manifest_testcases": cases.len,
      "manifest_validations": expectedValidations,
      "executed_validations": reports.len,
      "passed_validations": passed,
      "vacuity_guard": guard,
      "results": arr,
    }
    writeFile(reportPath, report.pretty & "\n")

  if guard.len > 0 or passed != reports.len:
    return 1
  0

when isMainModule:
  quit(main())
