## The authorizer: it loads a verified token's blocks and its own facts,
## rules, checks and policies into one world, saturates it, runs every check
## and then the policies, and returns the decision with its reasons
## (Biscuit specification, "Authorizer", "Scopes", "Checks", "Allow/deny
## policies").
##
## Scopes: a block's facts have that block as origin, the authorizer's have
## the authorizer. A rule or check sees only facts whose every origin it
## trusts: by default its own block, the authority block and the
## authorizer; a `trusting` annotation replaces that default
## (`datalog.trustedOrigins`).
##
## Order, as the reference implementation and the upstream samples have it:
## the authorizer's checks, then the authority block's checks, then the
## policies (the first that matches decides), then the checks of the other
## blocks in order. Every failed check is reported, in that order.
##
## The result says why, so a caller or a test can tell a refusal by a check
## from one by a run limit or an expression error: `kind` is one of
## `akAllowed`, `akUnauthorized` (a deny policy matched, or a check failed),
## `akNoMatchingPolicy`, `akInvalidBlockRule`, `akExecutionError` and
## `akRunLimit`.

import std/[monotimes, options]
import ./crypto
import ./datalog
import ./parser
import ./printer
import ./token

type
  Authorizer* = object ## An authorizer's own Datalog and the limits it runs under.
    facts*: seq[Predicate]
    rules*: seq[Rule]
    checks*: seq[Check]
    policies*: seq[Policy]
    scopes*: seq[Scope] ## a `trusting` default for the authorizer's rules and checks
    limits*: RunLimits
    externs*: ExternFuncs ## the functions `.extern::name()` may call

  FailedCheckOrigin* = enum
    fcAuthorizer
    fcBlock

  FailedCheck* = object
    origin*: FailedCheckOrigin
    blockId*: int ## for `fcBlock`
    checkId*: int ## the check's index in its block or in the authorizer
    rule*: string ## the check, printed

  AuthorizationKind* = enum
    akAllowed ## an allow policy matched and every check passed
    akUnauthorized ## a policy matched, and a check failed or the policy denies
    akNoMatchingPolicy ## no policy matched
    akInvalidBlockRule ## a block holds a rule whose head variables are unbound
    akExecutionError ## an expression could not be evaluated
    akRunLimit ## a run limit stopped the evaluation

  WorldFact* = object
    origin*: Origin
    fact*: Predicate

  AuthorizationResult* = object
    kind*: AuthorizationKind
    policyKind*: PolicyKind ## the matched policy, when one matched
    policyIndex*: int ## -1 when none matched
    failedChecks*: seq[FailedCheck]
    invalidRuleBlock*: int ## for `akInvalidBlockRule`
    invalidRule*: string ## for `akInvalidBlockRule`, the rule printed
    executionError*: ExecutionErrorKind ## for `akExecutionError`
    runLimit*: RunLimitKind ## for `akRunLimit`
    message*: string ## a human-readable account of the refusal
    facts*: seq[WorldFact] ## the world after evaluation, for inspection

func allowed*(r: AuthorizationResult): bool =
  r.kind == akAllowed

proc newAuthorizer*(
    source = "", limits = defaultRunLimits()
): Authorizer {.raises: [ParseError].} =
  ## An authorizer holding the facts, rules, checks and policies of `source`.
  let e = parseAuthorizerSource(source)
  Authorizer(
    facts: e.facts,
    rules: e.rules,
    checks: e.checks,
    policies: e.policies,
    limits: limits,
  )

proc addSource*(a: var Authorizer, source: string) {.raises: [ParseError].} =
  let e = parseAuthorizerSource(source)
  a.facts.add e.facts
  a.rules.add e.rules
  a.checks.add e.checks
  a.policies.add e.policies

proc addFact*(a: var Authorizer, fact: Predicate) {.raises: [ValueError].} =
  for t in fact.terms:
    if not t.isGround:
      raise newException(ValueError, "a fact cannot contain variables")
  a.facts.add fact

proc addRule*(a: var Authorizer, rule: Rule) {.raises: [ValueError].} =
  if not ruleVariablesBound(rule):
    raise
      newException(ValueError, "the rule's head uses a variable its body does not bind")
  a.rules.add rule

proc addCheck*(a: var Authorizer, check: Check) =
  a.checks.add check

proc addPolicy*(a: var Authorizer, policy: Policy) =
  a.policies.add policy

proc source*(a: Authorizer): string {.raises: [PrintError].} =
  ## The authorizer's Datalog as text.
  printAuthorizer(a.facts, a.rules, a.checks, a.policies)

type Loaded = object
  world: World
  keys: seq[(PublicKey, int)]
  authorizerTrusted: TrustedOrigins

proc printOr(r: Rule): string =
  try:
    printRule(r)
  except PrintError:
    "<a rule that cannot be printed>"

proc printOr(c: Check): string =
  try:
    printCheck(c)
  except PrintError:
    "<a check that cannot be printed>"

proc snapshot(w: World): seq[WorldFact] =
  for (origin, fact) in w.allFacts:
    result.add WorldFact(origin: origin, fact: fact)

proc runQueries(
    l: Loaded,
    check: Check,
    trustedDefault: TrustedOrigins,
    blockId: int,
    ctx: EvalContext,
): bool =
  ## Whether `check` passes.
  var matched = false
  for q in check.queries:
    let trusted = trustedOrigins(q.scopes, trustedDefault, blockId, l.keys)
    let r =
      case check.kind
      of ckOne, ckReject:
        l.world.queryMatch(q, trusted, ctx)
      of ckAll:
        l.world.queryMatchAll(q, trusted, ctx)
    ctx.checkDeadline()
    if r:
      matched = true
      break
  matched != (check.kind == ckReject)

proc authorize*(a: Authorizer, t: Biscuit): AuthorizationResult =
  ## Authorizes a request described by `a`'s facts with the verified token
  ## `t`. Never raises: every refusal is a result whose `kind` says why.
  result.policyIndex = -1
  var l: Loaded
  for i in 1 ..< t.blockCount:
    let k = t.externalKey(i)
    if k.isSome:
      l.keys.add (k.get, i)

  # The token's blocks.
  for i, b in t.blocks:
    let blockTrusted = trustedOrigins(b.scopes, defaultTrustedOrigins(), i, l.keys)
    for f in b.facts:
      discard l.world.addFact(@[i], f)
    for r in b.rules:
      if not ruleVariablesBound(r):
        result.kind = akInvalidBlockRule
        result.invalidRuleBlock = i
        result.invalidRule = printOr(r)
        result.message = "invalid rule in block " & $i & ": " & result.invalidRule
        return
      l.world.rules.add WorldRule(
        rule: r, blockId: i, trusted: trustedOrigins(r.scopes, blockTrusted, i, l.keys)
      )

  # The authorizer's own.
  l.authorizerTrusted =
    trustedOrigins(a.scopes, defaultTrustedOrigins(), AuthorizerBlockId, l.keys)
  for f in a.facts:
    discard l.world.addFact(@[AuthorizerBlockId], f)
  for r in a.rules:
    if not ruleVariablesBound(r):
      result.kind = akInvalidBlockRule
      result.invalidRuleBlock = AuthorizerBlockId
      result.invalidRule = printOr(r)
      result.message = "invalid rule in the authorizer: " & result.invalidRule
      return
    l.world.rules.add WorldRule(
      rule: r,
      blockId: AuthorizerBlockId,
      trusted: trustedOrigins(r.scopes, l.authorizerTrusted, AuthorizerBlockId, l.keys),
    )

  var externs = a.externs
  let ctx =
    EvalContext(externs: addr externs, deadline: getMonoTime() + a.limits.maxTime)
  try:
    l.world.saturate(a.limits, ctx)

    for i, c in a.checks:
      if not l.runQueries(c, l.authorizerTrusted, AuthorizerBlockId, ctx):
        result.failedChecks.add FailedCheck(
          origin: fcAuthorizer, checkId: i, rule: printOr(c)
        )
    if t.blockCount > 0:
      let authorityTrusted =
        trustedOrigins(t.blocks[0].scopes, defaultTrustedOrigins(), 0, l.keys)
      for j, c in t.blocks[0].checks:
        if not l.runQueries(c, authorityTrusted, 0, ctx):
          result.failedChecks.add FailedCheck(
            origin: fcBlock, blockId: 0, checkId: j, rule: printOr(c)
          )
    block policies:
      for i, p in a.policies:
        for q in p.queries:
          let trusted =
            trustedOrigins(q.scopes, l.authorizerTrusted, AuthorizerBlockId, l.keys)
          let matched = l.world.queryMatch(q, trusted, ctx)
          ctx.checkDeadline()
          if matched:
            result.policyKind = p.kind
            result.policyIndex = i
            break policies
    for i in 1 ..< t.blockCount:
      let b = t.blocks[i]
      let blockTrusted = trustedOrigins(b.scopes, defaultTrustedOrigins(), i, l.keys)
      for j, c in b.checks:
        if not l.runQueries(c, blockTrusted, i, ctx):
          result.failedChecks.add FailedCheck(
            origin: fcBlock, blockId: i, checkId: j, rule: printOr(c)
          )
  except ExecutionError as e:
    result.kind = akExecutionError
    result.executionError = e.kind
    result.message = "expression error: " & e.msg
    result.facts = snapshot(l.world)
    return
  except RunLimitError as e:
    result.kind = akRunLimit
    result.runLimit = e.limit
    result.message = e.msg
    result.facts = snapshot(l.world)
    return

  result.facts = snapshot(l.world)
  if result.policyIndex < 0:
    result.kind = akNoMatchingPolicy
    result.message = "no policy matched"
  elif result.failedChecks.len > 0 or result.policyKind == pkDeny:
    result.kind = akUnauthorized
    result.message =
      if result.failedChecks.len > 0:
        $result.failedChecks.len & " check(s) failed"
      else:
        "deny policy " & $result.policyIndex & " matched"
  else:
    result.kind = akAllowed
