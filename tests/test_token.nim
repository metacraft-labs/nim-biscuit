## Tokens: minting, appending to tokens made by another implementation,
## third-party blocks, sealing, revocation identifiers, and the signature
## payload version rules.
##
## No mocks: real keys, the upstream sample tokens, real signatures.

import std/[json, options, os, strutils, unittest]
import biscuit

const samplesDir =
  currentSourcePath().parentDir.parentDir / "upstream/biscuit/samples/v3"

let manifest = parseFile(samplesDir / "samples.json")
let sampleRoot =
  parsePublicKey(algEd25519, parseHexStr(manifest["root_public_key"].getStr))

proc refusal(data: string, root: PublicKey): Option[FormatErrorKind] =
  try:
    discard fromBytes(data, root)
    none(FormatErrorKind)
  except FormatError as e:
    some(e.kind)

proc signAuthority(root: PrivateKey, b: Block, version: uint32): SerializedBiscuit =
  ## An authority block signed with the given payload version, whatever
  ## the rules say: for building tokens the library must refuse.
  var it = initInterner(SymbolTable())
  let data = encodeBlock(b, it)
  let next = generatePrivateKey()
  let payload =
    if version == 0:
      blockPayloadV0(data, next.publicKey, "")
    else:
      blockPayloadV1(data, next.publicKey, none(string), none(string))
  SerializedBiscuit(
    authority: SignedBlock(
      data: data,
      nextKey: next.publicKey,
      signature: root.sign(payload),
      version: version,
    ),
    proofKind: proofSecret,
    proof: next.secretBytes,
  )

suite "tokens from another implementation":
  test "every unsealed valid sample can be attenuated and still verifies":
    var appended = 0
    for tc in manifest["testcases"]:
      let data = readFile(samplesDir / tc["filename"].getStr)
      let t =
        try:
          fromBytes(data, sampleRoot)
        except FormatError:
          continue
      if t.isSealed:
        continue
      let child = t.append(parseBlockSource("check if extra(\"attenuation\");"))
      let again = fromBytes(child.toBytes, sampleRoot)
      check again.blockCount == t.blockCount + 1
      check again.printBlockSource(again.blockCount - 1) ==
        "check if extra(\"attenuation\");\n"
      check again.revocationIds[0 ..< t.blockCount] == t.revocationIds
      inc appended
    check appended > 25

suite "third-party blocks":
  let root = generatePrivateKey()
  let third = generatePrivateKey(algSecp256r1)
  let base = mint(
    root, parseBlockSource("check if approved(true) trusting " & $third.publicKey & ";")
  )

  test "a block signed by a third party for this token is trusted":
    let contents = createThirdPartyBlock(
      base.thirdPartyRequest, parseBlockSource("approved(true);"), third
    )
    # The request and the contents travel as bytes.
    let request =
      decodeThirdPartyBlockRequest(encodeThirdPartyBlockRequest(base.thirdPartyRequest))
    check request.previousSignature == base.signedBlock(0).signature
    let received =
      decodeThirdPartyBlockContents(encodeThirdPartyBlockContents(contents))
    let t = fromBytes(base.appendThirdParty(received).toBytes, root.publicKey)
    check t.externalKey(1) == some(third.publicKey)
    check t.blocks[1].version >= DatalogV3_2
    check t.signedBlock(1).version == 1
    check newAuthorizer("allow if true;").authorize(t).kind == akAllowed

  test "a third-party block made for another token is refused":
    let other = mint(root, parseBlockSource("x(1);"))
    let contents = createThirdPartyBlock(
      other.thirdPartyRequest, parseBlockSource("approved(true);"), third
    )
    expect FormatError:
      discard base.appendThirdParty(contents)

  test "a third-party block with the wrong external key is refused":
    let contents = createThirdPartyBlock(
      base.thirdPartyRequest, parseBlockSource("approved(true);"), third
    )
    var forged = contents
    forged.externalSignature.publicKey = generatePrivateKey(algSecp256r1).publicKey
    expect FormatError:
      discard base.appendThirdParty(forged)

  test "a holder cannot claim a third party's key without its signature":
    # The holder has the token's secret, so it can sign any block it likes as
    # the token's next block. What it cannot make is the third party's
    # external signature: `fromBytes` must check it, not only the block
    # signature that covers it.
    proc appendByHand(t: Biscuit, contents: ThirdPartyBlockContents): string =
      ## Appends `contents` the way a holder can without the library's own
      ## check of the external signature, and returns the token's bytes.
      let secret = parsePrivateKey(algEd25519, t.container.proof)
      let next = generatePrivateKey()
      let previous = t.signedBlock(t.blockCount - 1).signature
      let payload = blockPayloadV1(
        contents.payload,
        next.publicKey,
        some(previous),
        some(contents.externalSignature.signature),
      )
      var c = t.container
      c.blocks.add SignedBlock(
        data: contents.payload,
        nextKey: next.publicKey,
        signature: secret.sign(payload),
        externalSignature: some(contents.externalSignature),
        version: 1,
      )
      c.proof = next.secretBytes
      encodeBiscuit(c)

    let block3p = parseBlockSource("approved(true);")
    # Control: built by hand with the third party's real signature, the token
    # verifies and the check trusting that key passes.
    let genuine =
      appendByHand(base, createThirdPartyBlock(base.thirdPartyRequest, block3p, third))
    check newAuthorizer("allow if true;")
      .authorize(fromBytes(genuine, root.publicKey)).kind == akAllowed
    # The holder signs the block with a key of its own and names the third
    # party's key: refused for the external signature.
    var forged = createThirdPartyBlock(
      base.thirdPartyRequest, block3p, generatePrivateKey(algSecp256r1)
    )
    forged.externalSignature.publicKey = third.publicKey
    let forgedBytes = appendByHand(base, forged)
    check refusal(forgedBytes, root.publicKey) == some(feInvalidSignature)

suite "signature payload versions":
  let root = generatePrivateKey()

  test "the version is chosen as the reference implementation chooses it":
    let ed = mint(root, parseBlockSource("a(1);"))
    check ed.signedBlock(0).version == 0
    check ed.append(parseBlockSource("b(1);")).signedBlock(1).version == 0
    check mint(root, parseBlockSource("reject if a(2);")).signedBlock(0).version == 1
    check mint(root, parseBlockSource("a(1);"), nextAlgorithm = algSecp256r1)
      .signedBlock(0).version == 1
    # Once a block used version 1, later blocks do too.
    let up = ed.append(parseBlockSource("reject if b(2);"))
    check up.signedBlock(1).version == 1
    check up.append(parseBlockSource("c(1);")).signedBlock(2).version == 1

  test "a Datalog v3.3 block signed with version 0 is refused":
    let c = signAuthority(root, parseBlockSource("reject if a(1);"), 0)
    check refusal(encodeBiscuit(c), root.publicKey) == some(feSignatureVersion)
    let ok = signAuthority(root, parseBlockSource("reject if a(1);"), 1)
    check refusal(encodeBiscuit(ok), root.publicKey).isNone

  test "an unknown payload version is refused":
    var c = signAuthority(root, parseBlockSource("a(1);"), 1)
    c.authority.version = 2
    check refusal(encodeBiscuit(c), root.publicKey) == some(feSignatureVersion)

  test "a downgrade from version 1 to 0 is refused":
    let t = mint(root, parseBlockSource("a(1);"), nextAlgorithm = algSecp256r1)
    check t.signedBlock(0).version == 1
    # Append a block signed over a version 0 payload with the right key.
    var c = t.container
    let secret = parsePrivateKey(algSecp256r1, c.proof)
    var it = initInterner(SymbolTable())
    let data = encodeBlock(parseBlockSource("b(1);"), it)
    let next = generatePrivateKey()
    c.blocks.add SignedBlock(
      data: data,
      nextKey: next.publicKey,
      signature: secret.sign(blockPayloadV0(data, next.publicKey, "")),
      version: 0,
    )
    c.proof = next.secretBytes
    check refusal(encodeBiscuit(c), root.publicKey) == some(feSignatureVersion)

  test "a block declaring a version below its content is refused":
    var b = parseBlockSource("check all a($x), $x > 0;")
    b.version = DatalogV3_0
    let c = signAuthority(root, b, 0)
    check refusal(encodeBiscuit(c), root.publicKey) == some(feVersion)

suite "revocation identifiers and root keys":
  let root = generatePrivateKey()

  test "one identifier per block, the block's signature":
    let t = mint(root, parseBlockSource("a(1);")).append(parseBlockSource("b(1);"))
    let ids = t.revocationIds
    check ids.len == 2
    check ids[0] == t.signedBlock(0).signature
    check ids[1] == t.signedBlock(1).signature
    check ids[0] != ids[1]
    # Sealing adds no identifier.
    check t.seal.revocationIds == ids

  test "the root key is chosen by its id":
    let other = generatePrivateKey()
    let t = mint(root, parseBlockSource("a(1);"), rootKeyId = some(7'u32))
    let provider = proc(
        id: Option[uint32]
    ): PublicKey {.closure, raises: [CatchableError].} =
      if id == some(7'u32):
        return root.publicKey
      if id == some(8'u32):
        return other.publicKey
      raise newException(ValueError, "unknown root key id")
    check fromBytes(t.toBytes, provider).blockCount == 1
    var wrongId = t.container
    wrongId.rootKeyId = some(8'u32)
    expect FormatError:
      discard fromBytes(encodeBiscuit(wrongId), provider)
    wrongId.rootKeyId = some(9'u32)
    expect FormatError:
      discard fromBytes(encodeBiscuit(wrongId), provider)

  test "a rule with an unbound head variable is never minted":
    var b = Block(version: 3)
    b.rules.add Rule(
      head: Predicate(name: "h", terms: @[varTerm("x")]),
      body: @[Predicate(name: "f", terms: @[varTerm("y")])],
    )
    expect FormatError:
      discard mint(root, b)

  test "an unsafe rule is reported in the block that holds it (upstream test018)":
    # The upstream sample holds `operation($unbound, "read") <-
    # operation($any1, $any2)` in block 1. Its manifest records block 0,
    # the constant the reference implementation reports for this error; the
    # library reports the real block, and the sample runner maps the index
    # to the manifest's constant only after checking it against this truth.
    let t = fromBytes(
      readFile(samplesDir / "test018_unbound_variables_in_rule.bc"), sampleRoot
    )
    check t.blockCount == 2
    check t.blocks[0].rules.len == 0
    check t.blocks[1].rules.len == 1
    let r = newAuthorizer("").authorize(t)
    check r.kind == akInvalidBlockRule
    check r.invalidRuleBlock == 1
    check r.invalidRule == "operation($unbound, \"read\") <- operation($any1, $any2)"
