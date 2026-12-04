## Biscuit tokens: verifying a token's signature chain, minting an authority
## block, appending blocks (attenuation), third-party blocks, sealing, and
## revocation identifiers (Biscuit specification, "Cryptography",
## "Signature (appending)", "Optional external signature", "Signature
## (sealing)", "Appending a third-party block", "Revocation identifiers").
##
## Verification order follows the specification: the protobuf envelope is
## decoded, every signature is checked, and only then is any block's Datalog
## decoded.
##
## Signature payload versions. The specification lets a block be signed
## over payload version 0 or 1 and requires 1 for a block with an external
## signature. A token is refused when:
##
## - a block declares a version other than 0 or 1;
## - a block with an external signature is not version 1;
## - a block of Datalog version 3.3 is not version 1 (the version-1 payload
##   binds a block to its predecessor's signature, and every implementation
##   that writes v3.3 blocks writes them so);
## - a block is version 0 after an earlier block was version 1 (a token is
##   never downgraded by an honest appender).
##
## When this module signs, it chooses the version as the reference
## implementation does: 1 for a third-party block, a v3.3 block, or a key
## other than Ed25519 on either side; otherwise the highest version an
## earlier block used.

import std/options
import ./crypto
import ./datalog
import ./format
import ./printer

type
  Biscuit* = object
    ## A token whose signatures have been checked (`fromBytes`), or that
    ## this process built (`mint`, `append`, `seal`).
    container*: SerializedBiscuit
    blocks*: seq[Block] ## the Datalog of each block; 0 is the authority block
    blockSymbols*: seq[seq[string]] ## each block's own `symbols` field
    blockPublicKeys*: seq[seq[PublicKey]] ## each block's own `publicKeys` field
    symbols: SymbolTable ## the first-party symbols and keys, for appending

  RootKeyProvider* =
    proc(rootKeyId: Option[uint32]): PublicKey {.closure, raises: [CatchableError].}
    ## Chooses the root public key from the token's `rootKeyId` hint. It
    ## raises a `CatchableError` for an id it does not know.

func blockCount*(t: Biscuit): int =
  t.blocks.len

func isSealed*(t: Biscuit): bool =
  t.container.proofKind == proofSeal

func signedBlock*(t: Biscuit, i: int): SignedBlock =
  if i == 0:
    t.container.authority
  else:
    t.container.blocks[i - 1]

func externalKey*(t: Biscuit, i: int): Option[PublicKey] =
  ## The key of block `i`'s external signature, if it has one.
  let ext = t.signedBlock(i).externalSignature
  if ext.isSome:
    some(ext.get.publicKey)
  else:
    none(PublicKey)

func revocationIds*(t: Biscuit): seq[string] =
  ## One identifier per block: its signature (specification, "Revocation
  ## identifiers"). A verifier refuses a token any of whose identifiers it
  ## has revoked; revoking one block's identifier revokes every token
  ## derived from it.
  for i in 0 ..< t.blockCount:
    result.add t.signedBlock(i).signature

proc printBlockSource*(t: Biscuit, i: int): string {.raises: [PrintError].} =
  printBlock(t.blocks[i])

# ---------------------------------------------------------------------------
# Verifying
# ---------------------------------------------------------------------------

proc checkSignatureEncoding(
    key: PublicKey, sig: string, blockIndex: int
) {.raises: [FormatError].} =
  ## An Ed25519 signature is 64 bytes; an ECDSA one a DER sequence, at most
  ## 72 bytes for secp256r1.
  case key.algorithm
  of algEd25519:
    if sig.len != 64:
      formatError(
        feSignatureDeserialization,
        "an Ed25519 signature is 64 bytes, not " & $sig.len,
        blockIndex,
      )
  of algSecp256r1:
    if sig.len < 8 or sig.len > 72 or sig[0] != '\x30':
      formatError(feSignatureDeserialization, "not a DER ECDSA signature", blockIndex)

proc verifyWith(
    key: PublicKey, payload, sig: string, blockIndex: int, what: string
) {.raises: [FormatError].} =
  checkSignatureEncoding(key, sig, blockIndex)
  var ok = false
  try:
    ok = verify(key, payload, sig)
  except CryptoError as e:
    formatError(
      feInvalidSignature, "could not check the signature: " & e.msg, blockIndex
    )
  if not ok:
    formatError(feInvalidSignature, what & " does not verify", blockIndex)

proc verifySignatures*(
    c: SerializedBiscuit, root: PublicKey
) {.raises: [FormatError].} =
  ## Checks every block signature from `root` onwards, every external
  ## signature, the signature payload versions, and the proof.
  var current = root
  var previousSignature = none(string)
  var highestVersion = 0'u32
  for i in 0 .. c.blocks.len:
    let b =
      if i == 0:
        c.authority
      else:
        c.blocks[i - 1]
    if b.version > 1:
      formatError(feSignatureVersion, "unsupported signature version " & $b.version, i)
    if b.version < highestVersion:
      formatError(
        feSignatureVersion,
        "signature version " & $b.version & " after a block signed with version " &
          $highestVersion,
        i,
      )
    highestVersion = max(highestVersion, b.version)
    let ext =
      if b.externalSignature.isSome:
        some(b.externalSignature.get.signature)
      else:
        none(string)
    if ext.isSome and b.version != 1:
      formatError(
        feSignatureVersion, "a third-party block must be signed with version 1", i
      )
    let payload =
      if b.version == 0:
        blockPayloadV0(b.data, b.nextKey, ext.get(""))
      else:
        blockPayloadV1(b.data, b.nextKey, previousSignature, ext)
    verifyWith(current, payload, b.signature, i, "the block signature")
    if b.externalSignature.isSome:
      let es = b.externalSignature.get
      verifyWith(
        es.publicKey,
        externalPayloadV1(b.data, previousSignature.get("")),
        es.signature,
        i,
        "the external signature",
      )
    current = b.nextKey
    previousSignature = some(b.signature)
  let last =
    if c.blocks.len == 0:
      c.authority
    else:
      c.blocks[^1]
  case c.proofKind
  of proofSecret:
    var matches = false
    try:
      matches =
        publicKey(parsePrivateKey(last.nextKey.algorithm, c.proof)) == last.nextKey
    except InvalidKeyError, CryptoError:
      matches = false
    if not matches:
      formatError(
        feInvalidSignature,
        "the token's secret key does not match its last block's next key", c.blocks.len,
      )
  of proofSeal:
    verifyWith(last.nextKey, sealPayload(last), c.proof, c.blocks.len, "the seal")

proc decodeBlocks(t: var Biscuit) {.raises: [FormatError].} =
  t.symbols = SymbolTable()
  t.blocks = @[]
  t.blockSymbols = @[]
  t.blockPublicKeys = @[]
  for i in 0 .. t.container.blocks.len:
    let sb = t.signedBlock(i)
    let thirdParty = sb.externalSignature.isSome
    let d = decodeBlock(sb.data, t.symbols, thirdParty, i)
    if d.datalog.version >= DatalogV3_3 and sb.version != 1:
      formatError(
        feSignatureVersion, "a Datalog v3.3 block must be signed with version 1", i
      )
    t.blocks.add d.datalog
    t.blockSymbols.add d.symbols
    t.blockPublicKeys.add d.publicKeys

proc fromBytes*(data: string, root: PublicKey): Biscuit {.raises: [FormatError].} =
  ## Decodes a token, checks its signatures from `root`, then decodes its
  ## blocks.
  result.container = decodeBiscuit(data)
  verifySignatures(result.container, root)
  result.decodeBlocks()

proc fromBytes*(
    data: string, rootKeys: RootKeyProvider
): Biscuit {.raises: [FormatError].} =
  ## As above, with the root key chosen from the token's `rootKeyId`.
  result.container = decodeBiscuit(data)
  var root: PublicKey
  try:
    root = rootKeys(result.container.rootKeyId)
  except CatchableError as e:
    formatError(feInvalidKey, "no root key for this token: " & e.msg)
  verifySignatures(result.container, root)
  result.decodeBlocks()

proc toBytes*(t: Biscuit): string =
  encodeBiscuit(t.container)

# ---------------------------------------------------------------------------
# Building
# ---------------------------------------------------------------------------

func signatureVersion(
    signer, next: Algorithm,
    external: bool,
    datalogVersion: uint32,
    previous: seq[uint32],
): uint32 =
  if external or datalogVersion >= DatalogV3_3:
    return 1
  if signer != algEd25519 or next != algEd25519:
    return 1
  for v in previous:
    result = max(result, v)

proc prepareBlock(b: Block, thirdParty: bool): Block {.raises: [FormatError].} =
  ## The block with the lowest version that has every construct it uses
  ## (at least the version it declares, and 3.2 for a third-party block),
  ## after the checks the authorizer would make on it.
  result = b
  var v = max(b.version, max(requiredVersion(b), MinDatalogVersion))
  if thirdParty:
    v = max(v, DatalogV3_2)
  if v > MaxDatalogVersion:
    formatError(feVersion, "unsupported Datalog version " & $v)
  result.version = v
  for r in b.rules:
    if not ruleVariablesBound(r):
      formatError(
        feInvalidContent,
        "rule head contains variables that are not used in predicates of the rule's body",
      )

proc serializeBlock(
    b: Block, base: SymbolTable, thirdParty: bool
): (string, DecodedBlock) {.raises: [FormatError].} =
  ## Encodes `b` against `base` and decodes the result as a verifier will, so
  ## that a token this module builds is one it accepts.
  var it = initInterner(base)
  let data = encodeBlock(b, it)
  var table = base
  let decoded = decodeBlock(data, table, thirdParty, -1)
  (data, decoded)

proc signOrFail(k: PrivateKey, payload: string): string {.raises: [FormatError].} =
  try:
    sign(k, payload)
  except CryptoError as e:
    formatError(feInvalidKey, "signing failed: " & e.msg)
  except InvalidKeyError as e:
    formatError(feInvalidKey, "signing failed: " & e.msg)

proc newKeyPair(alg: Algorithm): (PrivateKey, PublicKey) {.raises: [FormatError].} =
  try:
    let k = generatePrivateKey(alg)
    (k, publicKey(k))
  except CryptoError as e:
    formatError(feInvalidKey, "key generation failed: " & e.msg)
  except InvalidKeyError as e:
    formatError(feInvalidKey, "key generation failed: " & e.msg)

proc mint*(
    root: PrivateKey,
    authority: Block,
    rootKeyId = none(uint32),
    nextAlgorithm = algEd25519,
): Biscuit {.raises: [FormatError].} =
  ## A new token whose authority block is `authority`, signed by `root`.
  let b = prepareBlock(authority, thirdParty = false)
  let (data, decoded) = serializeBlock(b, SymbolTable(), thirdParty = false)
  let (nextSecret, nextPublic) = newKeyPair(nextAlgorithm)
  let version = signatureVersion(root.algorithm, nextAlgorithm, false, b.version, @[])
  let payload =
    if version == 0:
      blockPayloadV0(data, nextPublic, "")
    else:
      blockPayloadV1(data, nextPublic, none(string), none(string))
  result.container = SerializedBiscuit(
    rootKeyId: rootKeyId,
    authority: SignedBlock(
      data: data,
      nextKey: nextPublic,
      signature: signOrFail(root, payload),
      version: version,
    ),
    proofKind: proofSecret,
    proof: nextSecret.secretBytes,
  )
  result.decodeBlocks()
  discard decoded

proc currentSecret(t: Biscuit): PrivateKey {.raises: [FormatError].} =
  if t.isSealed:
    formatError(feSealed, "the token is sealed")
  let last = t.signedBlock(t.blockCount - 1)
  try:
    parsePrivateKey(last.nextKey.algorithm, t.container.proof)
  except CatchableError as e:
    formatError(feInvalidKey, "invalid secret key: " & e.msg)

func signatureVersions(t: Biscuit): seq[uint32] =
  for i in 0 ..< t.blockCount:
    result.add t.signedBlock(i).version

proc appendSigned(
    t: Biscuit,
    data: string,
    datalogVersion: uint32,
    external: Option[ExternalSignature],
    nextAlgorithm: Algorithm,
): Biscuit {.raises: [FormatError].} =
  let secret = t.currentSecret()
  let (nextSecret, nextPublic) = newKeyPair(nextAlgorithm)
  let version = signatureVersion(
    secret.algorithm, nextAlgorithm, external.isSome, datalogVersion,
    t.signatureVersions,
  )
  let previous = t.signedBlock(t.blockCount - 1).signature
  let extSig =
    if external.isSome:
      some(external.get.signature)
    else:
      none(string)
  let payload =
    if version == 0:
      blockPayloadV0(data, nextPublic, extSig.get(""))
    else:
      blockPayloadV1(data, nextPublic, some(previous), extSig)
  result = t
  result.container.blocks.add SignedBlock(
    data: data,
    nextKey: nextPublic,
    signature: signOrFail(secret, payload),
    externalSignature: external,
    version: version,
  )
  result.container.proof = nextSecret.secretBytes
  result.decodeBlocks()

proc append*(
    t: Biscuit, b: Block, nextAlgorithm = algEd25519
): Biscuit {.raises: [FormatError].} =
  ## Attenuates `t`: a new token with `b` appended, signed by the token's
  ## secret key. The new block's checks restrict the token; its facts and
  ## rules are visible only to itself unless a rule trusts it.
  let prepared = prepareBlock(b, thirdParty = false)
  let (data, _) = serializeBlock(prepared, t.symbols, thirdParty = false)
  t.appendSigned(data, prepared.version, none(ExternalSignature), nextAlgorithm)

proc seal*(t: Biscuit): Biscuit {.raises: [FormatError].} =
  ## A token that cannot be attenuated further: the secret key is replaced
  ## by a signature of the last block made with it.
  let secret = t.currentSecret()
  result = t
  result.container.proofKind = proofSeal
  result.container.proof =
    signOrFail(secret, sealPayload(t.signedBlock(t.blockCount - 1)))

proc thirdPartyRequest*(t: Biscuit): ThirdPartyBlockRequest =
  ## What to send a third party asked to sign a block for this token.
  ThirdPartyBlockRequest(previousSignature: t.signedBlock(t.blockCount - 1).signature)

proc createThirdPartyBlock*(
    request: ThirdPartyBlockRequest, b: Block, externalKey: PrivateKey
): ThirdPartyBlockContents {.raises: [FormatError].} =
  ## The third party's side: `b` serialized with its own symbol table and
  ## signed with `externalKey` for the token the request came from.
  let prepared = prepareBlock(b, thirdParty = true)
  let (data, _) = serializeBlock(prepared, SymbolTable(), thirdParty = true)
  var pub: PublicKey
  try:
    pub = publicKey(externalKey)
  except CatchableError as e:
    formatError(feInvalidKey, e.msg)
  ThirdPartyBlockContents(
    payload: data,
    externalSignature: ExternalSignature(
      publicKey: pub,
      signature:
        signOrFail(externalKey, externalPayloadV1(data, request.previousSignature)),
    ),
  )

proc appendThirdParty*(
    t: Biscuit, contents: ThirdPartyBlockContents, nextAlgorithm = algEd25519
): Biscuit {.raises: [FormatError].} =
  ## Appends a block a third party signed for this token. Its external
  ## signature must verify against this token's last block.
  let previous = t.signedBlock(t.blockCount - 1).signature
  let es = contents.externalSignature
  verifyWith(
    es.publicKey,
    externalPayloadV1(contents.payload, previous),
    es.signature,
    t.blockCount,
    "the external signature",
  )
  var scratch = SymbolTable()
  let decoded = decodeBlock(contents.payload, scratch, thirdParty = true, t.blockCount)
  t.appendSigned(contents.payload, decoded.datalog.version, some(es), nextAlgorithm)
