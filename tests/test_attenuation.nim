## Attenuation: a restricting block holds, and cannot be removed or replaced.
##
## No mocks: real keys from libcrypto, real tokens serialized and decoded,
## real authorization. The attacks are the ones a token holder can mount
## with what a token gives them: the bytes, and the secret key of the last
## block.

import std/[options, unittest]
import biscuit

const parentSource = """
right("file1", "read");
right("file1", "write");
right("file2", "read");
check if resource($r), operation($op), right($r, $op);
"""

proc request(resource, operation: string): Authorizer =
  newAuthorizer(
    "resource(" & escapeString(resource) & ");\noperation(" & escapeString(operation) &
      ");\nallow if true;\n"
  )

proc reencode(c: SerializedBiscuit): string =
  encodeBiscuit(c)

proc refusedAs(data: string, root: PublicKey): Option[FormatErrorKind] =
  ## The kind of the error `fromBytes` refuses `data` with; none when it
  ## accepts the token.
  try:
    discard fromBytes(data, root)
  except FormatError as e:
    return some(e.kind)
  none(FormatErrorKind)

proc emptyBlockBytes(): string =
  var it = initInterner(SymbolTable())
  encodeBlock(Block(version: 3), it)

for alg in [algEd25519, algSecp256r1]:
  suite "attenuation (" & alg.algorithmName & ")":
    let root = generatePrivateKey(alg)
    let rootPublic = root.publicKey
    let parent = mint(root, parseBlockSource(parentSource), nextAlgorithm = alg)
    let child = parent.append(parseBlockSource("check if operation(\"read\");\n"), alg)
    let childBytes = child.toBytes

    test "test_removed_block_fails_verification":
      # The attenuated token verifies, and authorizes a read.
      let verified = fromBytes(childBytes, rootPublic)
      check verified.blockCount == 2
      check request("file1", "read").authorize(verified).kind == akAllowed

      # Its last block removed: the secret the holder has belongs to the
      # removed block's successor key, so the proof no longer matches.
      var removed = child.container
      removed.blocks.setLen(removed.blocks.len - 1)
      check refusedAs(removed.reencode, rootPublic) == some(feInvalidSignature)

      # Its last block re-signed by another key: the holder replaces the
      # restricting block with one of its own and signs it with a key of
      # its own, keeping the proof that matches the new next key.
      let attacker = generatePrivateKey(alg)
      var resigned = child.container
      let last = resigned.blocks[^1]
      let replacement = emptyBlockBytes()
      let (nextSecret, nextPublic) = block:
        let k = generatePrivateKey(alg)
        (k, k.publicKey)
      let payload =
        if last.version == 0:
          blockPayloadV0(replacement, nextPublic, "")
        else:
          blockPayloadV1(
            replacement, nextPublic, some(resigned.authority.signature), none(string)
          )
      resigned.blocks[^1] = SignedBlock(
        data: replacement,
        nextKey: nextPublic,
        signature: attacker.sign(payload),
        version: last.version,
      )
      resigned.proof = nextSecret.secretBytes
      check refusedAs(resigned.reencode, rootPublic) == some(feInvalidSignature)

      # The same block re-signed by another key without changing it.
      var sameBlock = child.container
      let original = sameBlock.blocks[^1]
      let samePayload =
        if original.version == 0:
          blockPayloadV0(original.data, original.nextKey, "")
        else:
          blockPayloadV1(
            original.data,
            original.nextKey,
            some(sameBlock.authority.signature),
            none(string),
          )
      sameBlock.blocks[^1].signature = attacker.sign(samePayload)
      check refusedAs(sameBlock.reencode, rootPublic) == some(feInvalidSignature)

    test "the unattenuated parent authorizes what the child refuses":
      # Negative control: the parent is valid and allows a write; the child
      # refuses the same request, and for its own check, not for a limit or
      # a signature.
      let p = fromBytes(parent.toBytes, rootPublic)
      let c = fromBytes(childBytes, rootPublic)
      let write = request("file1", "write")
      check write.authorize(p).kind == akAllowed
      let refused = write.authorize(c)
      check refused.kind == akUnauthorized
      check refused.failedChecks.len == 1
      check refused.failedChecks[0].origin == fcBlock
      check refused.failedChecks[0].blockId == 1
      check refused.failedChecks[0].rule == "check if operation(\"read\")"

    test "a sealed child cannot be attenuated or unsealed":
      let sealed = child.seal
      let s = fromBytes(sealed.toBytes, rootPublic)
      check s.isSealed
      check request("file1", "read").authorize(s).kind == akAllowed
      expect FormatError:
        discard s.append(parseBlockSource("check if true;\n"))
      # Replacing the seal with the child's secret does not restore it: the
      # secret is gone from the sealed token, and a forged one fails.
      var forged = sealed.container
      forged.proofKind = proofSecret
      forged.proof = generatePrivateKey(alg).secretBytes
      check refusedAs(forged.reencode, rootPublic) == some(feInvalidSignature)

    test "a token from another root is refused":
      check refusedAs(childBytes, generatePrivateKey(alg).publicKey) ==
        some(feInvalidSignature)
