## The README's usage example, verbatim, so that it cannot rot.

import std/unittest
import biscuit

test "the README example":
  # The issuer mints a token.
  let root = generatePrivateKey()
  let token = mint(
    root,
    parseBlockSource(
      """
  right("file1", "read");
  right("file1", "write");
  check if resource($r), operation($op), right($r, $op);
"""
    ),
  )

  # Its holder attenuates it, without contacting the issuer.
  let readOnly = token.append(parseBlockSource("""check if operation("read");"""))
  let bytes = readOnly.toBytes

  # A service verifies it with the issuer's public key and authorizes a request.
  let verified = fromBytes(bytes, root.publicKey)
  var authorizer = newAuthorizer(
    """
  resource("file1");
  operation("write");
  allow if true;
"""
  )
  let decision = authorizer.authorize(verified)
  check decision.kind == akUnauthorized # the holder's check refuses a write
  check decision.failedChecks[0].rule == "check if operation(\"read\")"
