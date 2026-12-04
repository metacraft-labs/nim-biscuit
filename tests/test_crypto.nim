## Keys and signatures against published test vectors, and the refusals the
## crypto module adds to libcrypto's: small-order Ed25519 points, ECDSA keys
## off the curve or not in compressed form, signatures that are not DER.
##
## No mocks: every signature is made and checked by the linked libcrypto.

import std/[strutils, unittest]
import biscuit

proc hex(s: string): string =
  parseHexStr(s)

suite "Ed25519":
  test "RFC 8032 section 7.1, test 1":
    let k = parsePrivateKey(
      algEd25519,
      hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"),
    )
    check k.publicKey.bytes.toHex.toLowerAscii ==
      "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    let sig = k.sign("")
    check sig.toHex.toLowerAscii ==
      "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065" &
      "224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    check verify(k.publicKey, "", sig)
    var flipped = sig
    flipped[10] = char(uint8(flipped[10]) xor 1)
    check not verify(k.publicKey, "", flipped)
    check not verify(k.publicKey, "x", sig)

  test "small-order public keys and R values are refused":
    # The identity as public key, R the identity and S zero: the RFC 8032
    # equation [S]B = R + [k]A holds for every message.
    let identity =
      hex("0100000000000000000000000000000000000000000000000000000000000000")
    let forged = identity & repeat('\0', 32)
    let key = PublicKey(algorithm: algEd25519, bytes: identity)
    check not verify(key, "any message", forged)
    expect InvalidKeyError:
      discard parsePublicKey(algEd25519, identity)
    # Each listed encoding, with and without the sign bit.
    for e in [
      "0000000000000000000000000000000000000000000000000000000000000000",
      "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
      "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
      "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
      "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
      "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ]:
      var b = hex(e)
      check hasSmallOrder(b)
      b[31] = char(uint8(b[31]) or 0x80)
      check hasSmallOrder(b)
    # An ordinary key is not.
    check not hasSmallOrder(generatePrivateKey().publicKey.bytes)

  test "keys of the wrong length are refused":
    expect InvalidKeyError:
      discard parsePublicKey(algEd25519, repeat('\x01', 31))
    expect InvalidKeyError:
      discard parsePrivateKey(algEd25519, repeat('\x01', 33))

suite "ECDSA secp256r1":
  # RFC 6979 A.2.5: the P-256 key and the SHA-256 signature of "sample".
  let rfcKey = parsePrivateKey(
    algSecp256r1,
    hex("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721"),
  )

  test "RFC 6979 A.2.5: public key and deterministic signature":
    check rfcKey.publicKey.bytes.toHex ==
      "0360FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6"
    let sig = rfcKey.sign("sample")
    let r = "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716"
    let s = "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8"
    check sig.toHex == "3046022100" & r & "022100" & s
    check rfcKey.sign("sample") == sig
    check verify(rfcKey.publicKey, "sample", sig)
    check not verify(rfcKey.publicKey, "samplf", sig)

  test "a signature that is not exactly DER is refused":
    let sig = rfcKey.sign("sample")
    check not verify(rfcKey.publicKey, "sample", sig & "\0")
    # The same values with a non-minimal length encoding.
    let longForm = "\x30\x81" & sig[1 .. ^1]
    check not verify(rfcKey.publicKey, "sample", longForm)

  test "public keys must be compressed points on the curve":
    let pub = rfcKey.publicKey
    check parsePublicKey(algSecp256r1, pub.bytes) == pub
    expect InvalidKeyError:
      discard
        parsePublicKey(algSecp256r1, "\x04" & pub.bytes[1 .. ^1] & repeat('\0', 32))
    expect InvalidKeyError:
      discard parsePublicKey(algSecp256r1, "\x05" & pub.bytes[1 .. ^1])
    # An x coordinate with no point on the curve: about half of all x
    # values; search for one.
    var offCurve = false
    for i in 0 .. 255:
      var b = "\x02" & repeat(char(i), 32)
      try:
        discard parsePublicKey(algSecp256r1, b)
      except InvalidKeyError:
        offCurve = true
        break
    check offCurve

  test "secret keys outside the group order are refused":
    expect InvalidKeyError:
      discard parsePrivateKey(algSecp256r1, repeat('\0', 32))
    expect InvalidKeyError:
      discard parsePrivateKey(algSecp256r1, repeat('\xff', 32))

  test "generated keys round-trip":
    let k = generatePrivateKey(algSecp256r1)
    let again = parsePrivateKey(algSecp256r1, k.secretBytes)
    check again.publicKey == k.publicKey
    check verify(k.publicKey, "m", again.sign("m"))
