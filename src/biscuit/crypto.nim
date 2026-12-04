## Key pairs, signatures and randomness, through OpenSSL's libcrypto.
##
## No cryptographic primitive is implemented here. Ed25519
## ([RFC 8032](https://www.rfc-editor.org/rfc/rfc8032)) and ECDSA over
## secp256r1 with SHA-256 ([SEC 1 v2](https://www.secg.org/sec1-v2.pdf)) are
## libcrypto's: keys through `EVP_PKEY_new_raw_*_key` and the `EC_KEY`
## functions, signatures through `EVP_DigestSign` and `EVP_DigestVerify`
## (https://docs.openssl.org/3.0/man3/EVP_DigestSignInit/), randomness through
## `RAND_bytes`. What this module writes itself is encoding:
##
## - the Biscuit encodings of keys and signatures (Biscuit specification,
##   "Cryptography"): an Ed25519 public key is its 32-byte compressed Edwards
##   Y form and a secret key its 32-byte seed; a secp256r1 public key is its
##   33-byte compressed SEC 1 point (prefix `02` or `03`, nothing else), a
##   secret key its 32-byte big-endian scalar, and a signature the DER
##   `ECDSA-Sig-Value`;
## - the refusal of Ed25519 public keys and signature `R` values of small
##   order (`smallOrderEncodings` below), which RFC 8032 verification does not
##   do on its own and which a verifier of shared keys needs.
##
## ECDSA signatures are deterministic ([RFC 6979](https://www.rfc-editor.org/rfc/rfc6979)),
## as the Biscuit specification recommends, through the `nonce-type`
## parameter of OpenSSL 3.2 and later; signing fails rather than fall back to
## a random nonce on an older libcrypto.
##
## libcrypto is linked, as the standard library's `std/openssl` links it: a
## program that cannot check signatures must not start, rather than start and
## refuse every token for a reason that looks like a forgery.

import std/strutils

{.passL: "-lcrypto".}

type
  EvpPkey = pointer
  EvpMdCtx = pointer
  EvpPkeyCtx = pointer
  EvpMd = pointer
  EcKey = pointer
  EcGroup = pointer
  EcPoint = pointer
  BigNum = pointer

  OsslParam {.bycopy.} = object
    ## `OSSL_PARAM` (https://docs.openssl.org/3.0/man3/OSSL_PARAM/): a
    ## public, stable structure of five members.
    key: cstring
    dataType: cuint
    data: pointer
    dataSize: csize_t
    returnSize: csize_t

const
  EvpPkeyEd25519 = 1087.cint ## NID_ED25519
  NidP256 = 415.cint ## NID_X9_62_prime256v1
  PointConversionCompressed = 2.cint
  OsslParamUnsignedInteger = 2.cuint

proc EVP_PKEY_new_raw_private_key(
  typ: cint, e: pointer, priv: ptr uint8, len: csize_t
): EvpPkey {.importc, cdecl.}

proc EVP_PKEY_new_raw_public_key(
  typ: cint, e: pointer, pub: ptr uint8, len: csize_t
): EvpPkey {.importc, cdecl.}

proc EVP_PKEY_get_raw_public_key(
  pkey: EvpPkey, pub: ptr uint8, len: ptr csize_t
): cint {.importc, cdecl.}

proc EVP_PKEY_new(): EvpPkey {.importc, cdecl.}
proc EVP_PKEY_free(k: EvpPkey) {.importc, cdecl.}
proc EVP_PKEY_set1_EC_KEY(pkey: EvpPkey, key: EcKey): cint {.importc, cdecl.}
proc EVP_MD_CTX_new(): EvpMdCtx {.importc, cdecl.}
proc EVP_MD_CTX_free(c: EvpMdCtx) {.importc, cdecl.}
proc EVP_sha256(): EvpMd {.importc, cdecl.}
proc EVP_DigestSignInit(
  ctx: EvpMdCtx, pctx: ptr EvpPkeyCtx, md: EvpMd, e: pointer, pkey: EvpPkey
): cint {.importc, cdecl.}

proc EVP_DigestSign(
  ctx: EvpMdCtx, sig: ptr uint8, siglen: ptr csize_t, tbs: ptr uint8, tbslen: csize_t
): cint {.importc, cdecl.}

proc EVP_DigestVerifyInit(
  ctx: EvpMdCtx, pctx: ptr EvpPkeyCtx, md: EvpMd, e: pointer, pkey: EvpPkey
): cint {.importc, cdecl.}

proc EVP_DigestVerify(
  ctx: EvpMdCtx, sig: ptr uint8, siglen: csize_t, tbs: ptr uint8, tbslen: csize_t
): cint {.importc, cdecl.}

proc EVP_PKEY_CTX_set_params(
  ctx: EvpPkeyCtx, params: ptr OsslParam
): cint {.importc, cdecl.}

proc EC_KEY_new_by_curve_name(nid: cint): EcKey {.importc, cdecl.}
proc EC_KEY_free(key: EcKey) {.importc, cdecl.}
proc EC_KEY_get0_group(key: EcKey): EcGroup {.importc, cdecl.}
proc EC_KEY_get0_public_key(key: EcKey): EcPoint {.importc, cdecl.}
proc EC_KEY_set_public_key(key: EcKey, pub: EcPoint): cint {.importc, cdecl.}
proc EC_KEY_generate_key(key: EcKey): cint {.importc, cdecl.}
proc EC_KEY_check_key(key: EcKey): cint {.importc, cdecl.}
proc EC_KEY_oct2key(
  key: EcKey, buf: ptr uint8, len: csize_t, ctx: pointer
): cint {.importc, cdecl.}

proc EC_KEY_oct2priv(key: EcKey, buf: ptr uint8, len: csize_t): cint {.importc, cdecl.}
proc EC_KEY_priv2oct(
  key: EcKey, buf: ptr uint8, len: csize_t
): csize_t {.importc, cdecl.}

proc EC_KEY_get0_private_key(key: EcKey): BigNum {.importc, cdecl.}
proc EC_POINT_new(group: EcGroup): EcPoint {.importc, cdecl.}
proc EC_POINT_free(p: EcPoint) {.importc, cdecl.}
proc EC_POINT_mul(
  group: EcGroup, r: EcPoint, n: BigNum, q: EcPoint, m: BigNum, ctx: pointer
): cint {.importc, cdecl.}

proc EC_POINT_point2oct(
  group: EcGroup, p: EcPoint, form: cint, buf: ptr uint8, len: csize_t, ctx: pointer
): csize_t {.importc, cdecl.}

proc RAND_bytes(buf: ptr uint8, num: cint): cint {.importc, cdecl.}
proc ERR_clear_error() {.importc, cdecl.}

type
  Algorithm* = enum
    ## The `PublicKey.Algorithm` enum of the schema.
    algEd25519 = 0
    algSecp256r1 = 1

  PublicKey* = object
    ## A public key in its Biscuit encoding. Construct it with
    ## `parsePublicKey`, which validates the encoding.
    algorithm*: Algorithm
    bytes*: string

  PrivateKey* = object ## A secret key: an Ed25519 seed or a secp256r1 scalar, 32 bytes.
    algorithm*: Algorithm
    secret: string

  CryptoError* = object of CatchableError
    ## libcrypto could not run an operation (allocation failure, missing
    ## randomness, an OpenSSL without deterministic ECDSA). Never a verdict
    ## about a token.

  InvalidKeyError* = object of ValueError ## A key whose encoding is invalid.

func `==`*(a, b: PublicKey): bool =
  a.algorithm == b.algorithm and a.bytes == b.bytes

func algorithmName*(a: Algorithm): string =
  ## The name the Datalog text uses: `ed25519` or `secp256r1`.
  case a
  of algEd25519: "ed25519"
  of algSecp256r1: "secp256r1"

func `$`*(k: PublicKey): string =
  ## The text form, `ed25519/<hex>` or `secp256r1/<hex>`.
  k.algorithm.algorithmName & "/" & k.bytes.toHex.toLowerAscii

template bytePtr(s: string): ptr uint8 =
  if s.len > 0:
    cast[ptr uint8](unsafeAddr s[0])
  else:
    nil

proc cryptoFail(msg: string) {.noreturn, raises: [CryptoError].} =
  ERR_clear_error()
  raise newException(CryptoError, msg)

proc randomBytes*(n: int): string {.raises: [CryptoError].} =
  ## `n` bytes from libcrypto's CSPRNG.
  result = newString(n)
  if n > 0 and RAND_bytes(cast[ptr uint8](addr result[0]), cint(n)) != 1:
    cryptoFail("RAND_bytes failed")

# ---------------------------------------------------------------------------
# Ed25519 small-order points
# ---------------------------------------------------------------------------

const smallOrderEncodings = [
  # The encodings of the points of order 1, 2, 4 and 8 on edwards25519, and
  # the non-canonical encodings of the same points (y >= p). They are the
  # list libsodium refuses in `crypto_sign_verify_detached`
  # (src/libsodium/crypto_core/ed25519/ref10/ed25519_ref10.c,
  # `ge25519_has_small_order`), compared with the sign bit cleared. A public
  # key or an `R` of small order lets one signature verify for many messages
  # or many keys; RFC 8032 §5.1.7 verification does not exclude them.
  # tests/test_crypto.nim checks each against libcrypto.
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0100000000000000000000000000000000000000000000000000000000000000",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
]

func hasSmallOrder*(encoded: string): bool =
  ## Whether a 32-byte Ed25519 point encoding is one of the small-order
  ## points, whatever its sign bit.
  if encoded.len != 32:
    return false
  var cleared = encoded
  cleared[31] = char(uint8(cleared[31]) and 0x7f'u8)
  let hex = cleared.toHex.toLowerAscii
  for e in smallOrderEncodings:
    if hex == e:
      return true
  false

# ---------------------------------------------------------------------------
# Keys
# ---------------------------------------------------------------------------

proc newP256Key(): EcKey {.raises: [CryptoError].} =
  result = EC_KEY_new_by_curve_name(NidP256)
  if result.isNil:
    cryptoFail("EC_KEY_new_by_curve_name failed")

proc compressedPoint(key: EcKey): string {.raises: [CryptoError].} =
  let group = EC_KEY_get0_group(key)
  let point = EC_KEY_get0_public_key(key)
  result = newString(33)
  if EC_POINT_point2oct(
    group, point, PointConversionCompressed, cast[ptr uint8](addr result[0]), 33, nil
  ) != 33:
    cryptoFail("EC_POINT_point2oct failed")

proc p256FromSecret(secret: string): EcKey {.raises: [CryptoError, InvalidKeyError].} =
  ## An EC_KEY holding `secret` and its public point; a scalar outside
  ## [1, n - 1] is refused by EC_KEY_check_key.
  let key = newP256Key()
  var ok = false
  defer:
    if not ok:
      EC_KEY_free(key)
  if EC_KEY_oct2priv(key, secret.bytePtr, csize_t(secret.len)) != 1:
    ERR_clear_error()
    raise newException(InvalidKeyError, "invalid secp256r1 secret key")
  let group = EC_KEY_get0_group(key)
  let point = EC_POINT_new(group)
  if point.isNil:
    cryptoFail("EC_POINT_new failed")
  defer:
    EC_POINT_free(point)
  if EC_POINT_mul(group, point, EC_KEY_get0_private_key(key), nil, nil, nil) != 1 or
      EC_KEY_set_public_key(key, point) != 1:
    cryptoFail("deriving the secp256r1 public key failed")
  if EC_KEY_check_key(key) != 1:
    ERR_clear_error()
    raise newException(InvalidKeyError, "invalid secp256r1 secret key")
  ok = true
  key

proc parsePublicKey*(
    algorithm: Algorithm, bytes: string
): PublicKey {.raises: [InvalidKeyError, CryptoError].} =
  ## Validates a public key's Biscuit encoding: 32 bytes for Ed25519 (and not
  ## a small-order point), 33 bytes with prefix `02` or `03` naming a point
  ## on the curve for secp256r1.
  case algorithm
  of algEd25519:
    if bytes.len != 32:
      raise newException(InvalidKeyError, "an Ed25519 public key is 32 bytes")
    if hasSmallOrder(bytes):
      raise newException(InvalidKeyError, "Ed25519 public key of small order")
  of algSecp256r1:
    if bytes.len != 33 or bytes[0] notin {'\x02', '\x03'}:
      raise newException(
        InvalidKeyError, "a secp256r1 public key is 33 bytes in compressed SEC 1 form"
      )
    let key = newP256Key()
    defer:
      EC_KEY_free(key)
    if EC_KEY_oct2key(key, bytes.bytePtr, csize_t(bytes.len), nil) != 1:
      ERR_clear_error()
      raise newException(
        InvalidKeyError, "secp256r1 public key is not a point on the curve"
      )
  PublicKey(algorithm: algorithm, bytes: bytes)

proc parsePrivateKey*(
    algorithm: Algorithm, bytes: string
): PrivateKey {.raises: [InvalidKeyError, CryptoError].} =
  ## A secret key from its 32-byte Biscuit encoding.
  if bytes.len != 32:
    raise newException(InvalidKeyError, "a secret key is 32 bytes")
  if algorithm == algSecp256r1:
    EC_KEY_free(p256FromSecret(bytes))
  PrivateKey(algorithm: algorithm, secret: bytes)

proc generatePrivateKey*(
    algorithm: Algorithm = algEd25519
): PrivateKey {.raises: [CryptoError].} =
  ## A new random secret key.
  case algorithm
  of algEd25519:
    PrivateKey(algorithm: algEd25519, secret: randomBytes(32))
  of algSecp256r1:
    let key = newP256Key()
    defer:
      EC_KEY_free(key)
    if EC_KEY_generate_key(key) != 1:
      cryptoFail("EC_KEY_generate_key failed")
    var secret = newString(32)
    if EC_KEY_priv2oct(key, cast[ptr uint8](addr secret[0]), 32) != 32:
      cryptoFail("EC_KEY_priv2oct failed")
    PrivateKey(algorithm: algSecp256r1, secret: secret)

func secretBytes*(k: PrivateKey): string =
  ## The 32-byte encoding of the secret, as a token's `nextSecret` carries
  ## it. Whoever holds it can append to the token it belongs to.
  k.secret

proc ed25519Pkey(secret: string): EvpPkey {.raises: [CryptoError].} =
  result = EVP_PKEY_new_raw_private_key(EvpPkeyEd25519, nil, secret.bytePtr, 32)
  if result.isNil:
    cryptoFail("EVP_PKEY_new_raw_private_key failed")

proc p256Pkey(key: EcKey): EvpPkey {.raises: [CryptoError].} =
  result = EVP_PKEY_new()
  if result.isNil or EVP_PKEY_set1_EC_KEY(result, key) != 1:
    if not result.isNil:
      EVP_PKEY_free(result)
    cryptoFail("EVP_PKEY_set1_EC_KEY failed")

proc publicKey*(k: PrivateKey): PublicKey {.raises: [CryptoError, InvalidKeyError].} =
  ## The public half of `k`.
  case k.algorithm
  of algEd25519:
    let pkey = ed25519Pkey(k.secret)
    defer:
      EVP_PKEY_free(pkey)
    var buf = newString(32)
    var n: csize_t = 32
    if EVP_PKEY_get_raw_public_key(pkey, cast[ptr uint8](addr buf[0]), addr n) != 1 or
        n != 32:
      cryptoFail("EVP_PKEY_get_raw_public_key failed")
    PublicKey(algorithm: algEd25519, bytes: buf)
  of algSecp256r1:
    let key = p256FromSecret(k.secret)
    defer:
      EC_KEY_free(key)
    PublicKey(algorithm: algSecp256r1, bytes: compressedPoint(key))

# ---------------------------------------------------------------------------
# Signatures
# ---------------------------------------------------------------------------

proc sign*(
    k: PrivateKey, data: string
): string {.raises: [CryptoError, InvalidKeyError].} =
  ## `k`'s signature over `data`: 64 bytes for Ed25519, a DER ECDSA-Sig-Value
  ## over SHA-256 for secp256r1, with a deterministic nonce.
  let ctx = EVP_MD_CTX_new()
  if ctx.isNil:
    cryptoFail("EVP_MD_CTX_new failed")
  defer:
    EVP_MD_CTX_free(ctx)
  var pkey: EvpPkey
  case k.algorithm
  of algEd25519:
    pkey = ed25519Pkey(k.secret)
  of algSecp256r1:
    let key = p256FromSecret(k.secret)
    defer:
      EC_KEY_free(key)
    pkey = p256Pkey(key)
  defer:
    EVP_PKEY_free(pkey)
  var pctx: EvpPkeyCtx = nil
  let md =
    if k.algorithm == algEd25519:
      nil
    else:
      EVP_sha256()
  if EVP_DigestSignInit(ctx, addr pctx, md, nil, pkey) != 1:
    cryptoFail("EVP_DigestSignInit failed")
  if k.algorithm == algSecp256r1:
    # RFC 6979 nonces: OSSL_SIGNATURE_PARAM_NONCE_TYPE = 1.
    var one: cuint = 1
    var params = [
      OsslParam(
        key: "nonce-type",
        dataType: OsslParamUnsignedInteger,
        data: addr one,
        dataSize: csize_t(sizeof(cuint)),
        returnSize: high(csize_t),
      ),
      OsslParam(),
    ]
    if EVP_PKEY_CTX_set_params(pctx, addr params[0]) != 1:
      cryptoFail("this libcrypto cannot sign deterministically (OpenSSL >= 3.2 needed)")
  var n: csize_t = 0
  if EVP_DigestSign(ctx, nil, addr n, data.bytePtr, csize_t(data.len)) != 1:
    cryptoFail("EVP_DigestSign failed")
  result = newString(int(n))
  if EVP_DigestSign(
    ctx, cast[ptr uint8](addr result[0]), addr n, data.bytePtr, csize_t(data.len)
  ) != 1:
    cryptoFail("EVP_DigestSign failed")
  result.setLen(int(n))

proc verify*(key: PublicKey, data, signature: string): bool {.raises: [CryptoError].} =
  ## Whether `signature` is `key`'s signature over `data`. False for every
  ## invalid signature, and for a key or an Ed25519 `R` of small order. Raises
  ## only when libcrypto cannot run the check at all.
  defer:
    # Leave no error on libcrypto's thread-local queue for an unrelated
    # caller to misread as its own.
    ERR_clear_error()
  var pkey: EvpPkey
  case key.algorithm
  of algEd25519:
    if key.bytes.len != 32 or signature.len != 64:
      return false
    if hasSmallOrder(key.bytes) or hasSmallOrder(signature[0 ..< 32]):
      return false
    pkey = EVP_PKEY_new_raw_public_key(EvpPkeyEd25519, nil, key.bytes.bytePtr, 32)
    if pkey.isNil:
      return false
  of algSecp256r1:
    if key.bytes.len != 33 or signature.len == 0:
      return false
    let ec = newP256Key()
    defer:
      EC_KEY_free(ec)
    if EC_KEY_oct2key(ec, key.bytes.bytePtr, csize_t(key.bytes.len), nil) != 1:
      return false
    pkey = p256Pkey(ec)
  defer:
    EVP_PKEY_free(pkey)
  let ctx = EVP_MD_CTX_new()
  if ctx.isNil:
    cryptoFail("EVP_MD_CTX_new failed")
  defer:
    EVP_MD_CTX_free(ctx)
  let md =
    if key.algorithm == algEd25519:
      nil
    else:
      EVP_sha256()
  if EVP_DigestVerifyInit(ctx, nil, md, nil, pkey) != 1:
    return false
  # Only 1 is a valid signature: 0 is an invalid one and a negative value an
  # error, and treating an error as success would accept a forgery. For
  # ECDSA, libcrypto refuses a signature that is not the DER encoding of its
  # own values.
  EVP_DigestVerify(
    ctx, signature.bytePtr, csize_t(signature.len), data.bytePtr, csize_t(data.len)
  ) == 1
