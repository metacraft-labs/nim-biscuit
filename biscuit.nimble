# Package

version = "0.1.0"
author = "Metacraft Labs"
description =
  "Biscuit authorization tokens (format version 3): serialization, signatures, attenuation and the Datalog authorizer"
license = "Apache-2.0"
srcDir = "src"
installExt = @["nim"]

# Dependencies

# Signatures are libcrypto's (OpenSSL 3.2 or later, for deterministic ECDSA),
# linked as the standard library's std/openssl links it. Regular expressions
# are nim-regex's (linear time); the repository's flake pins both libraries
# and OpenSSL.
requires "nim >= 2.2.0"
requires "regex == 0.27.0"
requires "unicodedb == 0.14.1"
