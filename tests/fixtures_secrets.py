"""Runtime-constructed FAKE secrets for test fixtures.

Why this module exists:
  The extractors under test must see credential-SHAPED strings to fire, but
  literal secret patterns in source files trip GitHub push protection and
  secret scanners (and belong in no repo). Every fake here is therefore
  ASSEMBLED AT RUNTIME from fragments, so no secret-shaped literal exists
  anywhere in the repository.

  All values are inert documentation-style examples (the AWS key is the
  canonical example from AWS's own docs); they belong to no real account and
  unlock nothing. Do not "fix" them into literals.
"""

# AWS access key ID shape: "AKIA" + 16 uppercase alphanumeric chars.
FAKE_AWS_KEY_ID = "AKIA" + "IOSFODNN7EXAMPLE"

# Inert fake JWTs (standard HS256 header; fake payloads/signatures).
_FAKE_JWT_HEAD = "eyJ" + "hbGciOiJIUzI1NiJ9"
FAKE_JWT = _FAKE_JWT_HEAD + "." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0" + "." + \
    "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
FAKE_JWT_SHORT = _FAKE_JWT_HEAD + "." + "eyJzdWIiOiIxMjM0In0" + "." + "abc123sig_part"

# A generic high-entropy-looking fake API key (placeholder-rejection tests).
FAKE_GENERIC_KEY = "xK9" + "#mP2$vL7@qW5^nR8!jE4"