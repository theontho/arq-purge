"""Errors callers may handle without revealing backup contents."""


class ArqPurgeError(Exception):
    """Base class for domain errors."""


class ArqFormatError(ArqPurgeError):
    """Malformed or incompatible stored data."""


class ArqCryptoError(ArqPurgeError):
    """Invalid cryptographic envelope or key material."""


class ArqInvalidPasswordError(ArqCryptoError):
    """Incorrect password or damaged keyset authentication tag."""


class ArqSafetyError(ArqPurgeError):
    """Unsafe storage path or filesystem operation."""


class ArqUnsupportedRecordError(ArqFormatError):
    """A snapshot cannot be rewritten without risking data loss."""


class ArqVerificationError(ArqPurgeError):
    """Output does not match expected backup contents."""


class ArqRuleError(ArqPurgeError):
    """Invalid exclusion rule."""
