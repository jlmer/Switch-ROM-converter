class NxConvertError(Exception):
    """Base exception for expected converter failures."""


class FormatError(NxConvertError):
    """The input is truncated, inconsistent, or not a supported format."""


class KeyErrorNx(NxConvertError):
    """A required key is missing or malformed."""


class CryptoError(NxConvertError):
    """A cryptographic primitive could not be initialized or applied."""


class ConversionError(NxConvertError):
    """The conversion could not complete safely."""


class ConversionCancelled(ConversionError):
    """The caller requested cancellation."""
