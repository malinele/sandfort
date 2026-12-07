"""B168: the two key rotation types are importable from the root of the Python SDK."""

import sandfort_sdk
from sandfort_sdk import api_keys, key_rotation


def test_key_rotation_error_is_exported_from_the_root() -> None:
    assert "KeyRotationError" in sandfort_sdk.__all__
    assert sandfort_sdk.KeyRotationError is key_rotation.KeyRotationError


def test_dependant_keys_warning_is_exported_from_the_root() -> None:
    assert "DependantKeysWarning" in sandfort_sdk.__all__
    assert sandfort_sdk.DependantKeysWarning is key_rotation.DependantKeysWarning


def test_the_root_names_are_the_ones_the_api_keys_module_re_exports() -> None:
    assert sandfort_sdk.KeyRotationError is api_keys.KeyRotationError
    assert sandfort_sdk.DependantKeysWarning is api_keys.DependantKeysWarning


def test_the_types_keep_their_bases() -> None:
    assert issubclass(sandfort_sdk.KeyRotationError, sandfort_sdk.SandfortSDKError)
    assert issubclass(sandfort_sdk.DependantKeysWarning, UserWarning)


def test_every_name_in_all_exists_and_none_repeats() -> None:
    names = sandfort_sdk.__all__
    assert len(names) == len(set(names))
    assert [name for name in names if not hasattr(sandfort_sdk, name)] == []
