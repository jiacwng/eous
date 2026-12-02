# The Python binding of the Rust pipeline: its root table, its argument checks and its decoder pin.

import json
import tomllib
from pathlib import Path

import pytest

from eous import _native

NATIVE = Path(__file__).resolve().parents[2] / "native"


def test_the_table_maps_onto_84_roots() -> None:
    roots = json.loads((NATIVE / "roots.json").read_bytes())
    assert len(set(roots.values())) == 84


@pytest.mark.parametrize(
    ("bitness", "target", "complaint"), [(8, "pe32", "bitness"), (32, "bogus", "target")]
)
def test_an_unsupported_bitness_or_target_is_a_value_error(
    bitness: int, target: str, complaint: str
) -> None:
    with pytest.raises(ValueError, match=complaint):
        _native.digest([b"\x90"], bitness, target)


def test_the_reported_decoder_is_the_one_compiled_in() -> None:
    manifest = tomllib.loads((NATIVE / "Cargo.toml").read_text(encoding="utf-8"))
    assert manifest["dependencies"]["iced-x86"]["version"] == f"={_native.ICED_X86}"
