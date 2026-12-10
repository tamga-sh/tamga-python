"""The trust-anchor rule (contract B8) must stay in the docs, and the README must still compile.

Documentation is the only control for this rule: the fetch methods themselves are unchanged
because vendor tooling uses them. So the wording is pinned, and the advice it replaced must not
come back.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

from tamga.checkout import key_set as key_set_module
from tamga.checkout.key_set import SigningKeySet
from tamga.checkout.license_file import LicenseFile
from tamga.checkout.machine_file import MachineFile
from tamga.client import AccountsClient

ROOT = Path(__file__).parent.parent
README = (ROOT / "README.md").read_text(encoding="utf-8")


def _normalise(text: str) -> str:
    return re.sub(r"\s+", " ", text)


@pytest.mark.parametrize(
    "doc",
    [
        AccountsClient.list_signing_keys.__doc__,
        AccountsClient.signing_key_set.__doc__,
        key_set_module.__doc__,
        SigningKeySet.from_public_keys.__doc__,
    ],
    ids=["list_signing_keys", "signing_key_set", "key_set module", "from_public_keys"],
)
def test_the_fetching_and_pinning_docs_state_the_rule(doc: str | None) -> None:
    text = _normalise(doc or "")

    assert "compiled into" in text
    assert "never merge" in text.lower()
    assert "rogue host" in text


def test_the_fetch_methods_say_vendor_backend_only() -> None:
    for method in (AccountsClient.list_signing_keys, AccountsClient.signing_key_set):
        text = _normalise(method.__doc__ or "")
        assert "vendor" in text


def test_the_key_set_verify_docs_never_tell_clients_to_merge_fetched_keys() -> None:
    licence = _normalise(LicenseFile.verify_with_key_set.__doc__ or "")
    machine = _normalise(MachineFile.verify_with_key_set.__doc__ or "")

    assert "do not fetch a set at runtime and merge it in" in licence
    assert "an installed app must not merge fetched keys" in machine
    assert "Refetch the key set" not in licence + machine


def test_the_readme_states_the_rule_and_the_checklist() -> None:
    text = _normalise(README)

    assert "## Secure integration checklist" in README
    assert "Trust anchor: keys compiled into the build" in README
    assert "never merge fetched keys into that set" in text
    assert "shipping the new public key in a release *before* rotating" in text
    assert "keeping retired keys in the set" in text


def test_the_readme_no_longer_presents_fetching_as_an_equivalent_option() -> None:
    assert "Either fetch the account's published key set" not in README
    assert "or pin the keys into your application" not in README
    assert "Refresh the key set or ship an update" not in README
    assert "pin the keys instead" not in README


def test_the_readme_does_not_claim_a_server_default_ttl() -> None:
    text = _normalise(README)

    assert "applies **no** default `ttl`" in text
    assert "gets a server default ttl" not in text.lower()
    assert "server default ttl" not in text.lower().replace("no server default ttl", "")


def _python_blocks(markdown: str) -> list[str]:
    return re.findall(r"```python\n(.*?)```", markdown, flags=re.S)


def test_every_python_block_in_the_readme_is_valid_syntax() -> None:
    blocks = _python_blocks(README)
    assert len(blocks) > 10  # a parser that finds nothing would pass vacuously

    for index, block in enumerate(blocks):
        try:
            ast.parse(block)
        except SyntaxError as exc:  # pragma: no cover - failure path
            pytest.fail(f"README python block #{index} does not parse: {exc}\n{block}")


def test_the_checklist_example_imports_resolve_and_its_names_exist() -> None:
    """Run the import lines of the checklist block, and check it references only real API."""
    section = README.split("## Secure integration checklist", 1)[1].split("## Auth transports", 1)[
        0
    ]
    block = _python_blocks(section)[0]
    tree = ast.parse(block)
    imports = [node for node in tree.body if isinstance(node, (ast.Import, ast.ImportFrom))]

    namespace: dict[str, object] = {}
    for node in imports:
        exec(compile(ast.Module(body=[node], type_ignores=[]), "<readme>", "exec"), namespace)  # noqa: S102

    for needed in ("LicenseVerifyOptions", "verify_license_and_machine", "ResponseSigning"):
        assert needed in namespace


def test_the_examples_compile() -> None:
    for path in sorted((ROOT / "examples").glob("*.py")):
        compile(path.read_text(encoding="utf-8"), str(path), "exec")
