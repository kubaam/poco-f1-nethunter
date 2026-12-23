"""Build, test and package a tiny project. Each role signs what it received and produced."""
import os
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from in_toto.exceptions import RuleVerificationError
from in_toto.models.layout import Layout, Step
from in_toto.models.metadata import Envelope
from in_toto.runlib import in_toto_run
from in_toto.verifylib import in_toto_verify
from securesystemslib.signer import CryptoSigner

owner, builder, tester, packager = (CryptoSigner(Ed25519PrivateKey.generate()) for _ in range(4))
ROLES = {"build": builder, "test": tester, "package": packager}
RULES: dict[str, tuple[list[list[str]], list[list[str]]]] = {
    "build": ([["ALLOW", "app.src"], ["DISALLOW", "*"]], [["CREATE", "app.bin"], ["ALLOW", "app.src"], ["DISALLOW", "*"]]),
    "test": ([["MATCH", "app.bin", "WITH", "PRODUCTS", "FROM", "build"], ["DISALLOW", "*"]],
             [["CREATE", "report.txt"], ["ALLOW", "app.bin"], ["DISALLOW", "*"]]),
    "package": ([["MATCH", "app.bin", "WITH", "PRODUCTS", "FROM", "build"],
                 ["MATCH", "report.txt", "WITH", "PRODUCTS", "FROM", "test"], ["DISALLOW", "*"]],
                [["CREATE", "app.zip"], ["ALLOW", "app.bin"], ["ALLOW", "report.txt"], ["DISALLOW", "*"]]),
}
WORK = {
    "build": (["app.src"], ["app.src", "app.bin"], "cp app.src app.bin"),
    "test": (["app.bin"], ["app.bin", "report.txt"], "echo passed > report.txt"),
    "package": (["app.bin", "report.txt"], ["app.bin", "report.txt", "app.zip"], "cat app.bin report.txt > app.zip"),
}

layout = Layout()
layout.set_relative_expiration(months=1)
for name, signer in ROLES.items():
    layout.keys[signer.public_key.keyid] = signer.public_key.to_dict() | {"keyid": signer.public_key.keyid}
    materials, products = RULES[name]
    layout.steps.append(Step(name=name, pubkeys=[signer.public_key.keyid], expected_materials=materials, expected_products=products))
signed_layout = Envelope.from_signable(layout)
signed_layout.create_signature(owner)
owner_keys = {owner.public_key.keyid: owner.public_key.to_dict() | {"keyid": owner.public_key.keyid}}


def run(name: str) -> None:
    materials, products, command = WORK[name]
    in_toto_run(name, materials, products, ["sh", "-c", command], signer=ROLES[name], use_dsse=True)
    print(f"{name:8} signed by its own role")


Path("app.src").write_text("print('hello')\n", encoding="utf-8")
for step in WORK:
    run(step)
in_toto_verify(signed_layout, owner_keys)
print("Chain verified from source to package")

for leftover in ("app.zip", "report.txt"):
    os.remove(leftover)
Path("app.bin").write_text("tampered\n", encoding="utf-8")
run("test")
run("package")
try:
    in_toto_verify(signed_layout, owner_keys)
except RuleVerificationError:
    print("Binary swapped after the build: refused")
else:
    raise SystemExit("tampering was not noticed")
