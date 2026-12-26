"""Concrete local checks for channel, register, and retirement interfaces."""
from __future__ import annotations

import json
import sys
from dataclasses import replace
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "artifact/code"))

from core.active_pss_wrapper import ActivePSSView, _aad, simulate_esh_wrapper
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from core.barriered_active_pss import execute_refresh, initialize_committee
from core.interface_harness import (
    AppendOnlyCommitRegister,
    AuthenticatedPrivateChannel,
    InterfaceError,
    ManagedRetirementMonitor,
    RegisterEntry,
)
from core.pedersen_handoff import Group, deal, genesis, handoff


class DeterministicBytes:
    def __init__(self):
        self.counter = 0

    def __call__(self, size):
        self.counter += 1
        return bytes([self.counter % 251 + 1]) * size


def check_private_channel():
    channel = AuthenticatedPrivateChannel(bytes(range(32)), token_bytes=DeterministicBytes())
    context = {"session": "interface", "epoch": 0, "recipient": 2}
    packets = [channel.send(context, b"share-0"), channel.send(context, b"share-1")]
    assert channel.receive(context, packets[0]) == b"share-0"
    try:
        channel.receive(context, packets[0])
    except InterfaceError:
        pass
    else:
        raise AssertionError("replayed private packet was accepted")

    channel = AuthenticatedPrivateChannel(bytes(range(32)), token_bytes=DeterministicBytes())
    first = channel.send(context, b"share-0")
    try:
        channel.receive({**context, "epoch": 1}, first)
    except InterfaceError:
        pass
    else:
        raise AssertionError("wrong-context private packet was accepted")
    tampered = replace(first, ciphertext=bytes([first.ciphertext[0] ^ 1]) + first.ciphertext[1:])
    try:
        channel.receive(context, tampered)
    except InterfaceError:
        pass
    else:
        raise AssertionError("tampered private packet was accepted")
    repeated_nonce = lambda size: bytes([1]) * size
    channel = AuthenticatedPrivateChannel(bytes(range(32)), token_bytes=repeated_nonce)
    channel.send(context, b"first")
    try:
        channel.send(context, b"second")
    except InterfaceError:
        pass
    else:
        raise AssertionError("private-channel nonce reuse was accepted")
    return {"messages": 2, "replay_rejected": True,
            "context_and_tamper_rejected": True, "nonce_reuse_rejected": True}


def check_register():
    register = AppendOnlyCommitRegister("interface")
    first = RegisterEntry("interface", 0, "GENESIS", "digest-0", 1)
    second = RegisterEntry("interface", 1, "digest-0", "digest-1", 2)
    register.append(first)
    register.append(second)
    assert register.verify_chain() and register.latest() == second
    for bad in (
        RegisterEntry("interface", 1, "digest-0", "digest-duplicate", 3),
        RegisterEntry("interface", 3, "digest-1", "digest-skip", 1),
        RegisterEntry("interface", 2, "wrong-parent", "digest-2", 1),
    ):
        try:
            register.append(bad)
        except InterfaceError:
            pass
        else:
            raise AssertionError("invalid append-only entry was accepted")
    assert register.snapshot() == (first, second)
    return {"entries": 2, "chain_verified": True, "duplicate_skip_parent_rejected": True}


def check_retirement():
    monitor = ManagedRetirementMonitor()
    key = bytes(range(32))
    monitor.register("node-0:epoch-0", key)
    digest = monitor.retire("node-0:epoch-0")
    assert len(digest) == 64 and monitor.is_unavailable("node-0:epoch-0")
    monitor.assert_scope_clear("node-0:epoch-0")
    try:
        monitor.assert_scope_clear("node-0:epoch-0", key)
    except InterfaceError:
        pass
    else:
        raise AssertionError("residual key copy was not detected")
    return {"managed_key_retired": True, "residual_copy_detected": True}


def check_bapss_and_pedersen_hooks():
    authority, nodes, _ = initialize_committee(
        1234, 65521, 2, 5, "interface-bapss", token_bytes=DeterministicBytes())
    result = execute_refresh(nodes, authority, "interface-bapss")
    assert result["accepted"] and result["certificate"] is not None
    register = AppendOnlyCommitRegister("interface-bapss")
    cert = result["certificate"]
    register.append(RegisterEntry("interface-bapss", 0, "GENESIS", "genesis", 1))
    register.append(RegisterEntry("interface-bapss", 1, "genesis", cert.to_bytes().hex(), 1))
    assert register.verify_chain()

    certificate = result["certificate"]
    commit = dict(epoch=1, sender_set=tuple(range(5)),
                  digest=certificate.to_bytes().hex(), certificate="bapss-cert")
    lower_view = ActivePSSView(
        session="interface-bapss", node_count=5, epochs=(1,),
        transcript=(dict(kind="accepted-commit", epoch=1,
                         digest=commit["digest"]),),
        commits=(commit,),
        permitted_shares={(1, 0): nodes[0].share.to_bytes(32, "big"),
                          (1, 1): nodes[1].share.to_bytes(32, "big")},
        leakage={"source": "BAPSS local reference"},
    )
    key_source = DeterministicBytes()
    nonce_source = DeterministicBytes()
    wrapped = simulate_esh_wrapper(
        lower_view, {1: {0, 1}}, lambda item: item["certificate"] == "bapss-cert",
        threshold=2, record_length=32,
        key_source=key_source,
        nonce_source=nonce_source,
    )
    assert len(wrapped["records"]) == 5
    for node in (0, 1):
        record = next(item for item in wrapped["records"]
                      if item["epoch"] == 1 and item["node"] == node)
        nonce, ciphertext = record["ciphertext"][:12], record["ciphertext"][12:]
        plaintext = AESGCM(wrapped["permitted_key_replies"][(1, node)]).decrypt(
            nonce, ciphertext, _aad("interface-bapss", node, 1, commit["digest"]))
        assert plaintext == lower_view.permitted_shares[(1, node)]

    group = Group(23, 11, 2, 3)
    header, shares = genesis(group, 7, 7, 2, draw=lambda q: 1)
    rows = tuple(deal(group, opening, 7, 2, draw=lambda q: 2) for opening in shares)
    handoff_result = handoff(group, header, rows, 2)
    assert handoff_result is not None
    return {"bapss_refresh_accepted": True, "register_commit_verified": True,
            "bapss_view_to_esh_wrapper_bridge": True,
            "pedersen_in_memory_message_fixture_accepted": True}


def main(output):
    result = {
        "private_channel": check_private_channel(),
        "append_only_register": check_register(),
        "retirement_monitor": check_retirement(),
        "protocol_hooks": check_bapss_and_pedersen_hooks(),
        "scope": "local concrete interface harness; no network, hardware, cloud, or physical-erasure claim",
    }
    Path(output).write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: check_concrete_interfaces.py OUTPUT.json")
    main(sys.argv[1])
