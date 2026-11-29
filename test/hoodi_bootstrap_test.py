#!/usr/bin/env python3
"""Finite loopback-only Hoodi startup qualification; never opens a live database.

Uses a fresh bounded DB and synthetic CL metadata. No peer state, EL/Engine calls,
transactions, signing, or construction occur. A post-Gloas fixture target remains
unavailable until independently authenticated peer SNAP state would be supplied.
"""
import argparse
import hashlib
import http.server
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
import threading
import time
import urllib.request

GENESIS_ROOT = "0x212f13fc4df078b6cb7db228f1c8307566dcecf900867401a92023d7ba99cb5f"
ROOT, PARENT = "0x" + "11" * 32, "0x" + "22" * 32
# This signed localhost-only ENR is also covered by src/devp2p/enr.zig's tests.
LOOPBACK_ENR = "enr:-IS4QHCYrYZbAKWCBRlAy5zzaDZXJBGkcnh4MHcBFZntXNFrdvJjX04jRzjzCBOonrkTfj499SZuOh8R33Ls8RRcy5wBgmlkgnY0gmlwhH8AAAGJc2VjcDI1NmsxoQPKY0yuDUmstAHYpMa2_oxVtw0RW_QAdpzBQA8yWM0xOIN1ZHCCdl8"


def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def rpc(url, method):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": []}).encode()
    with urllib.request.urlopen(urllib.request.Request(url, body, {"Content-Type": "application/json"}), timeout=2) as r:
        value = json.load(r)
    if "error" in value:
        raise AssertionError(value)
    return value["result"]


class Beacon(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, mode):
        super().__init__(("127.0.0.1", 0), Handler)
        self.mode = mode
        self.calls = {}
        self.stop_event = threading.Event()


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        s = self.server
        s.calls[self.path] = s.calls.get(self.path, 0) + 1
        if s.mode == "unavailable":
            self.send_error(503)
            return
        if self.path == "/eth/v1/beacon/genesis":
            data = {"data": {"genesis_time": "1742213400", "genesis_validators_root": GENESIS_ROOT,
                             "genesis_fork_version": "0x10000910"}}
            if s.mode == "wrong_genesis":
                data["data"]["genesis_validators_root"] = "0x" + "99" * 32
        elif self.path == "/eth/v1/config/spec":
            data = {"data": {"DEPOSIT_CHAIN_ID": "560048", "GLOAS_FORK_EPOCH": "143616",
                             "GLOAS_FORK_VERSION": "0x80000910", "SLOTS_PER_EPOCH": "32",
                             "SECONDS_PER_SLOT": "12", "SLOT_DURATION_MS": "12000"}}
            if s.mode == "wrong_fork":
                data["data"]["GLOAS_FORK_EPOCH"] = "132352"
        elif self.path == "/eth/v1/beacon/headers/finalized":
            data = {"execution_optimistic": False, "finalized": True,
                    "data": {"root": ROOT, "canonical": True,
                             "header": {"message": {"slot": "4595744"}}}}
        elif self.path == "/eth/v2/beacon/blocks/" + ROOT:
            data = {"version": "gloas" if s.mode == "gloas_no_peer_state" else "fulu",
                    "execution_optimistic": False, "finalized": True,
                    "data": {"message": {"slot": "4595744", "body": {"signed_execution_payload_bid": {
                        "message": {"parent_block_hash": PARENT}}}}}}
        elif self.path == "/eth/v2/debug/fork_choice":
            data = {"data": {"extra_data": {"head": {"block_root": ROOT, "payload_status": "full"}},
                             "fork_choice_nodes": [{"block_root": ROOT, "payload_status": "full",
                                                    "validity": "valid", "slot": "4595745",
                                                    "execution_block_hash": PARENT,
                                                    "extra_data": {"execution_optimistic": False}}]}}
        elif self.path.startswith("/eth/v1/events?"):
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            try:
                self.wfile.write(b"event: head_v2\ndata: {}\n\n")
                self.wfile.flush()
                s.stop_event.wait(30)
            except (BrokenPipeError, ConnectionResetError):
                pass
            return
        else:
            self.send_error(404)
            return
        encoded = json.dumps(data).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        try:
            self.wfile.write(encoded)
        except (BrokenPipeError, ConnectionResetError):
            pass


def isolated_env():
    env = dict(os.environ)
    for name in ("ZBUILDER_NATIVE_CONTROL_PORT", "ZBUILDER_NATIVE_CONTROL_BIND", "ZBUILDER_NATIVE_QUALIFICATION"):
        env.pop(name, None)
    return env


def stop_owned(process):
    if process is not None and process.poll() is None:
        process.send_signal(signal.SIGINT)
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def requires_trusted_state(binary, flags, *, timeout=5):
    # If the guard regresses, it must still be impossible to open a caller's DB,
    # bind normal ports, or discover public peers. Stop before removing the DB.
    with tempfile.TemporaryDirectory(prefix="hoodi-native-negative-") as directory:
        command = [str(binary), "--network", "hoodi", "--datadir", directory,
                   "--bootnode", LOOPBACK_ENR, "--port", "0", "--discovery-port", "0",
                   "--http-port", "0", "--authrpc-port", "0", "--metrics-port", "0", *flags]
        if "--shadow-state" in flags:
            command.extend(["--shadow-state-max-db-gib", "1"])
        process = None
        timed_out = False
        try:
            process = subprocess.Popen(command, cwd=directory, env=isolated_env(),
                                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            try:
                stdout, _ = process.communicate(timeout=timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
                stop_owned(process)
                stdout, _ = process.communicate(timeout=5)
            return {"case": "requires-trusted-state", "flags": flags, "command": command,
                    "cwd": directory, "exitCode": process.returncode, "timedOut": timed_out,
                    "diagnosticSha256": hashlib.sha256(stdout).hexdigest(),
                    "qualified": not timed_out and process.returncode != 0 and b"HoodiRequiresTrustedState" in stdout}
        finally:
            stop_owned(process)


def gate_observed(mode, calls, text):
    if calls.get("/eth/v1/beacon/genesis", 0) == 0:
        return False
    if mode == "unavailable":
        return "ConsensusHttpError" in text
    if calls.get("/eth/v1/config/spec", 0) == 0:
        return False
    expected = {"wrong_genesis": "HoodiGenesisMismatch", "wrong_fork": "HoodiForkMismatch",
                "fulu": "PostGloasRequired", "gloas_no_peer_state": "trusted post-Gloas anchor:"}[mode]
    return expected in text and (mode in ("wrong_genesis", "wrong_fork") or
                                calls.get("/eth/v1/beacon/headers/finalized", 0) >= 1)


def exercise(binary, output, mode, duration, combined=False):
    server = Beacon(mode)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    samples = []
    started = time.time()
    process = None
    directory_owner = tempfile.TemporaryDirectory(prefix="hoodi-native-fixture-")
    result = {"mode": mode, "qualified": False}
    try:
        directory = directory_owner.name
        rpc_port = port()
        command = [str(binary), "--network", "hoodi", "--datadir", directory,
                   "--shadow-state", "--shadow-state-max-db-gib", "1", "--shadow-beacon-url",
                   "http://127.0.0.1:" + str(server.server_port), "--bootnode", LOOPBACK_ENR,
                   "--port", "0", "--discovery-port", "0", "--http-port", str(rpc_port),
                   "--authrpc-port", str(port()), "--metrics-port", str(port())]
        if combined:
            artifacts = Path(directory) / "artifacts"
            artifacts.mkdir()
            command.extend(["--native-builder", "--native-builder-blobs", "--public-intake-observer",
                            "--native-builder-fee-recipient", "0xb0000000A56Dd14d854929F6Dd86318c7a7eFeAc",
                            "--native-builder-output-dir", str(artifacts), "--native-builder-every-slots", "4"])
        log_path = output / (mode + ".log")
        with log_path.open("wb") as log:
            process = subprocess.Popen(command, cwd=directory, stdout=log, stderr=subprocess.STDOUT, env=isolated_env())
            url = "http://127.0.0.1:" + str(rpc_port)
            deadline = time.monotonic() + 20
            while True:
                assert process.poll() is None, "node exited during startup"
                try:
                    assert int(rpc(url, "eth_chainId"), 16) == 560048
                    break
                except (OSError, ValueError):
                    if time.monotonic() > deadline:
                        raise AssertionError("RPC never became available")
                    time.sleep(.05)
            gate_deadline = time.monotonic() + 20
            while not gate_observed(mode, server.calls, log_path.read_text()):
                assert process.poll() is None, "node exited before exercising the gate"
                assert time.monotonic() < gate_deadline, "identity/anchor gate was never exercised"
                time.sleep(.05)
            result["gateObservedAt"] = time.time()
            result["callsAtGate"] = dict(server.calls)
            # In Fulu this starts after the first completed refusal; the
            # second poll is no longer measured from unrelated RPC startup.
            end = time.monotonic() + duration
            while time.monotonic() < end:
                assert process.poll() is None, "node exited while waiting"
                status = rpc(url, "zevm_getStateStatusV1")
                assert status == {"protocolVersion": 1, "retained": []}, status
                assert int(rpc(url, "eth_blockNumber"), 16) == 0
                samples.append({"at": time.time(), "retained": 0, "head": 0})
                time.sleep(.3)
            process.send_signal(signal.SIGINT)
            assert process.wait(timeout=15) == 0, "unclean shutdown"
            text = log_path.read_text()
            assert gate_observed(mode, server.calls, text), "lost positive gate evidence"
            if mode in ("wrong_genesis", "wrong_fork", "unavailable"):
                assert server.calls.get("/eth/v1/beacon/headers/finalized", 0) == 0
            if mode == "fulu":
                assert server.calls.get("/eth/v1/beacon/headers/finalized", 0) >= 2
                assert "PostGloasRequired" in text
            if mode == "gloas_no_peer_state":
                assert "trusted post-Gloas anchor:" in text
                assert "shadow anchored bootstrap:" not in text
            else:
                assert not any(k.startswith("/eth/v1/events?") for k in server.calls)
                assert "trusted post-Gloas anchor:" not in text
            if combined:
                assert not list(artifacts.iterdir()), "unexpected construction artifacts before native state admission"
                assert "NativeAttributesUnavailable" not in text, "unexpected live session control work"
            result.update(qualified=True, combined=combined, command=command, exitCode=process.returncode,
                          logSha256=hashlib.sha256(log_path.read_bytes()).hexdigest())
    except Exception as e:
        result["failure"] = repr(e)
    finally:
        stop_owned(process)
        directory_owner.cleanup()
        server.stop_event.set()
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
        result.update(elapsedSeconds=time.time() - started, calls=server.calls, samples=samples)
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--combined", action="store_true", help="Exercise the embedded shadow constructor without live control")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    binary = args.binary.resolve()
    records = []
    for flags in ([], ["--shadow-state"], ["--shadow-beacon-url", "http://127.0.0.1:1"]):
        records.append(requires_trusted_state(binary, flags))
    for mode, duration in (("wrong_genesis", 1), ("wrong_fork", 1), ("unavailable", 1),
                           ("fulu", 13), ("gloas_no_peer_state", 2)):
        records.append(exercise(binary, args.output, mode, duration, combined=args.combined))
    report = {"qualified": all(r["qualified"] for r in records), "binary": str(binary),
              "binarySha256": hashlib.sha256(binary.read_bytes()).hexdigest(), "records": records,
              "scope": "Synthetic CL startup only. No peer handshake, authenticated nonempty SNAP, construction, Engine validation or live network qualification."}
    (args.output / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"qualified": report["qualified"], "cases": len(records)}))
    raise SystemExit(0 if report["qualified"] else 1)


if __name__ == "__main__":
    main()
