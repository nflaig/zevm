"""Fault-path checks for the finite Hoodi process qualifier."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import hoodi_bootstrap_test as q


class FixtureTests(unittest.TestCase):
    def test_negative_gate_needs_requests_and_the_specific_completed_rejection(self):
        for mode, error in (("wrong_genesis", "HoodiGenesisMismatch"), ("wrong_fork", "HoodiForkMismatch"),
                            ("unavailable", "ConsensusHttpError")):
            with self.subTest(mode=mode):
                self.assertFalse(q.gate_observed(mode, {}, error))
                calls = {"/eth/v1/beacon/genesis": 1}
                if mode != "unavailable":
                    self.assertFalse(q.gate_observed(mode, calls, error))
                    calls["/eth/v1/config/spec"] = 1
                self.assertFalse(q.gate_observed(mode, calls, "ConnectionRefused"))
                self.assertTrue(q.gate_observed(mode, calls, error))

    def fake(self, directory, behavior):
        binary = directory / "fake-node"
        binary.write_text("#!/usr/bin/env python3\n" + """
import json,os,sys,pathlib,signal,time
capture=pathlib.Path(os.environ['HOODI_FIXTURE_CAPTURE'])
data=pathlib.Path(sys.argv[sys.argv.index('--datadir')+1])
record={'argv':sys.argv,'cwd':os.getcwd(),'dataExists':data.is_dir(),
        'controlPresent':any(k in os.environ for k in ('ZBUILDER_NATIVE_CONTROL_PORT','ZBUILDER_NATIVE_CONTROL_BIND','ZBUILDER_NATIVE_QUALIFICATION'))}
capture.write_text(json.dumps(record))
""" + behavior)
        binary.chmod(0o700)
        return binary

    def test_regressed_guard_is_isolated_times_out_and_stops_before_db_removal(self):
        with tempfile.TemporaryDirectory() as d:
            directory = Path(d)
            capture = directory / "capture.json"
            binary = self.fake(directory, """
def stop(*args):
 record['dataExistedAtStop']=data.is_dir()
 capture.write_text(json.dumps(record))
 sys.exit(0)
signal.signal(signal.SIGINT,stop)
while True: time.sleep(.05)
""")
            with mock.patch.dict(os.environ, {"HOODI_FIXTURE_CAPTURE": str(capture),
                                             "ZBUILDER_NATIVE_CONTROL_PORT": "30000",
                                             "ZBUILDER_NATIVE_CONTROL_BIND": "127.0.0.1",
                                             "ZBUILDER_NATIVE_QUALIFICATION": "1"}):
                result = q.requires_trusted_state(binary, ["--shadow-state"], timeout=.5)
            self.assertFalse(result["qualified"])
            self.assertTrue(result["timedOut"])
            record = json.loads(capture.read_text())
            self.assertEqual(record["cwd"], result["cwd"])
            self.assertTrue(record["dataExists"])
            self.assertTrue(record["dataExistedAtStop"])
            self.assertFalse(record["controlPresent"])
            self.assertFalse(Path(result["cwd"]).exists())
            argv = record["argv"]
            for flag in ("--port", "--discovery-port", "--http-port", "--authrpc-port", "--metrics-port"):
                self.assertEqual(argv[argv.index(flag)+1], "0")
            self.assertEqual(argv[argv.index("--bootnode")+1], q.LOOPBACK_ENR)
            self.assertEqual(argv[argv.index("--shadow-state-max-db-gib")+1], "1")

    def test_only_explicit_guard_rejection_succeeds(self):
        for exit_code, text, qualified in ((1, "HoodiRequiresTrustedState", True),
                                          (0, "HoodiRequiresTrustedState", False),
                                          (1, "UnrelatedFailure", False)):
            with self.subTest(exit_code=exit_code, text=text), tempfile.TemporaryDirectory() as d:
                directory = Path(d)
                binary = self.fake(directory, f"print({text!r},file=sys.stderr)\nsys.exit({exit_code})\n")
                with mock.patch.dict(os.environ, {"HOODI_FIXTURE_CAPTURE": str(directory / "capture.json")}):
                    result = q.requires_trusted_state(binary, [], timeout=2)
                self.assertEqual(result["qualified"], qualified)
                self.assertFalse(Path(result["cwd"]).exists())


if __name__ == "__main__":
    unittest.main()
