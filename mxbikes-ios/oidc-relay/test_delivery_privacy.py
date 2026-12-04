import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import unittest
from unittest.mock import call, patch
import zipfile

import runner_dns

with patch.dict(os.environ, {"RUNNER_TEMP": tempfile.gettempdir()}):
    import client
    import tailnet_client


class RelayFixture(client.Client):
    def __init__(self):
        self.session = "test-session"
        self.input = b"fixture-only input that is never logged"
        self.result = bytearray()
        self.reject_completion = False
        self.completed = False

    def control(self, path, payload=b"", initial=False):
        if path == "/open":
            return {
                slot: {"size": len(self.input), "sha256": hashlib.sha256(self.input).hexdigest()}
                for slot in client.LIMITS
            }
        if path == "/result-start":
            return {"ok": True}
        if path.startswith("/result/"):
            self.result.extend(payload)
            return {"offset": len(self.result)}
        if path == "/complete":
            self.completed = not self.reject_completion
            return {"ok": self.completed}
        raise AssertionError(f"unexpected fixture route {path}")

    def post(self, path, payload=b"", initial=False, limit=65536):
        if path.startswith("/get/"):
            return self.input
        raise AssertionError(f"unexpected fixture route {path}")


class DeliveryPrivacyTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name) / "relay"
        workspace = Path(temp.name) / "workspace"
        (workspace / "runtime-source/mxbikes-ios/runtime").mkdir(parents=True)
        self.stdout = io.StringIO()
        self.relay = RelayFixture()
        self.native_exit = 0
        self.private_diagnostic = b"fixture private game process diagnostic"

        patches = contextlib.ExitStack()
        self.addCleanup(patches.close)
        patches.enter_context(patch.dict(os.environ, {
            "GITHUB_WORKSPACE": str(workspace), "RELAY_MODE": "native",
        }))
        patches.enter_context(patch.multiple(
            client, ROOT=root, WORK=root / "work", TEMP=root / "runtime",
            OUT=root / "runtime/mxb-live-output", STATUS=root / "status.json",
            LOG=root / "native-session.log",
        ))
        patches.enter_context(patch.object(client.platform, "system", return_value="Darwin"))
        patches.enter_context(patch.object(client.platform, "machine", return_value="arm64"))
        patches.enter_context(patch.object(client, "oidc", return_value="fixture-only"))
        patches.enter_context(patch.object(client, "download", return_value=(
            client.INSTALLER_SIZE, client.INSTALLER_SHA,
        )))
        self.extract = patches.enter_context(patch.object(client, "extract_zip"))
        self.execute_process = patches.enter_context(patch.object(
            client.subprocess, "run", side_effect=self.run_fixture_process,
        ))
        patches.enter_context(patch.object(client, "Client", return_value=self.relay))
        patches.enter_context(patch.object(tailnet_client, "TailnetClient", return_value=self.relay))
        patches.enter_context(contextlib.redirect_stdout(self.stdout))

    def run_fixture_process(self, args, *, stdout, **kwargs):
        stdout.write(self.private_diagnostic)
        return subprocess.CompletedProcess(args, self.native_exit)

    def private_result(self):
        self.assertTrue(self.relay.completed)
        with zipfile.ZipFile(io.BytesIO(self.relay.result)) as archive:
            return json.loads(archive.read("status.json")), archive.read("native-session.log")

    def assert_delivery_only_output(self):
        self.assertEqual(self.stdout.getvalue().splitlines(), [
            "MXB_NATIVE_RELAY encrypted results delivered",
        ])

    def test_successful_native_execution_reports_delivery_only(self):
        self.assertEqual(tailnet_client.main(), 0)
        status, log = self.private_result()
        self.assertEqual(status["native_exit"], 0)
        self.assertEqual(log, self.private_diagnostic)
        self.assert_delivery_only_output()

    def test_failed_native_execution_reports_delivery_only(self):
        self.native_exit = 37
        self.assertEqual(tailnet_client.main(), 0)
        status, log = self.private_result()
        self.assertEqual(status["native_exit"], 37)
        self.assertTrue(status["native_or_prepare_failure"])
        self.assertIn(self.private_diagnostic, log)
        self.assert_delivery_only_output()

    def test_private_preparation_failure_still_reports_delivery(self):
        self.extract.side_effect = client.Blocked("fixture private preparation detail")
        self.assertEqual(tailnet_client.main(), 0)
        status, log = self.private_result()
        self.assertFalse(status["executed"])
        self.assertTrue(status["native_or_prepare_failure"])
        self.assertIn(b"fixture private preparation detail", log)
        self.execute_process.assert_not_called()
        self.assert_delivery_only_output()

    def test_rejected_result_completion_is_a_public_failure(self):
        self.relay.reject_completion = True
        with self.assertRaisesRegex(client.Blocked, "result completion rejected"):
            tailnet_client.main()
        self.assertFalse(self.relay.completed)
        self.assertEqual(self.stdout.getvalue(), "")

    def test_legacy_client_retains_its_exit_and_output(self):
        self.native_exit = 37
        self.assertEqual(client.main(), 1)
        status, _ = self.private_result()
        self.assertEqual(status["native_exit"], 37)
        self.assertIn("native process exit=37", self.stdout.getvalue())
        self.assertIn("verified slot=", self.stdout.getvalue())

    def test_synthetic_identity_failure_logs_only_a_stage(self):
        with patch.dict(os.environ, {"RELAY_MODE": "synthetic"}), patch.object(
            client, "oidc", side_effect=ValueError("fixture sensitive identity detail"),
        ):
            self.assertEqual(tailnet_client.entrypoint(), 1)
        self.assertEqual(self.stdout.getvalue().splitlines(), [
            "MXB_NATIVE_RELAY synthetic relay failed at stage=oidc_issue",
        ])

    def test_synthetic_handshake_failure_logs_only_a_stage(self):
        with patch.dict(os.environ, {"RELAY_MODE": "synthetic"}), patch.object(
            self.relay, "control", side_effect=ValueError("fixture sensitive response"),
        ):
            self.assertEqual(tailnet_client.entrypoint(), 1)
        self.assertEqual(self.stdout.getvalue().splitlines(), [
            "MXB_NATIVE_RELAY synthetic relay failed at stage=relay_open",
        ])

    def test_native_transport_failure_output_remains_generic(self):
        self.relay.reject_completion = True
        self.assertEqual(tailnet_client.entrypoint(), 1)
        self.assertEqual(self.stdout.getvalue().splitlines(), [
            "MXB_NATIVE_RELAY private relay failed before result delivery; private diagnostics withheld",
        ])

    def test_synthetic_round_trip_preserves_proof_marker(self):
        with patch.dict(os.environ, {"RELAY_MODE": "synthetic"}):
            self.assertEqual(tailnet_client.entrypoint(), 0)
        self.assertTrue(self.relay.completed)
        with zipfile.ZipFile(io.BytesIO(self.relay.result)) as archive:
            self.assertTrue(json.loads(archive.read("status.json"))["synthetic"])
        self.assertEqual(self.stdout.getvalue().splitlines()[-1],
                         "MXB_NATIVE_RELAY TAILNET_ENCRYPTED_SYNTHETIC_PASS")


class OidcDiagnosticTests(unittest.TestCase):
    env = {
        "ACTIONS_ID_TOKEN_REQUEST_URL": "https://token.actions.githubusercontent.com/test",
        "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "fixture-only",
    }

    def test_missing_environment_is_classified(self):
        stages = []
        with patch.dict(os.environ, {}, clear=True), self.assertRaises(KeyError):
            client.oidc(report_stage=stages.append)
        self.assertEqual(stages, ["oidc_env_missing"])

    def test_endpoint_guard_triggers_before_opening_a_connection(self):
        stages = []
        env = {**self.env, "ACTIONS_ID_TOKEN_REQUEST_URL": "https://example.invalid/test"}
        with patch.dict(os.environ, env), patch.object(client.http.client, "HTTPSConnection") as connect:
            with self.assertRaises(client.Blocked):
                client.oidc(report_stage=stages.append)
            connect.assert_not_called()
        self.assertEqual(stages, ["oidc_endpoint_guard"])

    def test_http_status_is_classified_without_reading_response_body(self):
        stages = []
        with patch.dict(os.environ, self.env), patch.object(client.http.client, "HTTPSConnection") as connect:
            response = connect.return_value.getresponse.return_value
            response.status = 500
            with self.assertRaises(client.Blocked):
                client.oidc(report_stage=stages.append)
            response.read.assert_not_called()
        self.assertEqual(stages, ["oidc_http_non_200"])

    def test_network_failure_categories_are_static(self):
        cases = (
            (socket.gaierror("fixture private DNS detail"), "oidc_dns"),
            (ssl.SSLCertVerificationError("fixture private TLS detail"), "oidc_tls_certificate"),
        )
        for error, stage in cases:
            with self.subTest(stage=stage):
                stages = []
                with patch.dict(os.environ, self.env), patch.object(client.http.client, "HTTPSConnection") as connect:
                    connect.return_value.request.side_effect = error
                    with self.assertRaises(type(error)):
                        client.oidc(report_stage=stages.append)
                self.assertEqual(stages, [stage])


class RunnerDnsTests(unittest.TestCase):
    def test_restore_preserves_dns_and_default_search_domains(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(runner_dns.subprocess, "run") as run:
            snapshot = Path(folder) / "snapshot.json"
            run.side_effect = [
                subprocess.CompletedProcess([], 0, stdout="192.0.2.1\n2001:db8::1\n"),
                subprocess.CompletedProcess([], 0, stdout="There aren't any Search Domains set on Ethernet.\n"),
            ]
            runner_dns.capture(snapshot)
            run.reset_mock(side_effect=True)
            run.return_value = subprocess.CompletedProcess([], 0)
            runner_dns.restore(snapshot)
            self.assertEqual(run.call_args_list, [
                call(["/usr/bin/sudo", "-n", "/usr/sbin/networksetup", "-setdnsservers", "Ethernet",
                      "192.0.2.1", "2001:db8::1"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False),
                call(["/usr/bin/sudo", "-n", "/usr/sbin/networksetup", "-setsearchdomains", "Ethernet", "Empty"],
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False),
            ])

    def test_unsafe_snapshot_fails_before_setting_the_resolver(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(runner_dns.subprocess, "run") as run:
            snapshot = Path(folder) / "snapshot.json"
            snapshot.write_text(json.dumps({"dnsservers": ["Empty"], "searchdomains": ["-bad-argument"]}),
                                encoding="utf-8")
            with self.assertRaises(ValueError):
                runner_dns.restore(snapshot)
            run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
