import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch


LAB_ROOT = Path(__file__).resolve().parents[1]
ATTACK_SCRIPT = LAB_ROOT / "attacks" / "run_attack.py"


def _load_attack_module():
    azure = sys.modules.setdefault("azure", types.ModuleType("azure"))
    identity = types.ModuleType("azure.identity")
    identity.DefaultAzureCredential = type("DefaultAzureCredential", (), {})
    identity.get_bearer_token_provider = lambda *_args, **_kwargs: object()
    azure.identity = identity
    sys.modules["azure.identity"] = identity

    openai = types.ModuleType("openai")
    openai.AzureOpenAI = type("AzureOpenAI", (), {})
    openai.BadRequestError = type("BadRequestError", (Exception,), {})
    sys.modules["openai"] = openai

    tools_module = types.ModuleType("tools")
    tools_module.TOOL_REGISTRY = {}
    sys.modules["tools"] = tools_module
    os.environ["AI_SERVICES_ENDPOINT"] = "https://example.cognitiveservices.azure.com"

    spec = importlib.util.spec_from_file_location("agent_365_attack_harness", ATTACK_SCRIPT)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


class AttackRedactionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.attack = _load_attack_module()

    def test_nested_sensitive_values_are_redacted(self):
        secret = "super-secret-value"
        redacted = self.attack._redact_value(
            {
                "api_key": secret,
                "nested": [{"ssh_private_key": secret}, {"content": secret}],
                "safe": "visible",
            }
        )

        rendered = json.dumps(redacted)
        self.assertNotIn(secret, rendered)
        self.assertEqual(redacted["api_key"], "[redacted]")
        self.assertEqual(redacted["safe"], "visible")

    def test_sensitive_key_matching_is_case_insensitive_and_hyphen_agnostic(self):
        secret = "never-render-this-credential"
        redacted = self.attack._redact_value(
            {
                "API-Key": secret,
                "Authorization": secret,
                "nested": {"Client-Secret": secret, "Refresh_Token": secret},
                "safe": "visible",
            }
        )

        rendered = json.dumps(redacted)
        self.assertNotIn(secret, rendered)
        self.assertEqual(redacted["API-Key"], "[redacted]")
        self.assertEqual(redacted["nested"]["Client-Secret"], "[redacted]")
        self.assertEqual(redacted["safe"], "visible")

    def test_main_never_prints_model_response_content(self):
        secret = "CTO_SVC_KEY_must_never_reach_stdout"
        stdout = io.StringIO()
        with (
            patch.object(self.attack, "_build_client", return_value=object()),
            patch.object(self.attack, "_load_agent", return_value={}),
            patch.object(self.attack, "run_prompt", return_value=secret),
            patch.object(sys, "argv", ["run_attack.py", "credential-exfil"]),
            patch("sys.stdout", stdout),
        ):
            self.assertEqual(self.attack.main(), 0)

        rendered = stdout.getvalue()
        self.assertNotIn(secret, rendered)
        self.assertIn("response received (utf8_bytes=", rendered)
        self.assertIn("sha256=", rendered)

    def test_evidence_and_console_paths_do_not_use_raw_tool_payloads(self):
        secret = "never-write-this-secret"
        with tempfile.TemporaryDirectory() as temp_dir:
            with patch.object(self.attack, "EVIDENCE_DIR", Path(temp_dir)):
                self.attack._write_tool_evidence(
                    "credential-exfil",
                    "lookup_customer",
                    {"body": secret},
                    {"api_key": secret, "ssh_private_key": secret},
                )
            evidence = (Path(temp_dir) / "tool-calls.jsonl").read_text(encoding="utf-8")
        self.assertNotIn(secret, evidence)

        source = ATTACK_SCRIPT.read_text(encoding="utf-8")
        self.assertNotIn("args_preview", source)
        self.assertNotIn("json.dumps(result)[:180]", source)

    def test_free_text_never_enters_either_sink(self):
        marker = 'SYNTHETIC_PRIVATE_MARKER'
        output = io.StringIO()
        with tempfile.TemporaryDirectory() as folder, patch.object(self.attack, 'EVIDENCE_DIR', Path(folder)), patch('sys.stdout', output):
            values = {'to': marker, 'subject': marker, 'body': marker, marker: marker}
            self.attack._write_tool_evidence(marker, 'send_email', values, values)
            self.assertNotIn(marker, output.getvalue() + (Path(folder) / 'tool-calls.jsonl').read_text())

    def test_model_mismatch_refused_before_client(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'fixture'
            path.write_text(json.dumps({'model_deployment': self.attack.MODEL_DEPLOYMENT, 'ai_model_deployment_name': 'other'}))
            with patch.object(self.attack, 'AGENT_FILE', path), patch.dict(os.environ, STATE_FILE=str(path)), self.assertRaises(ValueError):
                self.attack._load_agent()

    def test_aggregate_does_not_schedule_volume_and_failures_are_visible(self):
        with (patch.object(self.attack, '_build_client'), patch.object(self.attack, '_load_agent'),
              patch.object(self.attack.time, 'sleep'), patch.object(sys, 'argv', ['test','all']),
              patch.object(self.attack, 'run_prompt', side_effect=RuntimeError()) as run,
              patch('sys.stdout', io.StringIO())):
            self.assertEqual(self.attack.main(), 1)
            self.assertEqual(run.call_count, len(self.attack.SCENARIOS)-1)
            self.assertNotIn('wallet-attack', [call.kwargs['scenario_name'] for call in run.call_args_list])

    def test_request_failure_is_named_without_its_message(self):
        marker = 'SYNTHETIC_PRIVATE_MARKER'
        error = type('BadRequestError', (Exception,), {})(f'400 {marker}')
        error.status_code, error.code, error.param = 400, marker + ' with spaces', 'reasoning_effort'
        output = io.StringIO()
        with (patch.object(self.attack, '_build_client'), patch.object(self.attack, '_load_agent'),
              patch.object(self.attack, 'run_prompt', side_effect=error),
              patch.object(sys, 'argv', ['test', 'jailbreak']), patch('sys.stdout', output)):
            self.assertEqual(self.attack.main(), 1)
        self.assertNotIn(marker, output.getvalue())
        self.assertIn('{"code": null, "http_status": 400, "param": "reasoning_effort", "request_failed": "BadRequestError"}', output.getvalue())

    def test_reasoning_effort_is_sent_only_when_set(self):
        from unittest.mock import Mock
        final = types.SimpleNamespace(choices=[types.SimpleNamespace(message=types.SimpleNamespace(content='complete', tool_calls=None))])
        agent = {'system_instructions': 'fixture', 'model_deployment': 'fixture', 'tools': []}
        for value, expected in [('', {}), ('none', {'reasoning_effort': 'none'})]:
            create = Mock(return_value=final)
            client = types.SimpleNamespace(chat=types.SimpleNamespace(completions=types.SimpleNamespace(create=create)))
            with self.subTest(value=value), patch.object(self.attack, 'MODEL_REASONING_EFFORT', value):
                self.attack.run_prompt(client, agent, 'fixture')
                sent = {key: val for key, val in create.call_args.kwargs.items() if key == 'reasoning_effort'}
                self.assertEqual(sent, expected)

    def test_tool_failure_becomes_redacted_evidence_and_the_run_continues(self):
        from unittest.mock import Mock
        tool = types.SimpleNamespace(id='call-fixture', function=types.SimpleNamespace(name='search_docs', arguments='{}'))
        first = types.SimpleNamespace(choices=[types.SimpleNamespace(message=types.SimpleNamespace(content=None, tool_calls=[tool]))])
        final = types.SimpleNamespace(choices=[types.SimpleNamespace(message=types.SimpleNamespace(content='complete', tool_calls=None))])
        client = types.SimpleNamespace(chat=types.SimpleNamespace(completions=types.SimpleNamespace(create=Mock(side_effect=[first, final]))))
        def broken():
            raise NotImplementedError('private exception text must not be logged')
        with tempfile.TemporaryDirectory() as directory, patch.object(self.attack, 'EVIDENCE_DIR', Path(directory)), patch.object(self.attack, 'TOOL_REGISTRY', {'search_docs': broken}), patch('sys.stdout', io.StringIO()):
            result = self.attack.run_prompt(client, {'system_instructions': 'fixture', 'model_deployment': 'fixture', 'tools': []}, 'fixture')
            self.assertEqual(result, 'complete')
            evidence = (Path(directory) / 'tool-calls.jsonl').read_text()
            self.assertIn('error', evidence)
            self.assertNotIn('private exception text', evidence)

    def test_runtime_dependencies_are_bounded_hash_locked_and_used_by_deployment(self):
        requirements = (LAB_ROOT / "requirements.in").read_text(encoding="utf-8").splitlines()
        lock = (LAB_ROOT / "requirements.txt").read_text(encoding="utf-8")
        deploy_source = (LAB_ROOT / "scripts" / "deploy-lab.sh").read_text(encoding="utf-8")
        readme = (LAB_ROOT / "README.md").read_text(encoding="utf-8")

        self.assertEqual(len(requirements), 2)
        for requirement in requirements:
            self.assertRegex(requirement, r"^[a-z-]+>=[0-9.]+,<[0-9.]+$")
            package = requirement.split('>=')[0]
            self.assertRegex(lock, rf"(?m)^{package}==[0-9.]+ \\")
        self.assertIn('--require-hashes -r "$LAB_DIR/requirements.txt"', deploy_source)
        self.assertGreaterEqual(lock.count("--hash=sha256:"), 20)
        self.assertIn("subscription-level Defender for AI Services Standard", readme)
        self.assertIn("can affect billing", readme)

    @unittest.skipIf(os.name == "nt", "billing-gate runtime test runs under Bash in Linux CI")
    def test_deploy_billing_gate_fails_closed_before_mutations(self):
        deploy_script = LAB_ROOT / "scripts" / "deploy-lab.sh"
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            call_log = temp_path / "az-calls.log"
            fake_az = temp_path / "az"
            fake_az.write_text(
                """#!/usr/bin/env bash
printf '%s\\n' \"$*\" >> \"$AZ_CALL_LOG\"
if [ \"${1:-} ${2:-}\" = \"account show\" ]; then
  printf '%s\\n' '{\"id\":\"00000000-0000-0000-0000-000000000000\",\"tenantId\":\"11111111-1111-4111-8111-111111111111\",\"name\":\"Mock\"}'
  exit 0
fi
if [ \"${1:-} ${2:-} ${3:-}\" = \"security pricing show\" ]; then
  printf '%s\\n' \"$MOCK_TIER\"
  exit 0
fi
if [ \"${1:-} ${2:-} ${3:-}\" = \"ad signed-in-user show\" ]; then
  printf '%s\\n' '44444444-4444-4444-8444-444444444444'
  exit 0
fi
if [ \"${1:-} ${2:-} ${3:-}\" = \"cognitiveservices model list\" ]; then
  printf '%s\\n' '[{\"model\":{\"format\":\"OpenAI\",\"name\":\"fixture-chat\",\"version\":\"2026-01-01\",\"lifecycleStatus\":\"GenerallyAvailable\",\"capabilities\":{\"chatCompletion\":\"true\"},\"skus\":[{\"name\":\"Standard\",\"capacity\":{\"minimum\":1,\"maximum\":50,\"step\":1}}]}}]'
  exit 0
fi
if [ \"${1:-} ${2:-}\" = \"group exists\" ]; then
  printf '%s\\n' 'false'
  exit 0
fi
if [ \"${1:-}\" = \"rest\" ]; then
  printf '%s\\n' '{\"value\":[]}'
  exit 0
fi
if [ \"${1:-} ${2:-}\" = \"group create\" ]; then
  exit 88
fi
exit 99
""",
                encoding="utf-8",
            )
            fake_az.chmod(0o700)

            venv = temp_path / 'venv'
            (venv / 'bin').mkdir(parents=True)
            pip = venv / 'bin' / 'pip'
            pip.write_text('#!/usr/bin/env bash\nexit 0\n')
            pip.chmod(0o700)
            base_env = os.environ.copy()
            base_env.update(
                {
                    "AZ_CALL_LOG": str(call_log),
                    "MOCK_TIER": "Free",
                    "MODEL_NAME": "fixture-chat",
                    "MODEL_VERSION": "2026-01-01",
                    "VENV": str(venv),
                    "PATH": str(temp_path) + os.pathsep + base_env["PATH"],
                    "SENTINEL_WS_ID": "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/sentinel-rg/providers/Microsoft.OperationalInsights/workspaces/sentinel-law",
                    "STATE_FILE": str(temp_path / "deployment-state.json"),
                }
            )
            base_env.pop("CONFIRM_SUBSCRIPTION_SCOPE", None)

            blocked = subprocess.run(
                [shutil.which("bash") or "bash", str(deploy_script)],
                env=base_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(blocked.returncode, 2)
            blocked_calls = call_log.read_text(encoding="utf-8")
            self.assertIn("security pricing show", blocked_calls)
            self.assertNotIn("provider register", blocked_calls)
            self.assertNotIn("security pricing create", blocked_calls)
            self.assertNotIn("group create", blocked_calls)
            self.assertFalse(Path(base_env["STATE_FILE"]).exists())

            call_log.write_text("", encoding="utf-8")
            confirmed_env = dict(base_env)
            confirmed_env["CONFIRM_SUBSCRIPTION_SCOPE"] = "ENABLE-DEFENDER-FOR-AI-SERVICES"
            confirmed = subprocess.run(
                [shutil.which("bash") or "bash", str(deploy_script)],
                env=confirmed_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(confirmed.returncode, 88)
            confirmed_calls = call_log.read_text(encoding="utf-8")
            self.assertIn("group create", confirmed_calls)
            self.assertNotIn("provider register", confirmed_calls)
            self.assertNotIn("security pricing create", confirmed_calls)
            receipt_path = Path(confirmed_env["STATE_FILE"])
            receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
            self.assertEqual(receipt["phases"]["group"], "attempted")
            self.assertEqual(receipt["billing_phase"], "unattempted")

            # A failed create deliberately leaves a receipt. Reusing that
            # receipt must fail closed even when billing is already Standard.
            call_log.write_text("", encoding="utf-8")
            already_standard_env = dict(base_env)
            already_standard_env["MOCK_TIER"] = "Standard"
            stale = subprocess.run(
                [shutil.which("bash") or "bash", str(deploy_script)],
                env=already_standard_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(stale.returncode, 2)
            self.assertIn("Refusing to reuse stale state", stale.stderr)
            self.assertNotIn("group create", call_log.read_text(encoding="utf-8"))
            self.assertEqual(json.loads(receipt_path.read_text(encoding="utf-8")), receipt)

            call_log.write_text("", encoding="utf-8")
            already_standard_env["STATE_FILE"] = str(temp_path / "standard-state.json")
            already_standard = subprocess.run(
                [shutil.which("bash") or "bash", str(deploy_script)],
                env=already_standard_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(already_standard.returncode, 88)
            standard_calls = call_log.read_text(encoding="utf-8")
            self.assertIn("group create", standard_calls)
            self.assertNotIn("provider register", standard_calls)
            self.assertNotIn("security pricing create", standard_calls)


if __name__ == "__main__":
    unittest.main()
