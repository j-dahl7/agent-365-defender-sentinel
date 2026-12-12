import json
import os
import shutil
import stat
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path


LAB_ROOT = Path(__file__).resolve().parents[1]
DEPLOY_SCRIPT = LAB_ROOT / "scripts" / "deploy-lab.sh"
CLEANUP_SCRIPT = LAB_ROOT / "scripts" / "cleanup.sh"
BICEP_FILE = LAB_ROOT / "infra" / "sentinel-rules.bicep"

SUBSCRIPTION_ID = "11111111-1111-4111-8111-111111111111"
TENANT_ID = "22222222-2222-4222-8222-222222222222"
DEPLOYMENT_ID = "33333333-3333-4333-8333-333333333333"
RESOURCE_GROUP = "agent365-test-rg"
RESOURCE_GROUP_ID = f"/subscriptions/{SUBSCRIPTION_ID}/resourceGroups/{RESOURCE_GROUP}"
WORKSPACE_ID = (
    f"/subscriptions/{SUBSCRIPTION_ID}/resourceGroups/sentinel-rg/"
    "providers/Microsoft.OperationalInsights/workspaces/sentinel-law"
)
OWNER_MARKER = "nine-lives-zero-trust:agent-365-defender-sentinel:v2"
RULE_IDS = [
    "ai-model-jailbreak-burst",
    "ai-model-ascii-smuggling",
    "ai-model-llm-reconnaissance",
    "ai-model-credential-theft",
    "ai-model-anomalous-activity",
]
RULE_NAMES = [
    "LAB - Azure AI Model Jailbreak Attempts (burst)",
    "LAB - Azure AI Model ASCII Smuggling",
    "LAB - Azure AI Model LLM Reconnaissance",
    "LAB - Azure AI Model Credential Theft",
    "LAB - Azure AI Model/Application Anomalous Activity",
]


class Agent365StaticSafetyTests(unittest.TestCase):
    def test_bicep_marks_every_rule_with_deployment_ownership(self):
        source = BICEP_FILE.read_text(encoding="utf-8")
        self.assertIn("param ownerMarker string", source)
        self.assertIn("param deploymentId string", source)
        self.assertEqual(source.count("${ownershipSuffix}"), 5)

    def test_scripts_require_provenance_and_never_suppress_azure_failures(self):
        deploy = DEPLOY_SCRIPT.read_text(encoding="utf-8")
        cleanup = CLEANUP_SCRIPT.read_text(encoding="utf-8")
        self.assertIn("Refusing to adopt it", deploy)
        self.assertIn("STATE_VERIFIED", deploy)
        self.assertIn("verify_rule_inventory", deploy)
        self.assertIn("Refusing name-based cleanup", cleanup)
        self.assertIn("No resources were deleted", cleanup)
        self.assertNotRegex(cleanup, r"(?i)\b(?:delete|purge)\b(?=\s+--|\s*\\)")
        self.assertNotIn("--method DELETE", cleanup)
        self.assertNotIn("|| true", deploy)
        self.assertNotIn("|| true", cleanup)


@unittest.skipUnless(
    os.name != "nt" and shutil.which("bash") and shutil.which("jq"),
    "ownership runtime tests require Linux Bash and jq",
)
class Agent365OwnershipRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.bin_dir = self.root / "bin"
        self.bin_dir.mkdir()
        self.state_path = self.root / "azure-state.json"
        self.log_path = self.root / "az-calls.log"
        self.manifest_path = self.root / "deployment-state.json"
        self.venv_path = self.root / "venv"
        self._write_azure_state(rg_exists=False, rules=[])
        self._write_fake_az()
        self._write_fake_python()

        self.base_env = os.environ.copy()
        self.base_env.update(
            {
                "PATH": f"{self.bin_dir}{os.pathsep}{self.base_env['PATH']}",
                "MOCK_AZ_STATE": str(self.state_path),
                "MOCK_AZ_LOG": str(self.log_path),
                "MOCK_SUBSCRIPTION_ID": SUBSCRIPTION_ID,
                "MOCK_TENANT_ID": TENANT_ID,
                "MOCK_DEPLOYMENT_ID": DEPLOYMENT_ID,
                "MOCK_TIER": "Standard",
                "ENABLE_RULES": "false",
                "DEPLOY_FOUNDRY_SCAFFOLDING": "false",
                "MODEL_NAME": "fixture-chat",
                "MODEL_VERSION": "2026-01-01",
                "RESOURCE_GROUP": RESOURCE_GROUP,
                "SENTINEL_WS_ID": WORKSPACE_ID,
                "STATE_FILE": str(self.manifest_path),
                "VENV": str(self.venv_path),
            }
        )

    def _write_azure_state(self, *, rg_exists, rules, owner=None, deployment=None):
        self.state_path.write_text(
            json.dumps(
                {
                    "rg_exists": rg_exists,
                    "rg_owner": owner,
                    "rg_deployment": deployment,
                    "rules": rules,
                }
            ),
            encoding="utf-8",
        )

    def _read_azure_state(self):
        return json.loads(self.state_path.read_text(encoding="utf-8"))

    def _write_fake_az(self):
        template = r'''#!/usr/bin/python3
import json
import os
import re
import sys
from pathlib import Path

RULE_IDS = __RULE_IDS__
RULE_NAMES = __RULE_NAMES__
args = sys.argv[1:]
state_path = Path(os.environ["MOCK_AZ_STATE"])
log_path = Path(os.environ["MOCK_AZ_LOG"])
subscription_id = os.environ["MOCK_SUBSCRIPTION_ID"]
tenant_id = os.environ["MOCK_TENANT_ID"]
resource_group = os.environ.get("RESOURCE_GROUP", "agent365-test-rg")
resource_group_id = f"/subscriptions/{subscription_id}/resourceGroups/{resource_group}"

with log_path.open("a", encoding="utf-8") as handle:
    handle.write(" ".join(args) + "\n")

state = json.loads(state_path.read_text(encoding="utf-8"))

def save():
    state_path.write_text(json.dumps(state), encoding="utf-8")

def option(name, default=None):
    if name not in args:
        return default
    index = args.index(name)
    return args[index + 1] if index + 1 < len(args) else default

if args[:2] == ["account", "show"]:
    print(json.dumps({"id": subscription_id, "tenantId": tenant_id, "name": "Mock Subscription"}))
elif args[:3] == ["security", "pricing", "show"]:
    print(os.environ.get("MOCK_TIER", "Standard"))
elif args[:3] == ["security", "pricing", "create"]:
    if os.environ.get("MOCK_FAIL_PRICING") == "true":
        sys.exit(17)
elif args[:2] == ["provider", "register"]:
    pass
elif args[:2] == ["group", "exists"]:
    print("true" if state["rg_exists"] else "false")
elif args[:2] == ["group", "show"]:
    if not state["rg_exists"]:
        sys.exit(3)
    print(json.dumps({
        "id": resource_group_id,
        "name": resource_group,
        "tags": {
            "nlzt-owner": state.get("rg_owner"),
            "nlzt-deployment": state.get("rg_deployment"),
        },
    }))
elif args[:2] == ["group", "create"]:
    tags = {}
    if "--tags" in args:
        index = args.index("--tags") + 1
        while index < len(args) and not args[index].startswith("--"):
            key, value = args[index].split("=", 1)
            tags[key] = value
            index += 1
    state["rg_exists"] = True
    state["rg_owner"] = tags.get("nlzt-owner")
    state["rg_deployment"] = tags.get("nlzt-deployment")
    save()
elif args[:2] == ["group", "delete"]:
    if os.environ.get("MOCK_FAIL_GROUP_DELETE") == "true":
        sys.exit(18)
    state["rg_exists"] = False
    save()
elif args[:3] == ["ad", "signed-in-user", "show"]:
    if os.environ.get("MOCK_FAIL_SIGNED_IN_USER") == "true": sys.exit(16)
    print("44444444-4444-4444-8444-444444444444")
elif args[:3] == ["cognitiveservices", "model", "list"]:
    status = 'Deprecated' if os.environ.get('MOCK_DEPRECATED_MODEL') == 'true' else 'GenerallyAvailable'
    print(json.dumps([{'model': {'format': 'OpenAI', 'name': 'fixture-chat', 'version': '2026-01-01', 'lifecycleStatus': status,
          'capabilities': {'chatCompletion': 'true'}, 'skus': [{'name': 'Standard', 'capacity': {'minimum': 1, 'maximum': 50, 'step': 1}}]}}]))
elif args[:4] == ["cognitiveservices", "account", "deployment", "list"]:
    print(json.dumps([{'name': os.environ.get('MODEL_DEPLOYMENT_NAME', 'lab-chat')}] if os.environ.get('MOCK_MODEL_PRESENT') == 'true' else []))
elif args[:4] == ["cognitiveservices", "account", "deployment", "delete"]:
    if os.environ.get('MOCK_FAIL_MODEL_DELETE') == 'true': sys.exit(33)
elif args[:3] == ["deployment", "group", "create"]:
    template_file = option("--template-file", "")
    if template_file.endswith("sentinel-rules.bicep"):
        owner = next(value.split("=", 1)[1] for value in args if value.startswith("ownerMarker="))
        deployment = next(value.split("=", 1)[1] for value in args if value.startswith("deploymentId="))
        suffix = f"[Owner: {owner}; Deployment: {deployment}]"
        enabled = "enableRules=true" in args
        state["rules"] = [
            {"name": rule_id, "properties": {"enabled": enabled, "displayName": name, "description": f"Mock rule. {suffix}"}}
            for rule_id, name in zip(RULE_IDS, RULE_NAMES)
        ]
        save()
    else:
        if os.environ.get("MOCK_FAIL_INFRA") == "true": sys.exit(29)
        print(json.dumps({
            "aiServicesEndpoint": {"value": "https://agent365ais123456.cognitiveservices.azure.com"},
            "aiServicesName": {"value": "agent365ais123456"},
            "aiServicesId": {"value": resource_group_id + "/providers/Microsoft.CognitiveServices/accounts/agent365ais123456"},
            "openAIDeploymentName": {"value": os.environ.get("MODEL_DEPLOYMENT_NAME", "lab-chat")},
        }))
elif args and args[0] == "rest":
    method = option("--method", "GET").upper()
    url = option("--url", "")
    if method == "GET" and ("/alertRules?" in url or "mock-next-page" in url):
        if os.environ.get("MOCK_BAD_PAGE"):
            print(json.dumps({"value": [], "nextLink": os.environ["MOCK_BAD_PAGE"]}))
        elif os.environ.get("MOCK_PAGINATE_RULES") == "true" and "mock-next-page" not in url:
            print(json.dumps({"value": [], "nextLink": url + "&skip=mock-next-page"}))
        else:
            print(json.dumps({"value": state["rules"]}))
    elif method == "DELETE":
        match = re.search(r"/alertRules/([^?]+)", url)
        if not match:
            sys.exit(19)
        rule_id = match.group(1)
        if os.environ.get("MOCK_FAIL_DELETE_RULE") == rule_id:
            sys.exit(23)
        state["rules"] = [rule for rule in state["rules"] if rule.get("name") != rule_id]
        save()
    else:
        sys.exit(20)
elif args[:2] == ["keyvault", "purge"]:
    if os.environ.get("MOCK_FAIL_PURGE") == "true":
        sys.exit(24)
else:
    print(f"Unexpected mocked az call: {args}", file=sys.stderr)
    sys.exit(99)
'''
        source = template.replace("__RULE_IDS__", repr(RULE_IDS)).replace(
            "__RULE_NAMES__", repr(RULE_NAMES)
        )
        path = self.bin_dir / "az"
        path.write_text(source, encoding="utf-8")
        path.chmod(0o700)

    def _write_fake_python(self):
        path = self.bin_dir / "python3"
        path.write_text(
            textwrap.dedent(
                r'''#!/usr/bin/env bash
                set -euo pipefail
                if [ "${1:-}" = '-c' ]; then
                  printf '%s\n' "$MOCK_DEPLOYMENT_ID"
                  exit 0
                fi
                if [ "${1:-}" = '-m' ] && [ "${2:-}" = 'venv' ]; then
                  target="$3"
                  mkdir -p "$target/bin"
                  printf '#!/usr/bin/env bash\nexit 0\n' > "$target/bin/pip"
                  printf '#!/usr/bin/env bash\nexit 0\n' > "$target/bin/python"
                  chmod 700 "$target/bin/pip" "$target/bin/python"
                  exit 0
                fi
                if [[ "${1:-}" == */agent/endpoint_ownership.py ]] || [[ "${1:-}" == */scripts/validate-model-selection.py ]]; then
                  exec /usr/bin/python3 "$@"
                fi
                exit 91
                '''
            ).lstrip(),
            encoding="utf-8",
        )
        path.chmod(0o700)

    def _run(self, script, **extra_env):
        env = {**self.base_env, **extra_env}
        return subprocess.run(
            ["bash", str(script)],
            env=env,
            text=True,
            capture_output=True,
            check=False,
        )

    def _calls(self):
        if not self.log_path.exists():
            return []
        return self.log_path.read_text(encoding="utf-8").splitlines()

    @staticmethod
    def _mutations(calls):
        mutation_fragments = (
            "provider register",
            "security pricing create",
            "group create",
            "group delete",
            "deployment group create",
            "rest --method DELETE",
            "keyvault purge",
            "account deployment delete",
        )
        return [call for call in calls if any(fragment in call for fragment in mutation_fragments)]

    def test_invalid_rule_continuations_never_reach_another_collection(self):
        for link in ["https://example.invalid/other", "https://management.azure.com/other?skip=1"]:
            with self.subTest(link=link):
                self.log_path.write_text("")
                blocked = self._run(DEPLOY_SCRIPT, MOCK_BAD_PAGE=link)
                self.assertNotEqual(blocked.returncode, 0)
                self.assertIn("Invalid Sentinel inventory", blocked.stderr)
                self.assertEqual(self._mutations(self._calls()), [])
                self.assertEqual(len([c for c in self._calls() if c.startswith("rest ")]), 1)

    def test_operator_and_deprecated_model_fail_before_mutations(self):
        for toggle in ('MOCK_FAIL_SIGNED_IN_USER', 'MOCK_DEPRECATED_MODEL'):
            with self.subTest(toggle=toggle):
                self.log_path.write_text('')
                result = self._run(DEPLOY_SCRIPT, **{toggle: 'true'})
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self._mutations(self._calls()), [])

    def test_failed_infrastructure_never_enables_paid_defender(self):
        result = self._run(DEPLOY_SCRIPT, MOCK_TIER='Free', MOCK_FAIL_INFRA='true', CONFIRM_SUBSCRIPTION_SCOPE='ENABLE-DEFENDER-FOR-AI-SERVICES')
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(any('security pricing create' in call for call in self._calls()))
        receipt = json.loads(self.manifest_path.read_text())
        self.assertEqual(receipt['phases']['group'], 'confirmed')
        self.assertEqual(receipt['phases']['infrastructure'], 'attempted')

    def test_ambiguous_billing_survives_failed_write(self):
        result = self._run(DEPLOY_SCRIPT, MOCK_TIER='Free', MOCK_FAIL_PRICING='true',
                           CONFIRM_SUBSCRIPTION_SCOPE='ENABLE-DEFENDER-FOR-AI-SERVICES')
        self.assertNotEqual(result.returncode, 0)
        receipt = json.loads(self.manifest_path.read_text())
        self.assertEqual(receipt['billing_phase'], 'attempted')
        self.assertEqual(receipt['defender_ai_prior_tier'], 'Free')

    def test_cleanup_requires_an_explicit_preview_even_with_a_matching_manifest(self):
        deployed = self._run(DEPLOY_SCRIPT)
        self.assertEqual(deployed.returncode, 0, deployed.stderr)
        receipt = self.manifest_path.read_bytes()
        before = self._read_azure_state()
        self.base_env.pop('PLAN_ONLY', None)
        self.log_path.write_text('')
        for settings in ({}, {'PLAN_ONLY': ''}, {'PLAN_ONLY': 'false'}, {'PLAN_ONLY': 'yes'}):
            with self.subTest(settings=settings):
                cleanup = self._run(CLEANUP_SCRIPT, MOCK_MODEL_PRESENT='true', **settings)
                self.assertEqual(cleanup.returncode, 2, cleanup.stderr)
                self.assertIn('PLAN_ONLY=true', cleanup.stderr)
                self.assertEqual(self._calls(), [])
                self.assertEqual(self.manifest_path.read_bytes(), receipt)
                self.assertEqual(self._read_azure_state(), before)

        preview = self._run(CLEANUP_SCRIPT, PLAN_ONLY='true', MOCK_MODEL_PRESENT='true')
        self.assertEqual(preview.returncode, 0, preview.stderr)
        self.assertIn('Matching model name present: true', preview.stdout)
        self.assertIn('Matching rules present: 5', preview.stdout)
        self.assertIn('Child ownership is unverified', preview.stdout)
        invalid = self._run(CLEANUP_SCRIPT, PLAN_ONLY='true', MOCK_BAD_PAGE='https://example.invalid/other')
        self.assertNotEqual(invalid.returncode, 0)
        self.assertIn('Invalid Sentinel inventory', invalid.stderr)
        self.assertFalse(any('example.invalid' in call for call in self._calls()))
        self.assertEqual(self._mutations(self._calls()), [])
        self.assertEqual(self.manifest_path.read_bytes(), receipt)
        self.assertEqual(self._read_azure_state(), before)

    def test_legacy_model_metadata_blocks_preview_until_group_is_absent(self):
        deployed = self._run(DEPLOY_SCRIPT)
        self.assertEqual(deployed.returncode, 0, deployed.stderr)
        manifest = json.loads(self.manifest_path.read_text(encoding='utf-8'))
        del manifest['ai_model_deployment_name']
        self.manifest_path.write_text(json.dumps(manifest), encoding='utf-8')
        self.log_path.write_text('')
        cleanup = self._run(CLEANUP_SCRIPT, PLAN_ONLY='true')
        self.assertNotEqual(cleanup.returncode, 0)
        self.assertIn('Legacy or partial model ownership metadata', cleanup.stderr)
        self.assertEqual(self._mutations(self._calls()), [])
        state = self._read_azure_state()
        state['rg_exists'] = False
        self.state_path.write_text(json.dumps(state), encoding='utf-8')
        self.log_path.write_text('')
        cleanup = self._run(CLEANUP_SCRIPT, PLAN_ONLY='true')
        self.assertEqual(cleanup.returncode, 0, cleanup.stderr)
        self.assertIn('Matching model name present: not checked', cleanup.stdout)
        self.assertEqual(self._mutations(self._calls()), [])
        self.assertTrue(self.manifest_path.exists())

    def test_plan_and_collisions_fail_before_any_mutation(self):
        plan = self._run(DEPLOY_SCRIPT, PLAN_ONLY="true", MOCK_TIER="Free")
        self.assertEqual(plan.returncode, 0, plan.stderr or plan.stdout)
        self.assertIn("no resources, settings", plan.stdout)
        self.assertFalse(self.manifest_path.exists())
        self.assertEqual(self._mutations(self._calls()), [])

        self.log_path.write_text("", encoding="utf-8")
        self._write_azure_state(rg_exists=True, rules=[], owner="foreign", deployment="foreign")
        unowned = self._run(DEPLOY_SCRIPT)
        self.assertNotEqual(unowned.returncode, 0)
        self.assertIn("Refusing to adopt", unowned.stderr)
        self.assertEqual(self._mutations(self._calls()), [])

        self.log_path.write_text("", encoding="utf-8")
        self._write_azure_state(
            rg_exists=False,
            rules=[
                {
                    "name": RULE_IDS[0],
                    "properties": {"displayName": RULE_NAMES[0], "description": "foreign"},
                }
            ],
        )
        collision = self._run(
            DEPLOY_SCRIPT,
            PLAN_ONLY="true",
            MOCK_PAGINATE_RULES="true",
        )
        self.assertNotEqual(collision.returncode, 0)
        self.assertIn("without a verified deployment manifest", collision.stderr)
        self.assertEqual(self._mutations(self._calls()), [])

    def test_first_deploy_and_owned_rerun_use_one_identity(self):
        first = self._run(DEPLOY_SCRIPT)
        self.assertEqual(first.returncode, 0, first.stderr or first.stdout)
        manifest = json.loads(self.manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(manifest["deployment_id"], DEPLOYMENT_ID)
        self.assertEqual(manifest["resource_group_id"].lower(), RESOURCE_GROUP_ID.lower())
        self.assertEqual(stat.S_IMODE(self.manifest_path.stat().st_mode), 0o600)
        self.assertEqual(len(self._read_azure_state()["rules"]), 5)
        self.assertTrue(all(rule["properties"]["enabled"] is False for rule in self._read_azure_state()["rules"]))
        self.assertTrue(any("deployFoundryScaffolding=false" in call for call in self._calls()))
        self.assertTrue(all("--wait" in call for call in self._calls() if call.startswith("provider register")))
        self.assertEqual(manifest["ai_services_name"], "agent365ais123456")
        self.assertTrue(manifest["ai_services_id"].startswith(RESOURCE_GROUP_ID))

        rerun = self._run(DEPLOY_SCRIPT)
        self.assertEqual(rerun.returncode, 0, rerun.stderr or rerun.stdout)
        self.assertIn("Verified owned rerun", rerun.stdout)
        group_creates = [call for call in self._calls() if call.startswith("group create ")]
        self.assertEqual(len(group_creates), 1)

    def test_enabled_rules_require_explicit_opt_in_on_later_runs(self):
        deployed = self._run(DEPLOY_SCRIPT, ENABLE_RULES="true")
        self.assertEqual(deployed.returncode, 0, deployed.stderr)
        self.assertTrue(all(rule["properties"]["enabled"] for rule in self._read_azure_state()["rules"]))
        self.log_path.write_text("")
        rerun = self._run(DEPLOY_SCRIPT)
        self.assertNotEqual(rerun.returncode, 0)
        self.assertIn("is active", rerun.stderr)
        self.assertEqual(self._mutations(self._calls()), [])

    def test_legacy_purge_flags_refuse_owned_and_absent_groups_without_mutations(self):
        deployed = self._run(DEPLOY_SCRIPT)
        self.assertEqual(deployed.returncode, 0, deployed.stderr or deployed.stdout)
        for exists in [True, False]:
            azure_state = self._read_azure_state()
            azure_state["rg_exists"] = exists
            self.state_path.write_text(json.dumps(azure_state), encoding="utf-8")
            start = len(self._calls())
            result = self._run(CLEANUP_SCRIPT, PURGE_KEYVAULT_NAME="foreign-vault", CONFIRM_KEYVAULT_PURGE="foreign-vault")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Automated Key Vault purge is no longer supported", result.stderr)
            self.assertEqual(self._calls()[start:], [])
            self.assertTrue(self.manifest_path.exists())

    def test_cleanup_previews_every_rule_and_reports_a_partial_inventory(self):
        deployed = self._run(DEPLOY_SCRIPT)
        self.assertEqual(deployed.returncode, 0, deployed.stderr or deployed.stdout)

        plan_start = len(self._calls())
        plan = self._run(CLEANUP_SCRIPT, PLAN_ONLY="true")
        self.assertEqual(plan.returncode, 0, plan.stderr or plan.stdout)
        self.assertEqual(self._mutations(self._calls()[plan_start:]), [])

        azure_state = self._read_azure_state()
        azure_state["rules"][4]["properties"]["description"] = "foreign rule"
        self.state_path.write_text(json.dumps(azure_state), encoding="utf-8")
        collision_start = len(self._calls())
        collision = self._run(CLEANUP_SCRIPT, PLAN_ONLY="true")
        self.assertNotEqual(collision.returncode, 0)
        self.assertIn("not owned by deployment", collision.stderr)
        self.assertEqual(self._mutations(self._calls()[collision_start:]), [])

        ownership = f"[Owner: {OWNER_MARKER}; Deployment: {DEPLOYMENT_ID}]"
        azure_state = self._read_azure_state()
        azure_state["rules"][4]["properties"]["description"] = f"Mock rule. {ownership}"
        self.state_path.write_text(json.dumps(azure_state), encoding="utf-8")

        # A previous manual cleanup removed two rules. Preview only the rest.
        azure_state["rules"] = azure_state["rules"][2:]
        self.state_path.write_text(json.dumps(azure_state), encoding="utf-8")
        receipt = self.manifest_path.read_bytes()
        partial = self._run(CLEANUP_SCRIPT, PLAN_ONLY="true", MOCK_PAGINATE_RULES="true")
        self.assertEqual(partial.returncode, 0, partial.stderr)
        self.assertIn('Matching rules present: 3', partial.stdout)
        self.assertEqual(self._mutations(self._calls()[plan_start:]), [])
        self.assertEqual(self._read_azure_state(), azure_state)
        self.assertEqual(self.manifest_path.read_bytes(), receipt)


if __name__ == "__main__":
    unittest.main()
