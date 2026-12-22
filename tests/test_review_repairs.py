import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ReviewRepairs(unittest.TestCase):
    def test_model_catalogue_rejects_deprecated_missing_and_incompatible_offers(self):
        module = load('model_preflight_test', ROOT / 'scripts/validate-model-selection.py')
        model = {'format': 'OpenAI', 'name': 'fixture-chat', 'version': '2026-01-01',
                 'lifecycleStatus': 'GenerallyAvailable', 'capabilities': {'chatCompletion': 'true'},
                 'skus': [{'name': 'Standard', 'capacity': {'minimum': 1, 'maximum': 50, 'step': 1}}]}
        module.validate_selection([{'model': model}], 'fixture-chat', '2026-01-01', 'Standard', 10)
        for change in ({'lifecycleStatus': 'Deprecated'}, {'capabilities': {}}, {'skus': []},
                       {'deprecation': {'inference': '2020-01-01T00:00:00Z'}}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                module.validate_selection([{'model': {**model, **change}}], 'fixture-chat', '2026-01-01', 'Standard', 10)
        with self.assertRaises(ValueError):
            module.validate_selection([{'model': model}], 'fixture-chat', '2026-01-01', 'Standard', 51)

    def test_null_or_missing_capacity_fields_use_the_defaults(self):
        # Azure CLI prints absent capacity fields as null, so a real catalogue entry looks like the first case.
        module = load('model_preflight_null_test', ROOT / 'scripts/validate-model-selection.py')
        for capacity in ({'minimum': None, 'maximum': 1000, 'step': None, 'default': 10, 'allowedValues': None},
                         {'maximum': 1000, 'default': 10}):
            model = {'format': 'OpenAI', 'name': 'fixture-chat', 'version': '2026-01-01',
                     'lifecycleStatus': 'GenerallyAvailable', 'capabilities': {'chatCompletion': 'true'},
                     'skus': [{'name': 'Standard', 'capacity': capacity}]}
            with self.subTest(capacity=capacity):
                module.validate_selection([{'model': model}], 'fixture-chat', '2026-01-01', 'Standard', 50)
                with self.assertRaises(ValueError):
                    module.validate_selection([{'model': model}], 'fixture-chat', '2026-01-01', 'Standard', 1001)

    def test_optional_resources_and_rules_are_off_by_default(self):
        main = (ROOT / 'infra/main.bicep').read_text()
        self.assertIn('param deployFoundryScaffolding bool = false', main)
        self.assertEqual(main.count('if (deployFoundryScaffolding)'), 9)
        self.assertIn('allowSharedKeyAccess: false', main)
        rules = (ROOT / 'infra/sentinel-rules.bicep').read_text()
        self.assertIn('param enableRules bool = false', rules)
        self.assertEqual(rules.count('enabled: enableRules'), 5)
        self.assertNotIn('enabled: true', rules)

    def test_mail_tool_is_simulated_and_returns_no_recipient_or_subject(self):
        tools = load('model_tool_outcome_test', ROOT / 'agent/tools.py')
        self.assertEqual(tools.send_email('test@example.invalid', 'fixture', 'test'),
                         {'simulated': True, 'sent': False, 'body_len': 4})

    def test_model_controlled_document_titles_are_literal_and_confined(self):
        tools = load('real_agent_tools_review', ROOT / 'agent/tools.py')
        for title in ('', '/etc/passwd', '../README', 'C:/x', '**/', 'rel*', None):
            with self.subTest(title=title):
                self.assertIn('error', tools.search_docs(title))
        self.assertEqual(tools.search_docs('release-notes')['title'], 'release-notes-TAMPERED')

    def test_billing_follows_infrastructure_and_local_dependency_checks(self):
        source = (ROOT / 'scripts/deploy-lab.sh').read_text()
        self.assertLess(source.index('validate-model-selection.py'), source.index('az group create'))
        self.assertLess(source.index('pip" install'), source.index('az group create'))
        self.assertLess(source.index('OPERATOR_OID='), source.index('az group create'))
        self.assertLess(source.index('AI_SERVICES_ENDPOINT="$(jq'), source.index('az security pricing create'))
        self.assertIn('defender_ai_prior_tier', source)

    def test_preview_blocks_are_read_only_and_receipt_precedes_group(self):
        import re
        blocks = re.findall(r'~~~bash(.*?)~~~', (ROOT / 'README.md').read_text().replace(chr(96)*3, '~~~'), re.S)
        for script in ('deploy-lab', 'cleanup'):
            previews = [block for block in blocks if 'PLAN_ONLY=true ./scripts/' + script in block]
            self.assertEqual(len(previews), 1)
            commands = [line for line in previews[0].splitlines() if line.strip() and not line.startswith('#')]
            self.assertEqual(commands, [f'PLAN_ONLY=true ./scripts/{script}.sh'])
        cleanups = [line.strip() for block in blocks for line in block.splitlines()
                    if 'scripts/cleanup.sh' in line and not line.lstrip().startswith('#')]
        self.assertEqual(cleanups, ['PLAN_ONLY=true ./scripts/cleanup.sh'])
        source = (ROOT / 'scripts/deploy-lab.sh').read_text()
        self.assertLess(source.index('record_phase group attempted'), source.index('az group create'))
        self.assertLess(source.index('record_phase billing attempted'), source.index('az security pricing create'))

    def test_shared_rule_deployment_name_is_owned_and_scoped(self):
        source = (ROOT / 'scripts/deploy-lab.sh').read_text()
        self.assertIn('--name "agent365-rules-${DEPLOYMENT_ID}"', source)
        self.assertIn('scope: workspace', (ROOT / 'infra/sentinel-rules.bicep').read_text())

    def test_rule_freshness_keeps_context_and_deduplicates_system_alerts(self):
        import re
        source = (ROOT / 'infra/sentinel-rules.bicep').read_text()
        queries = re.findall(r"query: replace\('''\n([\s\S]*?)\n'''", source)
        self.assertEqual(len(queries), 5)
        for query in queries:
            self.assertIn('FirstIngested=min(IngestedAt)', query)
            self.assertIn('by SystemAlertId', query)
            self.assertIn('coalesce(ingestion_time(), TimeGenerated)', query)
        self.assertIn('LastIngested > ago(5m)', queries[0])
        self.assertIn('LastIngested > ago(15m)', queries[2])

    def test_summary_names_the_volume_test_instead_of_promising_a_duration(self):
        # "all" excludes the 200-request wallet-attack scenario, whose run time
        # depends on the deployment's throughput.
        source = (ROOT / 'scripts/deploy-lab.sh').read_text()
        summary = source.split('cat <<SUMMARY', 1)[1].split('\nSUMMARY', 1)[0]
        self.assertIn('attacks/run_attack.py all', summary)
        self.assertIn('excludes the optional 200-request', summary)
        self.assertNotRegex(summary, r'takes ~?\d+ minutes?')
