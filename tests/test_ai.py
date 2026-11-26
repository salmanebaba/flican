import io
import json
import unittest
from contextlib import chdir
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch
from urllib.error import HTTPError

import yaml
from typer.testing import CliRunner

from dojo_support import create_run, finding
from state_support import isolated_state

from flican.cli.main import app
from flican.core.provenance import attest_run, load_attested_execution, scanner_profiles, utc_now
from flican.core.reports import save_report


class TestExplain(unittest.TestCase):
    def setUp(self):
        isolated_state(self)
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.project = self.root / "project"
        self.opener = self.enterContext(patch("flican.reporting.ai.build_opener")).return_value
        self.finding = finding(
            "trivy", rule_id="CVE-2099-1234", file_path="user/private-requirements.txt",
            description="private source text", package_name="example", package_version="1.0",
            fixed_version="1.1",
        )
        self.run, _ = create_run(self.project, scanner="trivy", findings=[self.finding])
        self.write_profile(model="flican-triage")

    def write_profile(self, project=None, **settings):
        config = {
            "schema_version": 1,
            "project": {"name": "test-project", "exclude": []},
            "ai": {"profiles": {"test": settings}},
        }
        ((project or self.project) / "flican.yaml").write_text(yaml.safe_dump(config))

    def answer(self, content=None):
        if content is None:
            content = json.dumps({
                "summary": "The scan found security issues.",
                "next_steps": ["Upgrade and rerun the scan."],
            })
        response = json.dumps({"choices": [{"message": {"content": content}}]}).encode()
        self.opener.open.side_effect = lambda *args, **kwargs: io.BytesIO(response)

    def invoke(self, run=None, position="1"):
        args = ["explain", str(run or self.run), "--profile", "test"]
        if position is not None:
            args.extend(["--finding", position])
        return CliRunner().invoke(app, args)

    def create_mixed_run(self):
        project = self.root / "mixed"
        run = project / ".flican/runs/mixed"
        scanners = ["semgrep", "gitleaks", "trivy", "checkov"]
        report = {
            "schema_version": 1,
            "scanners": scanners,
            "findings": [
                finding("gitleaks", rule_id="aws-access-token", Secret="private-secret-match"),
                finding("gitleaks", rule_id="github-pat"),
                finding("semgrep", rule_id="flican-python-eval", description="private source text"),
                self.finding,
                {**self.finding, "rule_id": "CVE-2099-5678"},
                finding("checkov", rule_id="CKV_AWS_53", severity_source="flican_policy"),
            ],
        }
        save_report(run / "reports/findings.json", json.dumps(report))
        profiles = scanner_profiles(project, scanners, set(), paths=[])
        attest_run(run, project, "mixed", utc_now(), profiles, {}, ["findings.json"])
        self.write_profile(project=project, model="flican-triage")
        return run

    def test_all_scanners_are_summarized_in_one_request_with_allowlisted_metadata(self):
        self.answer()
        result = self.invoke(run=self.create_mixed_run(), position=None)
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("Findings in selection: 6", result.stdout)
        self.assertEqual(result.stdout.count("AI summary"), 1)
        self.assertIn("AI suggestions for other scanners", result.stdout)
        self.opener.open.assert_called_once()
        payload = json.loads(self.opener.open.call_args.args[0].data)
        contexts = json.loads(payload["messages"][1]["content"])["findings"]
        self.assertEqual([context["finding_number"] for context in contexts], [1, 2, 3, 4, 5, 6])
        self.assertEqual(
            [context["rule_id"] for context in contexts],
            ["aws-access-token", "github-pat", "flican-python-eval", "CVE-2099-1234", "CVE-2099-5678", "CKV_AWS_53"],
        )
        self.assertEqual(contexts[0], {
            "finding_number": 1, "scanner": "gitleaks", "rule_id": "aws-access-token", "severity": "high",
        })
        self.assertEqual(contexts[2], {
            "finding_number": 3, "scanner": "semgrep", "rule_id": "flican-python-eval", "severity": "high",
        })
        self.assertEqual(contexts[-1], {
            "finding_number": 6, "scanner": "checkov", "rule_id": "CKV_AWS_53", "severity": "high",
            "framework": "terraform", "severity_source": "flican_policy",
        })
        self.assertNotIn("private-secret-match", result.output)

    def test_finding_option_selects_all_findings_from_scanner_number(self):
        self.answer()
        result = self.invoke(run=self.create_mixed_run(), position="3")
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("Findings in selection: 2", result.stdout)
        self.opener.open.assert_called_once()
        payload = json.loads(self.opener.open.call_args.args[0].data)
        contexts = json.loads(payload["messages"][1]["content"])["findings"]
        self.assertEqual([(context["finding_number"], context["scanner"]) for context in contexts],
                         [(4, "trivy"), (5, "trivy")])

    def test_summary_request_failure_reports_error_without_retrying(self):
        self.opener.open.side_effect = TimeoutError()
        result = self.invoke(run=self.create_mixed_run(), position=None)
        self.assertEqual(result.exit_code, 2, result.output)
        self.assertIn("Trivy remediation from scan report", result.stdout)
        self.assertNotIn("AI summary", result.stdout)
        self.assertIn("Cannot explain findings", result.stderr)
        self.assertIn("timed out", result.stderr)
        self.opener.open.assert_called_once()

    def test_completed_policy_block_only_sends_selected_dependency_metadata(self):
        self.answer()
        before = {path: path.read_bytes() for path in self.run.rglob("*") if path.is_file()}
        result = self.invoke()
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("AI summary (flican-triage)", result.stdout)
        self.assertIn("The scan found security issues.", result.stdout)
        self.assertIn("Reported fix 1.1 · CVE-2099-1234 (finding 1)", result.stdout)
        self.assertNotIn("Upgrade and rerun the scan.", result.stdout)
        self.opener.open.assert_called_once()
        request = self.opener.open.call_args.args[0]
        self.assertEqual(request.full_url, "http://127.0.0.1:4000/v1/chat/completions")
        self.assertEqual(request.get_method(), "POST")
        self.assertIsNone(request.get_header("Authorization"))
        payload = json.loads(request.data)
        self.assertEqual(payload["model"], "flican-triage")
        self.assertEqual(payload["max_tokens"], 1024)
        self.assertNotIn("response_format", payload)
        self.assertEqual(json.loads(payload["messages"][1]["content"]), {"findings": [{
            "finding_number": 1, "scanner": "trivy", "rule_id": "CVE-2099-1234",
            "package": "example", "installed_version": "1.0", "severity": "high", "fixed_version": "1.1",
        }]})
        self.assertEqual(before, {path: path.read_bytes() for path in self.run.rglob("*") if path.is_file()})

    def test_dependency_remediation_is_stable_with_different_model_answers(self):
        project = self.root / "priority"
        run, _ = create_run(project, scanner="trivy", findings=[
            self.finding,
            {**self.finding, "package_name": "priority", "rule_id": "CVE-2099-1000",
             "severity": "critical", "fixed_version": "1.4, 2.1"},
            {**self.finding, "package_name": "priority", "rule_id": "CVE-2099-1001",
             "severity": "medium", "fixed_version": None},
            {**self.finding, "package_name": "priority", "package_version": "2.0", "rule_id": "CVE-2099-1002",
             "severity": "low", "fixed_version": "2.1"},
        ])
        self.write_profile(project=project, model="flican-local")
        plans = []
        for summary, steps in (("First overview.", ["Upgrade to 99.0."]), ("Second overview.", [])):
            self.answer(json.dumps({"summary": summary, "next_steps": steps}))
            result = self.invoke(run=run)
            self.assertEqual(result.exit_code, 0, result.output)
            self.assertIn(summary, result.stdout)
            self.assertNotIn("Upgrade to 99.0", result.stdout)
            plans.append(result.stdout.split("\n\nAI summary", 1)[0])
        self.assertEqual(plans[0], plans[1])
        plan = plans[0]
        self.assertLess(plan.index("CRITICAL · priority 1.0"), plan.index("HIGH · example 1.0"))
        self.assertIn("LOW · priority 2.0", plan)
        self.assertIn("Reported fix 1.4, 2.1 · CVE-2099-1000 (finding 2)", plan)
        self.assertIn("No fixed version reported · CVE-2099-1001 (finding 3)", plan)

    def test_structured_profile_requests_the_summary_schema(self):
        self.write_profile(model="flican-local", structured_output=True)
        self.answer()
        result = self.invoke()
        self.assertEqual(result.exit_code, 0, result.output)
        self.opener.open.assert_called_once()
        payload = json.loads(self.opener.open.call_args.args[0].data)
        response_format = payload["response_format"]
        self.assertEqual(response_format["type"], "json_schema")
        self.assertTrue(response_format["json_schema"]["strict"])
        schema = response_format["json_schema"]["schema"]
        self.assertEqual(set(schema["required"]), {"summary", "next_steps"})
        self.assertFalse(schema["additionalProperties"])
        self.assertEqual(schema["properties"]["next_steps"]["maxItems"], 5)

    def test_structured_output_rejects_non_boolean_values_before_network(self):
        self.write_profile(model="flican-local", structured_output="true")
        result = self.invoke()
        self.assertEqual(result.exit_code, 2, result.output)
        self.assertIn("structured_output must be a boolean", result.stderr)
        self.opener.open.assert_not_called()

    def test_gateway_preserves_api_prefix_and_uses_only_its_configured_key(self):
        self.write_profile(
            model="flican-triage", base_url="https://models.example/team/v1/",
            allow_remote=True, api_key_env="LITELLM_API_KEY",
        )
        with patch.dict("os.environ", {"LITELLM_API_KEY": "", "OPENAI_API_KEY": "upstream-key"}):
            result = self.invoke()
        self.assertEqual(result.exit_code, 2, result.output)
        self.assertIn("Set a valid API key", result.stderr)
        self.opener.open.assert_not_called()
        with patch.dict("os.environ", {
            "LITELLM_API_KEY": "gateway-key", "FLICAN_LITELLM_TRUSTED_URL": "https://different.example/v1",
        }):
            result = self.invoke()
        self.assertEqual(result.exit_code, 2, result.output)
        self.assertIn("FLICAN_LITELLM_TRUSTED_URL", result.stderr)
        self.opener.open.assert_not_called()
        self.answer()
        with patch.dict("os.environ", {
            "LITELLM_API_KEY": "gateway-key",
            "FLICAN_LITELLM_TRUSTED_URL": "https://models.example/team/v1",
            "OPENAI_API_KEY": "upstream-key",
            "OPENAI_BASE_URL": "https://ignored.example",
        }):
            result = self.invoke()
        self.assertEqual(result.exit_code, 0, result.output)
        request = self.opener.open.call_args.args[0]
        self.assertEqual(request.full_url, "https://models.example/team/v1/chat/completions")
        self.assertEqual(request.get_header("Authorization"), "Bearer gateway-key")
        self.assertNotIn(b"gateway-key", request.data)
        self.assertNotIn(b"upstream-key", request.data)
        self.assertNotIn("gateway-key", result.output)

    def test_remote_and_invalid_endpoints_fail_before_network(self):
        for url, allow_remote, expected in (
            ("https://models.example/v1", False, "allow_remote: true"),
            ("http://models.example/v1", True, "require HTTPS"),
            ("https://token@models.example/v1", True, "Invalid AI profile base_url"),
            ("https://models.example/v1?api_key=secret", True, "Invalid AI profile base_url"),
            ("http://127.0.0.1.evil.example/v1", True, "require HTTPS"),
        ):
            with self.subTest(url=url):
                self.write_profile(model="model", base_url=url, allow_remote=allow_remote)
                result = self.invoke()
                self.assertEqual(result.exit_code, 2, result.output)
                self.assertIn(expected, result.stderr)
                self.assertNotIn(url, result.stderr)
        self.opener.open.assert_not_called()

    def test_uses_the_attested_projects_config_even_from_another_directory(self):
        other_project = self.root / "other-project"
        other_project.mkdir()
        self.write_profile(project=other_project, model="wrong-model")
        self.answer()
        with chdir(other_project):
            result = self.invoke()
        self.assertEqual(result.exit_code, 0, result.output)
        request = self.opener.open.call_args.args[0]
        self.assertEqual(json.loads(request.data)["model"], "flican-triage")

    def test_project_profile_rejects_literal_credentials_and_arbitrary_env_names(self):
        for reference in ("sk-synthetic-literal-key", "OPENAI_API_KEY"):
            with self.subTest(reference=reference):
                self.write_profile(model="flican-triage", api_key_env=reference)
                result = self.invoke()
                self.assertEqual(result.exit_code, 2, result.output)
                self.assertIn("api_key_env must name LITELLM_API_KEY", result.stderr)
                self.assertNotIn(reference, result.output)
        self.opener.open.assert_not_called()

    def test_rechecks_the_exact_report_used_for_explanation(self):
        def change_verified_report(run_path, store):
            manifest = load_attested_execution(run_path, store)
            report = run_path / "reports/findings.json"
            report.write_text(report.read_text().replace("example", "modified"))
            return manifest

        with patch("flican.core.provenance.load_attested_execution", side_effect=change_verified_report):
            result = self.invoke()
        self.assertEqual(result.exit_code, 2, result.output)
        self.assertIn("artifact integrity", result.stderr)
        self.opener.open.assert_not_called()

    def test_invalid_scanner_number_or_empty_selection_cannot_send_data(self):
        result = self.invoke(position="2")
        self.assertEqual(result.exit_code, 2, result.output)
        self.assertIn("Scanner number is out of range", result.stderr)
        other_run, _ = create_run(self.root / "other", findings=[])
        result = self.invoke(run=other_run)
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("No findings for scanner 1", result.stdout)
        result = self.invoke(run=other_run, position=None)
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("No findings in this run", result.stdout)
        self.opener.open.assert_not_called()

    def test_missing_fixed_version_and_fenced_answer(self):
        project = self.root / "unfixed"
        run, _ = create_run(project, scanner="trivy",
                            findings=[{**self.finding, "fixed_version": None}])
        self.write_profile(project=project, model="flican-triage")
        self.answer('```json\n{"summary":"Review the advisory.","next_steps":["Check vendor guidance."]}\n```')
        result = self.invoke(run=run)
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("Review the advisory.", result.stdout)
        payload = json.loads(self.opener.open.call_args.args[0].data)
        self.assertIsNone(json.loads(payload["messages"][1]["content"])["findings"][0]["fixed_version"])

    def test_provider_failures_exclude_body_from_diagnostics(self):
        self.answer(json.dumps({"summary": "bad\x1b]8;;text", "next_steps": ["Do this."]}))
        result = self.invoke()
        self.assertEqual(result.exit_code, 2, result.output)
        self.assertIn("invalid summary", result.stderr)
        self.assertNotIn("bad", result.output)
        self.opener.open = Mock(side_effect=HTTPError(
            "https://example.invalid", 429, "private HTTP diagnostic", {}, io.BytesIO(b"private body"),
        ))
        result = self.invoke()
        self.assertEqual(result.exit_code, 2, result.output)
        self.assertIn("HTTP 429", result.stderr)
        self.assertNotIn("private", result.output)
