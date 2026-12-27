#!/usr/bin/env python3
"""Unit tests for parrot-recon Python utilities (stdlib unittest only)."""

from __future__ import annotations

import http.client
import io
import json
import os
import socketserver
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest
import urllib.error
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "webdav"))
sys.path.insert(0, str(REPO_ROOT / "tools"))

import cloud_recon  # noqa: E402
import serve_results  # noqa: E402


class TestExportReports(unittest.TestCase):
    """Tests for tools/export_reports.py."""

    SCRIPT = str(REPO_ROOT / "tools" / "export_reports.py")

    def _populate_mock_results(self, results_dir: Path, domain: str) -> None:
        (results_dir / f"subdomains-{domain}.txt").write_text(
            f"api.{domain}\nwww.{domain}\n", encoding="utf-8"
        )
        (results_dir / f"{domain}-httpx.txt").write_text(
            f"https://www.{domain} [200]\n", encoding="utf-8"
        )
        (results_dir / f"{domain}-tcp-scan.nmap").write_text(
            "80/tcp open http nginx\n443/tcp open https nginx\n", encoding="utf-8"
        )
        (results_dir / f"nuclei-{domain}.txt").write_text(
            f"[cve-2023-1234] [http] [high] https://www.{domain}/admin\n",
            encoding="utf-8",
        )
        (results_dir / f"takeover-{domain}.txt").write_text(
            f"[ VULNERABLE ] - old.{domain} [ GitHub Pages ]\n", encoding="utf-8"
        )
        (results_dir / f"{domain}-cors.csv").write_text(
            "URL,Origin,ACAO,ACAC\n"
            f"https://api.{domain},https://evil.com,https://evil.com,true\n",
            encoding="utf-8",
        )
        (results_dir / f"{domain}-shcheck.txt").write_text(
            f"[*] Analyzing headers of https://www.{domain}\n"
            "[!] Missing security header: Content-Security-Policy\n",
            encoding="utf-8",
        )

    def test_single_domain_json_and_sarif(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            results_dir = Path(tmp)
            self._populate_mock_results(results_dir, "example.com")

            proc = subprocess.run(
                [
                    sys.executable,
                    self.SCRIPT,
                    "--domain",
                    "example.com",
                    "--results-dir",
                    str(results_dir),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)

            json_path = results_dir / "example.com-findings.json"
            sarif_path = results_dir / "example.com-findings.sarif"
            self.assertTrue(json_path.is_file(), "JSON report was not created")
            self.assertTrue(sarif_path.is_file(), "SARIF report was not created")

            report = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(report["target"], "example.com")
            self.assertEqual(report["summary"]["subdomains_count"], 2)
            self.assertEqual(report["summary"]["open_ports_count"], 2)
            self.assertEqual(report["summary"]["total_findings"], 4)
            self.assertEqual(report["summary"]["by_severity"]["high"], 3)
            self.assertEqual(report["summary"]["by_severity"]["low"], 1)

            sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(len(sarif["runs"]), 1)
            self.assertEqual(sarif["runs"][0]["tool"]["driver"]["name"], "parrot-recon")
            self.assertEqual(len(sarif["runs"][0]["results"]), 4)

    def test_aggregate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            results_dir = Path(tmp)
            self._populate_mock_results(results_dir, "alpha.example.com")
            self._populate_mock_results(results_dir, "beta.example.com")

            # Generate per-domain reports first in case --aggregate reads them
            for dom in ("alpha.example.com", "beta.example.com"):
                subprocess.run(
                    [
                        sys.executable,
                        self.SCRIPT,
                        "--domain",
                        dom,
                        "--results-dir",
                        str(results_dir),
                    ],
                    capture_output=True,
                    text=True,
                    check=True,
                )

            proc = subprocess.run(
                [
                    sys.executable,
                    self.SCRIPT,
                    "--results-dir",
                    str(results_dir),
                    "--aggregate",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)

            aggregate_candidates = [
                p
                for p in results_dir.glob("*.json")
                if p.name
                not in ("alpha.example.com-findings.json", "beta.example.com-findings.json")
            ]
            self.assertTrue(
                aggregate_candidates,
                f"Expected an aggregate JSON file in {list(results_dir.iterdir())}",
            )
            agg_text = aggregate_candidates[0].read_text(encoding="utf-8")
            self.assertIn("alpha.example.com", agg_text)
            self.assertIn("beta.example.com", agg_text)

    def test_diff(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base_dir = Path(tmp) / "baseline"
            curr_dir = Path(tmp) / "current"
            base_dir.mkdir()
            curr_dir.mkdir()

            self._populate_mock_results(base_dir, "example.com")
            self._populate_mock_results(curr_dir, "example.com")
            # Add a new subdomain and a new port in current
            with (curr_dir / "subdomains-example.com.txt").open("a", encoding="utf-8") as fh:
                fh.write("new.example.com\n")
            with (curr_dir / "example.com-tcp-scan.nmap").open("a", encoding="utf-8") as fh:
                fh.write("8443/tcp open https-alt\n")

            subprocess.run(
                [
                    sys.executable,
                    self.SCRIPT,
                    "--domain",
                    "example.com",
                    "--results-dir",
                    str(base_dir),
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            baseline_json = base_dir / "example.com-findings.json"

            proc = subprocess.run(
                [
                    sys.executable,
                    self.SCRIPT,
                    "--domain",
                    "example.com",
                    "--results-dir",
                    str(curr_dir),
                    "--diff",
                    str(baseline_json),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            combined_output = proc.stdout + "".join(
                p.read_text(encoding="utf-8") for p in curr_dir.glob("*diff*")
            )
            self.assertIn("new.example.com", combined_output)


class TestSendEmail(unittest.TestCase):
    """Tests for mailserver/sendemail.py --dry-run."""

    SCRIPT = str(REPO_ROOT / "mailserver" / "sendemail.py")

    def _clean_env(self) -> dict[str, str]:
        env = os.environ.copy()
        for key in (
            "SMTP_HOST",
            "SMTP_PORT",
            "SMTP_USER",
            "SMTP_PASS",
            "SMTP_FROM",
            "MAILGUN_API_KEY",
            "MAILGUN_DOMAIN",
            "MAIL_TO",
            "MAILGUN_TO",
        ):
            env.pop(key, None)
        return env

    def test_dry_run_smtp(self) -> None:
        env = self._clean_env()
        env["SMTP_HOST"] = "smtp.example.com"
        env["SMTP_PORT"] = "587"

        proc = subprocess.run(
            [
                sys.executable,
                self.SCRIPT,
                "--dry-run",
                "-d",
                "example.com",
                "-t",
                "WEB",
                "-m",
                "sec@example.com",
            ],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("Transport: SMTP smtp.example.com:587", proc.stdout)
        self.assertIn("To:        sec@example.com", proc.stdout)

    def test_dry_run_mailgun(self) -> None:
        env = self._clean_env()
        env["MAILGUN_API_KEY"] = "key-test-12345"
        env["MAILGUN_DOMAIN"] = "mg.example.com"

        proc = subprocess.run(
            [
                sys.executable,
                self.SCRIPT,
                "--dry-run",
                "-d",
                "example.com",
                "-t",
                "API",
                "-m",
                "sec@example.com",
            ],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("Transport: Mailgun", proc.stdout)
        self.assertIn("To:        sec@example.com", proc.stdout)


class _QuietHandler(serve_results.ResultsHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        pass


class _TestTCPServer(socketserver.TCPServer):
    allow_reuse_address = True


class TestServeResults(unittest.TestCase):
    """Tests for webdav/serve_results.py."""

    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.results_dir = Path(self.tmpdir.name) / "results"
        self.results_dir.mkdir()
        self.outside_file = Path(self.tmpdir.name) / "outside_secret.txt"
        self.outside_file.write_text("TOP_SECRET", encoding="utf-8")

        _QuietHandler.results_dir = str(self.results_dir)
        _QuietHandler.auth_token = None

        self.server = _TestTCPServer(("127.0.0.1", 0), _QuietHandler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        _QuietHandler.auth_token = None
        self.server.shutdown()
        self.server.server_close()
        self.tmpdir.cleanup()

    def _request(
        self, path: str, headers: dict[str, str] | None = None
    ) -> tuple[int, bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request("GET", path, headers=headers or {})
            resp = conn.getresponse()
            return resp.status, resp.read()
        finally:
            conn.close()

    def test_archive_filters_dotfiles_and_outside_symlinks(self) -> None:
        (self.results_dir / "visible.txt").write_text("ok", encoding="utf-8")
        (self.results_dir / ".hidden_file").write_text("secret", encoding="utf-8")
        hidden_dir = self.results_dir / ".hidden_dir"
        hidden_dir.mkdir()
        (hidden_dir / "nested.txt").write_text("secret", encoding="utf-8")
        (self.results_dir / "escape_link.txt").symlink_to(self.outside_file)

        status, body = self._request("/results-archive.tar.gz")
        self.assertEqual(status, 200)

        with tarfile.open(fileobj=io.BytesIO(body), mode="r:gz") as tar:
            names = tar.getnames()

        self.assertIn("visible.txt", names)
        self.assertNotIn(".hidden_file", names)
        self.assertNotIn(".hidden_dir/nested.txt", names)
        self.assertNotIn("escape_link.txt", names)

    def test_path_traversal_returns_403(self) -> None:
        status, _ = self._request("/../outside_secret.txt")
        self.assertEqual(status, 403)

    def test_token_auth_returns_401_without_token_and_200_with_token(self) -> None:
        _QuietHandler.auth_token = "test-secret-token"

        status_unauth, _ = self._request("/api/files")
        self.assertEqual(status_unauth, 401)

        status_bearer, _ = self._request(
            "/api/files", headers={"Authorization": "Bearer test-secret-token"}
        )
        self.assertEqual(status_bearer, 200)

        status_query, _ = self._request("/api/files?token=test-secret-token")
        self.assertEqual(status_query, 200)

    def test_screenshots_listing_and_raw_serving(self) -> None:
        shots_dir = self.results_dir / "screenshots-example.com"
        shots_dir.mkdir()
        png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
        (shots_dir / "home.png").write_bytes(png_bytes)
        (shots_dir / "ignore.txt").write_text("not-an-image", encoding="utf-8")

        status, body = self._request("/api/files")
        self.assertEqual(status, 200)
        entries = json.loads(body.decode("utf-8"))
        names = [e["name"] for e in entries]
        self.assertIn("screenshots-example.com/home.png", names)
        self.assertNotIn("screenshots-example.com/ignore.txt", names)

        status_raw, raw_body = self._request("/raw/screenshots-example.com/home.png")
        self.assertEqual(status_raw, 200)
        self.assertEqual(raw_body, png_bytes)

        status_trav, _ = self._request("/raw/../outside_secret.txt")
        self.assertEqual(status_trav, 403)


class TestParrotReconCLI(unittest.TestCase):
    """Tests for parrot-recon.sh CLI flags."""

    SCRIPT = str(REPO_ROOT / "parrot-recon.sh")

    def test_help_lists_threads_flag(self) -> None:
        proc = subprocess.run(
            ["bash", self.SCRIPT, "-h"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("-T, --threads", proc.stdout)
        self.assertIn("CLOUD", proc.stdout)

    def test_invalid_threads_zero_exits_nonzero(self) -> None:
        proc = subprocess.run(
            ["bash", self.SCRIPT, "-d", "example.com", "-t", "WEB", "-T", "0"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(proc.returncode, 0)


class TestCloudRecon(unittest.TestCase):
    """Tests for tools/cloud_recon.py and export_reports.py cloud integration."""

    EXPORT_SCRIPT = str(REPO_ROOT / "tools" / "export_reports.py")

    def test_bucket_classification_offline(self) -> None:
        import urllib.error

        class _FakeResp:
            def __init__(self, status: int) -> None:
                self.status = status

            def close(self) -> None:
                return None

        def fake_opener(req, timeout=4.0):  # noqa: ANN001
            url = req.full_url
            if "acme-assets.s3.amazonaws.com" in url:
                return _FakeResp(200)
            if "storage.googleapis.com/acme-backup/" in url:
                raise urllib.error.HTTPError(url, 403, "Forbidden", {}, None)
            if "acme-dev.blob.core.windows.net" in url:
                raise TimeoutError("timed out")
            raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)

        results = cloud_recon.scan_buckets("acme", threads=4, opener=fake_opener)
        self.assertEqual(len(results), 2)

        by_bucket = {(r["provider"], r["bucket"]): r for r in results}
        self.assertEqual(by_bucket[("AWS S3", "acme-assets")]["classification"], "PUBLIC/LISTABLE")
        self.assertEqual(by_bucket[("AWS S3", "acme-assets")]["status_code"], 200)
        self.assertEqual(by_bucket[("GCP Storage", "acme-backup")]["classification"], "EXISTS/PRIVATE")
        self.assertEqual(by_bucket[("GCP Storage", "acme-backup")]["status_code"], 403)

    def test_export_reports_parses_cloud_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            results_dir = Path(tmp)
            buckets = [
                {
                    "provider": "AWS S3",
                    "bucket": "example-assets",
                    "url": "https://example-assets.s3.amazonaws.com/",
                    "status_code": 200,
                    "classification": "PUBLIC/LISTABLE",
                },
                {
                    "provider": "GCP Storage",
                    "bucket": "example-backup",
                    "url": "https://storage.googleapis.com/example-backup/",
                    "status_code": 403,
                    "classification": "EXISTS/PRIVATE",
                },
            ]
            dns_fps = [
                {
                    "host": "www.example.com",
                    "record_type": "CNAME",
                    "value": "d111111abcdef8.cloudfront.net.",
                    "provider": "AWS CloudFront",
                }
            ]
            txt_path, json_path = cloud_recon.write_outputs(
                "example.com", "example", results_dir, buckets, dns_fps
            )
            self.assertTrue(txt_path.is_file())
            self.assertTrue(json_path.is_file())

            proc = subprocess.run(
                [
                    sys.executable,
                    self.EXPORT_SCRIPT,
                    "--domain",
                    "example.com",
                    "--results-dir",
                    str(results_dir),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)

            report = json.loads((results_dir / "example.com-findings.json").read_text(encoding="utf-8"))
            self.assertEqual(report["summary"]["total_findings"], 1)
            self.assertEqual(report["summary"]["by_severity"]["high"], 1)
            self.assertEqual(report["findings"][0]["tool"], "cloud_recon")
            self.assertEqual(report["findings"][0]["severity"], "high")
            self.assertIn("example-assets", report["findings"][0]["title"])

            sarif = json.loads((results_dir / "example.com-findings.sarif").read_text(encoding="utf-8"))
            self.assertEqual(len(sarif["runs"][0]["results"]), 1)
            self.assertEqual(sarif["runs"][0]["results"][0]["level"], "error")


class TestSecretsAndApi(unittest.TestCase):
    """Tests for tools/secrets_and_api.py and export_reports integration."""

    EXPORT_SCRIPT = str(REPO_ROOT / "tools" / "export_reports.py")

    def test_secret_masking_and_regex(self) -> None:
        sys.path.insert(0, str(REPO_ROOT / "tools"))
        try:
            import secrets_and_api
        finally:
            sys.path.pop(0)

        raw_token = "ghp_1234567890abcdefghijklmnopqrstuvwxyz"
        masked = secrets_and_api.mask_secret(raw_token)
        self.assertEqual(masked, "ghp_12...wxyz")
        self.assertNotIn(raw_token, masked)

        class _FakeResp:
            def __init__(self, status: int, body: bytes) -> None:
                self.status = status
                self._body = body
                self.headers = {"Content-Type": "application/javascript"}

            def read(self, _limit: int = -1) -> bytes:
                return self._body

            def __enter__(self) -> "_FakeResp":
                return self

            def __exit__(self, *_args: object) -> None:
                pass

        class _FakeOpener:
            def open(self, _req: object, timeout: float = 4.0) -> _FakeResp:
                del timeout
                return _FakeResp(200, f'const token = "{raw_token}";'.encode("utf-8"))

        findings = secrets_and_api.scan_js_url(
            "https://example.com/app.js", _FakeOpener(), {}
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["type"], "GitHub Token")
        self.assertEqual(findings[0]["masked_value"], "ghp_12...wxyz")

    def test_export_reports_parses_secrets_and_api_ai_json(self) -> None:
        sys.path.insert(0, str(REPO_ROOT / "tools"))
        try:
            import secrets_and_api
        finally:
            sys.path.pop(0)

        with tempfile.TemporaryDirectory() as tmp:
            results_dir = Path(tmp)
            secrets_txt, secrets_json = secrets_and_api.write_secrets_outputs(
                "example.com",
                results_dir,
                ["https://example.com/app.js"],
                [
                    {
                        "url": "https://example.com/app.js",
                        "status_code": 200,
                        "type": "GitHub Token",
                        "masked_value": "ghp_12...wxyz",
                    }
                ],
            )
            api_txt, api_json = secrets_and_api.write_api_ai_outputs(
                "example.com",
                results_dir,
                ["https://example.com"],
                [
                    {
                        "category": "graphql_introspection",
                        "base_url": "https://example.com",
                        "path": "/graphql",
                        "url": "https://example.com/graphql",
                        "status_code": 200,
                        "detail": "Introspection enabled (12 types)",
                    },
                    {
                        "category": "openapi_exposure",
                        "base_url": "https://example.com",
                        "path": "/openapi.json",
                        "url": "https://example.com/openapi.json",
                        "status_code": 200,
                        "detail": "Exposed spec (version: 3.0.1, paths: 5)",
                    },
                ],
            )
            self.assertTrue(secrets_txt.is_file() and secrets_json.is_file())
            self.assertTrue(api_txt.is_file() and api_json.is_file())
            self.assertNotIn("ghp_1234567890", secrets_txt.read_text(encoding="utf-8"))

            proc = subprocess.run(
                [
                    sys.executable,
                    self.EXPORT_SCRIPT,
                    "--domain",
                    "example.com",
                    "--results-dir",
                    str(results_dir),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)

            report = json.loads((results_dir / "example.com-findings.json").read_text(encoding="utf-8"))
            self.assertEqual(report["summary"]["total_findings"], 3)
            self.assertEqual(report["summary"]["by_severity"]["high"], 2)
            self.assertEqual(report["summary"]["by_severity"]["medium"], 1)
            tools = {f["tool"] for f in report["findings"]}
            self.assertEqual(tools, {"secrets_and_api"})

            sarif = json.loads((results_dir / "example.com-findings.sarif").read_text(encoding="utf-8"))
            self.assertEqual(len(sarif["runs"][0]["results"]), 3)


class TestHacktricksChecks(unittest.TestCase):
    """Tests for tools/hacktricks_checks.py and export_reports integration."""

    EXPORT_SCRIPT = str(REPO_ROOT / "tools" / "export_reports.py")

    def test_param_bucketing(self) -> None:
        import hacktricks_checks

        with tempfile.TemporaryDirectory() as tmp:
            results_dir = Path(tmp)
            (results_dir / "example.com-crawl-urls.txt").write_text(
                "https://example.com/item?id=10&sort=asc\n"
                "https://example.com/search?q=hello\n"
                "https://example.com/static/app.js\n",
                encoding="utf-8",
            )
            (results_dir / "example.com-dork-urls.txt").write_text(
                "https://example.com/fetch?url=https://a.test\n"
                "https://example.com/view?file=readme.txt&template=main\n",
                encoding="utf-8",
            )
            (results_dir / "example.com-live-urls.txt").write_text(
                "https://example.com/login?next=/dashboard [200]\n"
                "https://example.com/item?id=10&sort=asc\n",
                encoding="utf-8",
            )

            counts = hacktricks_checks.bucket_urls_by_params("example.com", results_dir)
            self.assertEqual(counts["sqli"], 2)  # item?id=10&sort=asc, search?q=hello
            self.assertEqual(counts["xss"], 3)  # search?q=, fetch?url=, login?next=
            self.assertEqual(counts["ssrf"], 2)  # fetch?url=, login?next=
            self.assertEqual(counts["lfi"], 1)  # view?file=&template=
            self.assertEqual(counts["redirect"], 2)  # fetch?url=, login?next=
            self.assertEqual(counts["idor"], 1)  # item?id=10&sort=asc

            sqli_lines = (results_dir / "example.com-params-sqli.txt").read_text(
                encoding="utf-8"
            ).splitlines()
            self.assertEqual(
                sqli_lines,
                [
                    "https://example.com/item?id=10&sort=asc",
                    "https://example.com/search?q=hello",
                ],
            )
            lfi_lines = (results_dir / "example.com-params-lfi.txt").read_text(
                encoding="utf-8"
            ).splitlines()
            self.assertEqual(
                lfi_lines,
                ["https://example.com/view?file=readme.txt&template=main"],
            )

    def test_spf_dmarc_and_axfr_parsing(self) -> None:
        import hacktricks_checks

        spf_bad = hacktricks_checks.audit_spf_records(
            "example.com", ["v=spf1 include:_spf.google.com +all"]
        )
        self.assertEqual(len(spf_bad), 1)
        self.assertEqual(spf_bad[0]["title"], "Permissive SPF Record (+all)")

        spf_ok = hacktricks_checks.audit_spf_records(
            "example.com", ["v=spf1 include:_spf.google.com ~all"]
        )
        self.assertEqual(spf_ok, [])

        dmarc_missing = hacktricks_checks.audit_dmarc_records("example.com", [])
        self.assertEqual(len(dmarc_missing), 1)
        self.assertEqual(dmarc_missing[0]["title"], "Missing DMARC Record")

        dmarc_none = hacktricks_checks.audit_dmarc_records(
            "example.com", ["v=DMARC1; p=none; rua=mailto:dmarc@example.com"]
        )
        self.assertEqual(len(dmarc_none), 1)
        self.assertEqual(dmarc_none[0]["title"], "Permissive DMARC Policy (p=none)")

        dmarc_strict = hacktricks_checks.audit_dmarc_records(
            "example.com", ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"]
        )
        self.assertEqual(dmarc_strict, [])

        axfr_hit = hacktricks_checks.audit_axfr_output(
            "example.com",
            "ns1.example.com",
            "example.com.\t3600\tIN\tSOA\tns1.example.com. hostmaster.example.com. 1 2 3 4 5\n"
            "www.example.com.\t3600\tIN\tA\t93.184.216.34\n",
        )
        self.assertIsNotNone(axfr_hit)
        self.assertEqual(axfr_hit["category"], "dns_axfr")

        axfr_fail = hacktricks_checks.audit_axfr_output(
            "example.com", "ns1.example.com", "; Transfer failed.\n"
        )
        self.assertIsNone(axfr_fail)

    def test_sensitive_file_and_cache_probe_with_fake_opener(self) -> None:
        import hacktricks_checks

        class _FakeResp:
            def __init__(self, status: int, body: bytes, headers: dict[str, str] | None = None) -> None:
                self.status = status
                self._body = body
                self.headers = headers or {}

            def read(self, _limit: int = -1) -> bytes:
                return self._body

            def __enter__(self) -> "_FakeResp":
                return self

            def __exit__(self, *_args: object) -> None:
                pass

        class _FakeOpener:
            def open(self, req: object, timeout: float = 4.0) -> _FakeResp:
                del timeout
                url = getattr(req, "full_url", "")
                req_headers = {k.lower(): v for k, v in getattr(req, "headers", {}).items()}
                if url.endswith("/.git/HEAD"):
                    return _FakeResp(200, b"ref: refs/heads/main\n")
                if url.endswith("/.env"):
                    return _FakeResp(200, b"APP_ENV=production\nAPP_KEY=base64:secret\n")
                if url.endswith("/.well-known/openid-configuration"):
                    return _FakeResp(200, b'{"issuer": "https://example.com"}')
                if url.endswith("/robots.txt"):
                    return _FakeResp(200, b"User-agent: *\nDisallow: /admin\n")
                if url.endswith("/crossdomain.xml"):
                    return _FakeResp(200, b'<cross-domain-policy><allow-access-from domain="*"/></cross-domain-policy>')
                if url.endswith("firebaseio.com/.json"):
                    return _FakeResp(200, b'{"users": {"1": "alice"}}')
                if url.endswith("/") and req_headers.get("x-forwarded-host") == "parrot-canary.example":
                    return _FakeResp(
                        200,
                        b"<html><script src='https://parrot-canary.example/app.js'></script></html>",
                        headers={"X-Cache": "HIT"},
                    )
                if "api.github.com" in url:
                    raise urllib.error.HTTPError(url, 403, "Forbidden", {}, None)
                return _FakeResp(404, b"Not Found")

        opener = _FakeOpener()
        findings = hacktricks_checks.probe_base_url("https://example.com", opener, {})
        titles = {f["title"] for f in findings}
        self.assertIn("Exposed .git/HEAD", titles)
        self.assertIn("Exposed .env File", titles)
        self.assertIn("OpenID Configuration Exposed", titles)
        self.assertIn("robots.txt Disallow Entries", titles)
        self.assertIn("Permissive crossdomain.xml (Wildcard)", titles)
        self.assertIn("Potential Unkeyed Cache Poisoning (X-Forwarded-Host)", titles)

        fb = hacktricks_checks.probe_firebase_rtdb("example.com", opener, {})
        self.assertIsNotNone(fb)
        self.assertEqual(fb["category"], "cloud_firebase")

        gh = hacktricks_checks.search_github_leaks("example.com", opener, token="fake-token")
        self.assertEqual(gh, [])

    def test_export_reports_parses_hacktricks_json(self) -> None:
        import hacktricks_checks

        with tempfile.TemporaryDirectory() as tmp:
            results_dir = Path(tmp)
            findings = [
                {
                    "category": "sensitive_file",
                    "severity": "high",
                    "title": "Exposed .git/HEAD",
                    "target": "https://example.com/.git/HEAD",
                    "detail": "Git repository metadata exposed (ref: refs/heads/main)",
                },
                {
                    "category": "dns_email",
                    "severity": "medium",
                    "title": "Missing DMARC Record",
                    "target": "_dmarc.example.com",
                    "detail": "No v=DMARC1 TXT record found at _dmarc.example.com",
                },
            ]
            txt_path, json_path = hacktricks_checks.write_outputs(
                "example.com",
                results_dir,
                {"sqli": 1, "xss": 0, "ssrf": 0, "lfi": 0, "redirect": 0, "idor": 1},
                findings,
            )
            self.assertTrue(txt_path.is_file())
            self.assertTrue(json_path.is_file())

            proc = subprocess.run(
                [
                    sys.executable,
                    self.EXPORT_SCRIPT,
                    "--domain",
                    "example.com",
                    "--results-dir",
                    str(results_dir),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)

            report = json.loads((results_dir / "example.com-findings.json").read_text(encoding="utf-8"))
            self.assertEqual(report["summary"]["total_findings"], 2)
            self.assertEqual(report["summary"]["by_severity"]["high"], 1)
            self.assertEqual(report["summary"]["by_severity"]["medium"], 1)
            self.assertEqual({f["tool"] for f in report["findings"]}, {"hacktricks_checks"})

            sarif = json.loads((results_dir / "example.com-findings.sarif").read_text(encoding="utf-8"))
            self.assertEqual(len(sarif["runs"][0]["results"]), 2)


class TestAdvancedWebChecks(unittest.TestCase):
    """Tests for tools/advanced_web_checks.py."""

    EXPORT_SCRIPT = str(REPO_ROOT / "tools" / "export_reports.py")

    def test_oauth_redirect_uri_canary_and_missing_state(self) -> None:
        import advanced_web_checks

        class _FakeResp:
            def __init__(self, status: int, body: bytes, headers: dict[str, str] | None = None) -> None:
                self.status = status
                self._body = body
                self.headers = headers or {}

            def read(self, _limit: int = -1) -> bytes:
                return self._body

            def __enter__(self) -> "_FakeResp":
                return self

            def __exit__(self, *_args: object) -> None:
                pass

        class _FakeOpener:
            def open(self, req: object, timeout: float = 4.0) -> _FakeResp:
                del timeout
                url = getattr(req, "full_url", "")
                if url.endswith("/.well-known/openid-configuration"):
                    return _FakeResp(
                        200,
                        b'{"authorization_endpoint": "https://example.com/oauth/authorize"}',
                    )
                if url.endswith("/.well-known/oauth-authorization-server"):
                    return _FakeResp(
                        200,
                        b'{"authorization_endpoint": "https://example.com/oauth2/auth"}',
                    )
                if url.startswith("https://example.com/oauth/authorize?"):
                    raise urllib.error.HTTPError(
                        url,
                        302,
                        "Found",
                        {"Location": "https://evil.parrot-canary.example/cb?code=abc"},
                        None,
                    )
                if url.startswith("https://example.com/oauth2/auth?"):
                    return _FakeResp(200, b"<html>Login</html>")
                return _FakeResp(404, b"Not Found")

        opener = _FakeOpener()
        findings = advanced_web_checks.audit_oauth_oidc("https://example.com", opener, opener, {})
        titles = {f["title"] for f in findings}
        self.assertIn("OAuth/OIDC Open Redirect via redirect_uri", titles)
        self.assertIn("OAuth/OIDC Authorization Endpoint Accepts Missing state", titles)

    def test_ssti_baseline_diffing(self) -> None:
        import advanced_web_checks

        class _FakeResp:
            def __init__(self, status: int, body: bytes) -> None:
                self.status = status
                self._body = body
                self.headers = {}

            def read(self, _limit: int = -1) -> bytes:
                return self._body

            def __enter__(self) -> "_FakeResp":
                return self

            def __exit__(self, *_args: object) -> None:
                pass

        class _FakeOpener:
            def open(self, req: object, timeout: float = 4.0) -> _FakeResp:
                del timeout
                url = getattr(req, "full_url", "")
                if "vuln=1" in url:
                    return _FakeResp(200, b"Hello world")
                if "vuln=%7B%7B7%2A7%7D%7D" in url:
                    return _FakeResp(200, b"Hello 49")
                if "safe=1" in url:
                    return _FakeResp(200, b"Page 49 of 100")
                if "safe=%7B%7B7%2A7%7D%7D" in url or "safe=%24%7B7%2A7%7D" in url:
                    return _FakeResp(200, b"Page 49 of 100")
                return _FakeResp(200, b"ok")

        opener = _FakeOpener()
        vuln_findings = advanced_web_checks.check_ssti_and_proto_pollution(
            "https://example.com/render?vuln=1", opener, {}
        )
        self.assertEqual(len(vuln_findings), 1)
        self.assertEqual(vuln_findings[0]["category"], "ssti")

        safe_findings = advanced_web_checks.check_ssti_and_proto_pollution(
            "https://example.com/render?safe=1", opener, {}
        )
        self.assertEqual(safe_findings, [])

    def test_export_reports_parses_advanced_web_json(self) -> None:
        import advanced_web_checks

        with tempfile.TemporaryDirectory() as tmp:
            results_dir = Path(tmp)
            findings = [
                {
                    "category": "oauth_oidc",
                    "severity": "high",
                    "title": "OAuth/OIDC Open Redirect via redirect_uri",
                    "target": "https://example.com/oauth/authorize",
                    "detail": "Redirected to evil.parrot-canary.example",
                },
                {
                    "category": "ssti",
                    "severity": "high",
                    "title": "Potential Server-Side Template Injection (SSTI)",
                    "target": "https://example.com/render?name={{7*7}}",
                    "detail": "Evaluated to 49",
                },
            ]
            txt_path, json_path = advanced_web_checks.write_outputs(
                "example.com", results_dir, findings
            )
            self.assertTrue(txt_path.is_file())
            self.assertTrue(json_path.is_file())

            proc = subprocess.run(
                [
                    sys.executable,
                    self.EXPORT_SCRIPT,
                    "--domain",
                    "example.com",
                    "--results-dir",
                    str(results_dir),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            report = json.loads((results_dir / "example.com-findings.json").read_text(encoding="utf-8"))
            self.assertEqual(report["summary"]["total_findings"], 2)
            self.assertEqual(report["summary"]["by_severity"]["high"], 2)
            self.assertEqual({f["tool"] for f in report["findings"]}, {"advanced_web_checks"})


class TestNetworkEnum(unittest.TestCase):
    """Tests for tools/network_enum.py."""

    EXPORT_SCRIPT = str(REPO_ROOT / "tools" / "export_reports.py")

    def test_port_parsing_nmap_and_naabu(self) -> None:
        import network_enum

        with tempfile.TemporaryDirectory() as tmp:
            results_dir = Path(tmp)
            (results_dir / "example.com-tcp-scan.nmap").write_text(
                "Nmap scan report for mail.example.com\n"
                "25/tcp open smtp Postfix smtpd\n"
                "445/tcp open microsoft-ds\n",
                encoding="utf-8",
            )
            (results_dir / "example.com-udp-scan.nmap").write_text(
                "Nmap scan report for ns1.example.com\n"
                "161/udp open snmp\n",
                encoding="utf-8",
            )
            (results_dir / "example.com-naabu.txt").write_text(
                "ldap.example.com:389\n"
                "mail.example.com:25\n",
                encoding="utf-8",
            )

            services = network_enum.parse_open_services(results_dir, "example.com")
            self.assertIn(("mail.example.com", 25, "tcp"), services)
            self.assertIn(("mail.example.com", 445, "tcp"), services)
            self.assertIn(("ns1.example.com", 161, "udp"), services)
            self.assertIn(("ldap.example.com", 389, "tcp"), services)
            self.assertEqual(services.count(("mail.example.com", 25, "tcp")), 1)

    def test_local_mock_smtp_socket(self) -> None:
        import network_enum

        class _MockSMTPHandler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                self.request.sendall(b"220 mock.example.com ESMTP Postfix\r\n")
                buf = b""
                while True:
                    chunk = self.request.recv(1024)
                    if not chunk:
                        break
                    buf += chunk
                    while b"\r\n" in buf:
                        line, buf = buf.split(b"\r\n", 1)
                        cmd = line.decode("ascii", errors="replace").upper()
                        if cmd.startswith("EHLO"):
                            self.request.sendall(b"250-mock.example.com\r\n250 SIZE 10240000\r\n")
                        elif cmd.startswith("VRFY"):
                            self.request.sendall(b"250 2.1.5 postmaster@example.com\r\n")
                        elif cmd.startswith("QUIT"):
                            self.request.sendall(b"221 2.0.0 Bye\r\n")
                            return

        server = socketserver.TCPServer(("127.0.0.1", 0), _MockSMTPHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            findings = network_enum.probe_smtp("127.0.0.1", port, timeout=2.0)
        finally:
            server.shutdown()
            server.server_close()

        titles = {f["title"] for f in findings}
        self.assertIn("SMTP Service Banner", titles)
        self.assertIn("SMTP VRFY Command Enabled", titles)

    def test_snmp_packet_builder_and_parser(self) -> None:
        import network_enum

        req = network_enum.build_snmp_v1_get_request("public", request_id=42)
        self.assertTrue(req.startswith(b"\x30"))
        self.assertIn(b"public", req)
        self.assertIn(b"\x06\x08\x2b\x06\x01\x02\x01\x01\x01\x00", req)

        # Construct a valid SNMPv1 GetResponse for sysDescr.0 = "Linux mock-router"
        sys_descr = b"Linux mock-router"
        varbind = network_enum._ber_tlv(
            0x30,
            network_enum._ber_oid(network_enum.SYS_DESCR_OID)
            + network_enum._ber_tlv(0x04, sys_descr),
        )
        vbl = network_enum._ber_tlv(0x30, varbind)
        pdu = network_enum._ber_tlv(
            0xA2,
            network_enum._ber_int(42)
            + network_enum._ber_int(0)
            + network_enum._ber_int(0)
            + vbl,
        )
        resp = network_enum._ber_tlv(
            0x30,
            network_enum._ber_int(0)
            + network_enum._ber_tlv(0x04, b"public")
            + pdu,
        )

        parsed = network_enum.parse_snmp_v1_get_response(resp)
        self.assertEqual(parsed, ("public", "Linux mock-router"))

    def test_export_reports_parses_net_services_json(self) -> None:
        import network_enum

        with tempfile.TemporaryDirectory() as tmp:
            results_dir = Path(tmp)
            findings = [
                {
                    "category": "snmp",
                    "severity": "medium",
                    "title": "SNMPv1 Default Community String (public)",
                    "target": "192.0.2.10:161/udp",
                    "detail": "sysDescr.0=Linux mock-router",
                },
                {
                    "category": "smtp",
                    "severity": "low",
                    "title": "SMTP VRFY Command Enabled",
                    "target": "192.0.2.10:25/tcp",
                    "detail": "VRFY postmaster returned: 250 2.1.5 ok",
                },
            ]
            txt_path, json_path = network_enum.write_outputs(
                "example.com", results_dir, findings
            )
            self.assertTrue(txt_path.is_file())
            self.assertTrue(json_path.is_file())

            proc = subprocess.run(
                [
                    sys.executable,
                    self.EXPORT_SCRIPT,
                    "--domain",
                    "example.com",
                    "--results-dir",
                    str(results_dir),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            report = json.loads((results_dir / "example.com-findings.json").read_text(encoding="utf-8"))
            self.assertEqual(report["summary"]["total_findings"], 2)
            self.assertEqual(report["summary"]["by_severity"]["medium"], 1)
            self.assertEqual(report["summary"]["by_severity"]["low"], 1)
            self.assertEqual({f["tool"] for f in report["findings"]}, {"network_enum"})

    def test_local_mock_ftp_redis_and_docker_probes(self) -> None:
        import http.server
        import network_enum

        class _MockFTPHandler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                self.request.sendall(b"220 mock FTP server ready\r\n")
                buf = b""
                while True:
                    chunk = self.request.recv(1024)
                    if not chunk:
                        break
                    buf += chunk
                    while b"\r\n" in buf:
                        line, buf = buf.split(b"\r\n", 1)
                        cmd = line.decode("ascii", errors="replace").upper()
                        if cmd.startswith("USER "):
                            self.request.sendall(b"331 Please specify the password.\r\n")
                        elif cmd.startswith("PASS "):
                            self.request.sendall(b"230 Login successful.\r\n")
                        elif cmd.startswith("QUIT"):
                            self.request.sendall(b"221 Goodbye.\r\n")
                            return

        class _MockRedisHandler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                data = self.request.recv(1024)
                if b"PING" in data.upper():
                    self.request.sendall(b"+PONG\r\n")

        class _MockDockerHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if self.path == "/version":
                    body = json.dumps({"ApiVersion": "1.43", "Version": "24.0.7"}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self.send_response(404)
                    self.end_headers()

            def log_message(self, format: str, *args: object) -> None:
                pass

        ftp_srv = _TestTCPServer(("127.0.0.1", 0), _MockFTPHandler)
        redis_srv = _TestTCPServer(("127.0.0.1", 0), _MockRedisHandler)
        docker_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockDockerHandler)

        servers = [ftp_srv, redis_srv, docker_srv]
        for srv in servers:
            threading.Thread(target=srv.serve_forever, daemon=True).start()

        try:
            ftp_findings = network_enum.probe_ftp("127.0.0.1", ftp_srv.server_address[1], timeout=2.0)
            redis_findings = network_enum.probe_redis("127.0.0.1", redis_srv.server_address[1], timeout=2.0)
            docker_findings = network_enum.probe_docker_api("127.0.0.1", docker_srv.server_address[1], timeout=2.0)
        finally:
            for srv in servers:
                srv.shutdown()
                srv.server_close()

        self.assertTrue(
            any(f["severity"] == "high" and "Anonymous FTP" in f["title"] for f in ftp_findings),
            ftp_findings,
        )
        self.assertEqual(len(redis_findings), 1)
        self.assertEqual(redis_findings[0]["severity"], "high")
        self.assertIn("Unauthenticated Redis", redis_findings[0]["title"])

        self.assertEqual(len(docker_findings), 1)
        self.assertEqual(docker_findings[0]["severity"], "critical")
        self.assertIn("Unauthenticated Docker API", docker_findings[0]["title"])

    def test_manual_commands_and_extra_http_urls_generation(self) -> None:
        import network_enum

        with tempfile.TemporaryDirectory() as tmp:
            results_dir = Path(tmp)
            (results_dir / "example.com-tcp-scan.nmap").write_text(
                "Nmap scan report for app.example.com\n"
                "21/tcp open ftp\n"
                "22/tcp open ssh\n"
                "80/tcp open http nginx\n"
                "443/tcp open https nginx\n"
                "3000/tcp open ppp\n"
                "6379/tcp open redis\n"
                "8443/tcp open ssl/http\n"
                "9099/tcp open http-proxy\n",
                encoding="utf-8",
            )
            (results_dir / "example.com-udp-scan.nmap").write_text(
                "Nmap scan report for ns1.example.com\n"
                "161/udp open snmp\n",
                encoding="utf-8",
            )

            services = network_enum.parse_open_services(results_dir, "example.com")
            details = network_enum.parse_open_service_details(results_dir, "example.com")
            manual_path = network_enum.write_manual_commands("example.com", results_dir, services, details)
            extra_urls_path = network_enum.write_extra_http_urls("example.com", results_dir, services, details)

            manual_text = manual_path.read_text(encoding="utf-8")
            self.assertIn("ftp app.example.com 21", manual_text)
            self.assertIn("ssh -v -p 22 app.example.com", manual_text)
            self.assertIn("redis-cli -h app.example.com -p 6379 ping", manual_text)
            self.assertIn("snmpwalk -v2c -c public ns1.example.com:161", manual_text)

            extra_urls = extra_urls_path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(
                extra_urls,
                [
                    "http://app.example.com:3000",
                    "https://app.example.com:8443",
                    "http://app.example.com:9099",
                ],
            )


class TestPatternHighlighter(unittest.TestCase):
    """Tests for tools/pattern_highlighter.py."""

    SCRIPT = str(REPO_ROOT / "tools" / "pattern_highlighter.py")

    def test_extracts_and_deduplicates_high_signal_patterns(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            results_dir = Path(tmp)
            (results_dir / "nuclei-example.com.txt").write_text(
                "[CVE-2023-1234] [CRITICAL] https://example.com/api\n"
                "[CVE-2023-1234] [CRITICAL] https://example.com/api\n"
                "info: benign status line\n",
                encoding="utf-8",
            )
            (results_dir / "example.com-net-services.txt").write_text(
                "[HIGH] [redis] Unauthenticated Redis | 127.0.0.1:6379/tcp | PING returned +PONG\n"
                "[MEDIUM] [memcached] Exposed Memcached | 127.0.0.1:11211/tcp | exposed stats\n"
                "[LOW] [smtp] VRFY returned 250 ok\n"
                "SNMPv1 community public\n",
                encoding="utf-8",
            )
            # Excluded files must not be scanned
            (results_dir / "example.com-findings.json").write_text(
                '{"title": "CRITICAL SHOULD_BE_EXCLUDED"}\n',
                encoding="utf-8",
            )
            (results_dir / "example.com-patterns.txt").write_text(
                "CRITICAL OLD_PATTERN_SHOULD_BE_OVERWRITTEN\n",
                encoding="utf-8",
            )

            proc = subprocess.run(
                [
                    sys.executable,
                    self.SCRIPT,
                    "--domain",
                    "example.com",
                    "--results-dir",
                    str(results_dir),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)

            patterns_path = results_dir / "example.com-patterns.txt"
            self.assertTrue(patterns_path.is_file())
            content = patterns_path.read_text(encoding="utf-8")

            self.assertIn("## nuclei-example.com.txt (1)", content)
            self.assertIn("## example.com-net-services.txt (4)", content)
            self.assertEqual(content.count("CVE-2023-1234"), 1)
            self.assertIn("Unauthenticated Redis", content)
            self.assertIn("Exposed Memcached", content)
            self.assertIn("VRFY returned 250 ok", content)
            self.assertIn("SNMPv1 community public", content)
            self.assertNotIn("benign status line", content)
            self.assertNotIn("SHOULD_BE_EXCLUDED", content)
            self.assertNotIn("OLD_PATTERN_SHOULD_BE_OVERWRITTEN", content)


class TestCveLookup(unittest.TestCase):
    """Tests for tools/cve_lookup.py and export_reports integration."""

    EXPORT_SCRIPT = str(REPO_ROOT / "tools" / "export_reports.py")

    def test_extract_versions_from_httpx_and_nmap(self) -> None:
        import cve_lookup

        with tempfile.TemporaryDirectory() as tmp:
            results_dir = Path(tmp)
            (results_dir / "example.com-httpx.txt").write_text(
                "https://example.com [200] [Apache/2.4.49,PHP/7.4.3]\n",
                encoding="utf-8",
            )
            (results_dir / "example.com-tcp-scan.nmap").write_text(
                "Nmap scan report for 192.0.2.10\n"
                "22/tcp open  ssh     OpenSSH 8.2p1 Ubuntu 4ubuntu0.5\n",
                encoding="utf-8",
            )

            detected = cve_lookup.collect_detected_versions(results_dir, "example.com")
            pairs = {(d["software"], d["version"]) for d in detected}
            self.assertIn(("OpenSSH", "8.2p1"), pairs)
            self.assertIn(("Apache", "2.4.49"), pairs)
            self.assertIn(("PHP", "7.4.3"), pairs)

    def test_query_nvd_and_export_reports(self) -> None:
        import cve_lookup

        nvd_payload = {
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2021-41773",
                        "descriptions": [
                            {"lang": "en", "value": "Path traversal in Apache HTTP Server 2.4.49."}
                        ],
                        "metrics": {
                            "cvssMetricV31": [
                                {"cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH"}}
                            ]
                        },
                    }
                }
            ]
        }

        class _FakeResp:
            status = 200

            def read(self, _limit: int = -1) -> bytes:
                return json.dumps(nvd_payload).encode("utf-8")

            def __enter__(self) -> "_FakeResp":
                return self

            def __exit__(self, *_args: object) -> None:
                pass

        class _FakeOpener:
            def open(self, _req: object, timeout: float = 5.0) -> _FakeResp:
                del timeout
                return _FakeResp()

        with tempfile.TemporaryDirectory() as tmp:
            results_dir = Path(tmp)
            (results_dir / "example.com-httpx.txt").write_text(
                "https://example.com [200] [Apache/2.4.49]\n",
                encoding="utf-8",
            )
            detected, findings = cve_lookup.run_cve_lookup(
                "example.com", results_dir, opener=_FakeOpener()
            )
            self.assertEqual(len(detected), 1)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["cve_id"], "CVE-2021-41773")
            self.assertEqual(findings[0]["severity"], "high")

            txt_path, json_path = cve_lookup.write_outputs(
                "example.com", results_dir, detected, findings
            )
            self.assertTrue(txt_path.is_file() and json_path.is_file())

            proc = subprocess.run(
                [
                    sys.executable,
                    self.EXPORT_SCRIPT,
                    "--domain",
                    "example.com",
                    "--results-dir",
                    str(results_dir),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            report = json.loads((results_dir / "example.com-findings.json").read_text(encoding="utf-8"))
            self.assertEqual(report["summary"]["total_findings"], 1)
            self.assertEqual(report["summary"]["by_severity"]["high"], 1)
            self.assertEqual(report["findings"][0]["tool"], "cve_lookup")
            self.assertIn("CVE-2021-41773", report["findings"][0]["title"])


if __name__ == "__main__":
    unittest.main()
