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


if __name__ == "__main__":
    unittest.main()
