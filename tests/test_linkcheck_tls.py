import pathlib
import runpy
import ssl
import unittest
from unittest.mock import patch

SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "scripts" / "linkcheck.py"


class LinkcheckTLSTest(unittest.TestCase):
    def test_https_uses_platform_trust_and_hostname_validation(self):
        with patch.object(pathlib.Path, "read_text", return_value='{"tools": []}'):
            ns = runpy.run_path(str(SCRIPT))
        with patch("urllib.request.urlopen", side_effect=ssl.SSLCertVerificationError("untrusted")) as urlopen:
            status, diagnostic = ns["probe"]("https://example.test/")
        context = urlopen.call_args.kwargs["context"]
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertEqual(status, 0)
        self.assertIn("untrusted", diagnostic)
