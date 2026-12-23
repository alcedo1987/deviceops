"""Static assertions for the optional TLS proxy include. nginx -t remains a deployment check."""
from pathlib import Path
import unittest


class ProxyTemplate(unittest.TestCase):
    def test_dashboard_location(self):
        src = Path(__file__).resolve().parents[1] / "release/nginx-dashboard.conf"
        lines = [line.strip() for line in src.read_text().splitlines() if line.strip() and not line.startswith("#")]
        self.assertEqual(lines[0], "location / {")
        self.assertEqual(lines[-1], "}")
        directives = [line.rstrip(";").split() for line in lines[1:-1]]
        self.assertTrue(all(line.endswith(";") for line in lines[1:-1]))
        self.assertEqual([d[1:] for d in directives if d[0] == "proxy_pass"], [["http://unix:/run/deviceops/dashboard.sock"]])
        self.assertTrue(all(d[0].startswith("proxy_") for d in directives))
        headers = {d[1].lower(): d[2] for d in directives if d[0] == "proxy_set_header"}
        self.assertEqual(headers["host"], "$http_host")
        self.assertEqual(headers["x-forwarded-for"], "$remote_addr")
        self.assertNotIn("authorization", headers)
        self.assertNotIn("cookie", headers)
        for key in ("proxy_buffering", "proxy_cache", "proxy_redirect"):
            self.assertIn([key, "off"], directives)


if __name__ == "__main__":
    unittest.main()
