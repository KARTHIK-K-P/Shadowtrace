import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

AGENT_PATH = Path(__file__).resolve().parent.parent / "static" / "shadowtrace_agent.py"
spec = importlib.util.spec_from_file_location("shadowtrace_agent", AGENT_PATH)
agent = importlib.util.module_from_spec(spec)
spec.loader.exec_module(agent)


class TestShadowTraceAgent(unittest.TestCase):
    def test_refang_and_extract_box_indicators(self):
        sample = """
        Seen: 1[.]2[.]3[.]4 and 1 [.] 2 [.] 3 [.] 4 and 8.8.8.8
        hxxps[:]//phish[.]example[.]net/auth
        44d88612fea8a8f36de82e1278abb02f
        e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
        notes.txt
        """
        items = agent.extract_box_indicators(sample)
        pairs = [(x["type"], x["indicator"]) for x in items]
        self.assertIn(("ip", "1.2.3.4"), pairs)
        self.assertIn(("ip", "8.8.8.8"), pairs)
        self.assertIn(("url", "https://phish.example.net/auth"), pairs)
        self.assertIn(("hash", "44d88612fea8a8f36de82e1278abb02f"), pairs)
        self.assertIn(("hash", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"), pairs)
        self.assertEqual(pairs.count(("ip", "1.2.3.4")), 1)
        self.assertFalse(any("notes.txt" in x["indicator"] for x in items))

    def test_verdict_and_csv_sanitization(self):
        self.assertEqual(agent.verdict({"verdict": "malicious", "abuse_score": 80}), "Malicious")
        self.assertEqual(agent.verdict({"verdict": "suspicious", "abuse_score": 15}), "Suspicious")
        self.assertEqual(agent.verdict({"verdict": "clean", "abuse_score": 0}), "Clean")
        self.assertEqual(agent.verdict({"verdict": "unknown", "abuse_score": -1}), "Unknown")

        with tempfile.TemporaryDirectory() as td:
            csv_path = Path(td) / "out.csv"
            agent.write_box_csv(
                [{
                    "indicator": "=cmd()",
                    "type": "domain",
                    "verdict": "unknown",
                    "country_name": "Germany",
                    "domain": "example.org",
                    "source": "None",
                    "abuse_score": -1,
                }],
                out_path=csv_path,
            )
            content = csv_path.read_text(encoding="utf-8")
            self.assertIn("indicator,type,verdict,country,domain,source,score", content)
            self.assertIn('"\'=cmd()"', content)
            self.assertIn('"Germany"', content)
            self.assertIn('"example.org"', content)

    def test_x11_hotkey_parsing(self):
        mod, key = agent._parse_x11_hotkey("<ctrl>+<alt>+b")
        self.assertEqual(mod, (1 << 2) | (1 << 3))
        self.assertEqual(key, "b")

        mod2, key2 = agent._parse_x11_hotkey("<ctrl>+<space>")
        self.assertEqual(mod2, (1 << 2))
        self.assertEqual(key2, "space")

        mod3, key3 = agent._parse_x11_hotkey("<alt>+f8")
        self.assertEqual(mod3, (1 << 3))
        self.assertEqual(key3, "F8")

        mgr = agent.DynamicHotkeyManager(lambda: None, lambda: None)
        self.assertEqual(mgr.bind(None, None), "idle")


if __name__ == "__main__":
    unittest.main()
