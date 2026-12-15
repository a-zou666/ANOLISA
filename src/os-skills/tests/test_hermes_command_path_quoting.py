"""Keep Hermes installer calls intact when its command path contains spaces."""

from pathlib import Path
import unittest


INSTALLER = (
    Path(__file__).resolve().parents[1]
    / "ai"
    / "install-hermes"
    / "scripts"
    / "install.sh"
)


class HermesCommandPathQuotingTest(unittest.TestCase):
    def test_installer_quotes_command_path_at_both_call_sites(self) -> None:
        source = INSTALLER.read_text(encoding="utf-8")

        self.assertIn('"$HERMES_CMD" whatsapp', source)
        self.assertIn('if "$HERMES_CMD" gateway install', source)
        self.assertIn('if "$HERMES_CMD" gateway start', source)
        self.assertIn('nohup "$HERMES_CMD" gateway', source)
        self.assertNotIn("$HERMES_CMD whatsapp", source)
        self.assertNotIn("if $HERMES_CMD gateway install", source)
        self.assertNotIn("if $HERMES_CMD gateway start", source)
        self.assertNotIn("nohup $HERMES_CMD gateway", source)


if __name__ == "__main__":
    unittest.main()
