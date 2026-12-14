import sys
import unittest
from pathlib import Path
from unittest.mock import patch

HOOKS = Path(__file__).resolve().parents[1] / "tokenless" / "common" / "hooks"
sys.path.insert(0, str(HOOKS))

import hook_utils  # noqa: E402


class HookSubprocessUtf8Test(unittest.TestCase):
    def test_invalid_stderr_preserves_stdout_and_forwarded_diagnostics(self):
        child_code = (
            "import sys; "
            "sys.stdout.buffer.write(sys.stdin.buffer.read()); "
            "sys.stderr.buffer.write(b'diagnostic:\\xff\\n'); "
            "sys.exit(7)"
        )
        input_data = '{"text":"你好"}'

        for isolated in (False, True):
            with self.subTest(isolated=isolated), patch.object(
                hook_utils, "warn"
            ) as warn:
                result = hook_utils.run(
                    [sys.executable, "-c", child_code],
                    input_data,
                    isolated=isolated,
                )

            self.assertIsNotNone(result)
            self.assertEqual(result.returncode, 7)
            self.assertEqual(result.stdout, input_data)
            self.assertEqual(result.stderr, "diagnostic:\ufffd\n")
            warn.assert_called_once_with("diagnostic:\ufffd")

    def test_invalid_stdout_is_rejected(self):
        child_code = "import sys; sys.stdout.buffer.write(b'\\xff')"

        for isolated in (False, True):
            with self.subTest(isolated=isolated):
                result = hook_utils.run(
                    [sys.executable, "-c", child_code], "{}", isolated=isolated
                )

            self.assertIsNone(result)


if __name__ == "__main__":
    unittest.main()
