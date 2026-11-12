"""Local server cannot be exposed accidentally from the runner."""
import io
import unittest
from contextlib import redirect_stderr

from netguard.web.__main__ import main


class LocalRunnerTests(unittest.TestCase):
    def test_rejects_public_bind_address(self):
        for address in ("0.0.0.0", "192.168.1.45", "::"):
            with self.subTest(address=address):
                stderr=io.StringIO()
                with redirect_stderr(stderr), self.assertRaises(SystemExit) as exc:
                    main(["run", "--host", address])
                self.assertEqual(exc.exception.code, 2)
                self.assertIn("invalid choice", stderr.getvalue())

    def test_rejects_invalid_port_or_short_interval(self):
        for flags in (["--port","0"],["--interval","5"]):
            with self.subTest(flags=flags):
                with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                    main(["run", "--no-monitor"] + flags)


if __name__=="__main__":
    unittest.main()
