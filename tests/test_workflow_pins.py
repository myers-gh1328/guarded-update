"""Third-party actions run with this repo's token, so each is pinned to an exact commit."""
from pathlib import Path
import re
import unittest

WORKFLOWS = Path(__file__).resolve().parents[1] / '.github' / 'workflows'
USES = re.compile(r'^\s*(?:-\s+)?uses:\s*([^\s#]+)', re.MULTILINE)


def unpinned(text):
    return [action for action in USES.findall(text)
            if not action.startswith(('actions/', './')) and not re.fullmatch(r'[^@]+@[0-9a-f]{40}', action)]


class WorkflowPinTests(unittest.TestCase):
    def test_every_third_party_action_is_pinned(self):
        workflows = sorted([*WORKFLOWS.glob('*.yml'), *WORKFLOWS.glob('*.yaml')])
        self.assertTrue(workflows)
        for workflow in workflows:
            with self.subTest(workflow=workflow.name):
                self.assertEqual(unpinned(workflow.read_text()), [])

    def test_a_moving_tag_is_reported(self):
        self.assertEqual(unpinned('      - uses: someone/action@v2\n'), ['someone/action@v2'])
        self.assertEqual(unpinned('        uses: someone/action@' + 'a' * 40 + ' # v2\n'), [])


if __name__ == '__main__':
    unittest.main()
