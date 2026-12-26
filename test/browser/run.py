"""Runs every browser check: python3 test/browser/run.py (needs Playwright and Chrome). Build first."""
import subprocess, sys
from pathlib import Path
here = Path(__file__).parent
bad = [f for f in ('offline.py', 'view.py', 'filter.py', 'graph.py', 'links.py', 'files.py', 'merge.py', 'map.py', 'story.py', 'entra.py') if print('== ' + f) or subprocess.run([sys.executable, str(here / f)]).returncode]
print('\nFAILED: ' + ', '.join(bad) if bad else '\nall browser checks passed'); sys.exit(1 if bad else 0)
