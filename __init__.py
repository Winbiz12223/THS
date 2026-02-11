# Package initializer for Sealx_agent
# Add package directory to sys.path to support older internal modules
# that use top-level imports (e.g., `import event_logs`) when the
# package is imported as `Sealx_agent`.
import os
import sys

_pkg_dir = os.path.dirname(__file__)
if _pkg_dir and _pkg_dir not in sys.path:
    sys.path.insert(0, _pkg_dir)
