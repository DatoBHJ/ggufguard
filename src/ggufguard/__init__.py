"""ggufguard — static security scanner for GGUF model files.

Design contract (docs/threat-model.md):
- never executes model files; parses bytes only
- stdlib-only: the scanner must not widen the supply chain it defends
- fail-closed: unexplained bytes are findings, not warnings
"""

__version__ = "0.1.0"