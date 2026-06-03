"""Entry point Splunk invokes for the `aria_investigate` custom alert action.

The alert-action stanza name must match this filename. The handler logic lives in
:mod:`aria_alert` so it can be unit-tested independently of Splunk's dispatcher.
"""
import sys

from aria_alert import main

if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--execute":
        sys.exit(main())
    sys.stderr.write("aria_investigate - ERROR expected --execute\n")
    sys.exit(1)
