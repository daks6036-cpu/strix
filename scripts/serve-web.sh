#!/bin/sh
# Serve the Strix web console on port 3000.
#
# The console runs the real scan engine: agent graph, sandbox, tools, findings,
# report writer. There is no stub provider here — a scan uses whatever model the
# operator configures (environment or the console's model panel).
set -eu
export STRIX_TELEMETRY=false
export PYTHONPATH=/home/user/strix
cd /home/user/strix
exec /home/user/strix/.venv/bin/python -m strix.interface.main web --host 0.0.0.0 --port 3000 --workdir /home/user/strix
