#!/usr/bin/env bash
set -euo pipefail

python -m pip install --upgrade pip
pip install -r requirements.txt

# On Render free plans, preDeployCommand is unavailable, so run Alembic migrations here.
# On paid plans, move `alembic upgrade head` into preDeployCommand in render.yaml.
python -m alembic upgrade head
