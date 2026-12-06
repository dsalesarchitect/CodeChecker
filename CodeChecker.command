#!/bin/bash
cd "$(dirname "$0")"
if ! command -v node >/dev/null 2>&1; then
  echo "Node.js is required. Install it from https://nodejs.org"
  exit 1
fi
if [ ! -d "node_modules" ]; then
  echo "First-time setup: installing required packages..."
  npm install --omit=dev
fi
node server.js --open
