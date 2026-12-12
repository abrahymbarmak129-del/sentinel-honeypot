#!/bin/sh
# Publish web/ to GitHub Pages: docs/ holds the same files the sensor serves.
set -e
cd "$(dirname "$0")/.."
rm -f docs/index.html docs/app.js docs/styles.css
cp web/index.html web/app.js web/styles.css docs/
echo "docs/ now matches web/"
