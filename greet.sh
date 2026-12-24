#!/bin/bash
# greet.sh [NAME] — print a greeting.
set -eu
name=${1:-world}
printf 'Hello, %s!\n' "$name"
