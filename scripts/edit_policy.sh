#!/usr/bin/env bash
# Edit policy placeholder – just opens the file in the default editor.
# In the GUI we modify the file directly, but this script provides a CLI.

FILE="policy.yaml"
${EDITOR:-nano} "$FILE"
