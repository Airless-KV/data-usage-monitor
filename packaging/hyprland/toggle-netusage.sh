#!/usr/bin/env bash
set -euo pipefail

# Toggles a floating translucent Hyprland terminal window running `netusage`.
CLASS_NAME="netusage-float"

if command -v hyprctl >/dev/null 2>&1; then
    if hyprctl clients -j 2>/dev/null | grep -q "\"class\": \"${CLASS_NAME}\""; then
        hyprctl dispatch closewindow "class:^(${CLASS_NAME})$" >/dev/null
        exit 0
    fi
fi

if command -v kitty >/dev/null 2>&1; then
    exec kitty --class "${CLASS_NAME}" --title "netusage" -o background_opacity=0.82 netusage "$@"
elif command -v alacritty >/dev/null 2>&1; then
    exec alacritty --class "${CLASS_NAME},${CLASS_NAME}" --title "netusage" -o window.opacity=0.82 -e netusage "$@"
else
    echo "Neither kitty nor alacritty found." >&2
    exit 1
fi
