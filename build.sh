#!/bin/zsh
set -e
cd "$(dirname "$0")"
rm -rf build
APP=build/Vaira.app
mkdir -p $APP/Contents/MacOS $APP/Contents/Resources build/Vaira.iconset
FLAGS=(-O -swift-version 5 -target arm64-apple-macos14.0)
swiftc $FLAGS -o build/check Core.swift check/main.swift
build/check
swiftc $FLAGS -o build/icon Mark.swift icon/main.swift
build/icon build/Vaira.iconset
iconutil -c icns -o $APP/Contents/Resources/Vaira.icns build/Vaira.iconset
swiftc $FLAGS -parse-as-library -o $APP/Contents/MacOS/Vaira Core.swift Mark.swift App.swift
cp Info.plist $APP/Contents/Info.plist
codesign --force --sign - $APP
pkill -x Vaira || true
rm -rf /Applications/Vaira.app
ditto $APP /Applications/Vaira.app
open /Applications/Vaira.app
