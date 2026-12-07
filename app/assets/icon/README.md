# App icon

`icon.svg` is the one source for every icon: the Tycus teal T with amber and
cyan signal-node dots on `#0d1519`. To change the logo, replace it (keep a
`<rect id="background" …/>` and the mark in a `<g id="mark">`), then from
`app/`:

```sh
uv run assets/icon/render.py              # icon.png, icon_foreground.png, notification icons
dart run flutter_launcher_icons           # Android launcher icons, iOS AppIcon
git checkout ios/Runner.xcodeproj/project.pbxproj
```

Commit the PNGs both write. The last line drops the generator's edit to the
Xcode project: it sets `ASSETCATALOG_COMPILER_GENERATE_SWIFT_ASSET_SYMBOL_EXTENSIONS`
to `AppIcon`, which isn't a valid value.

`render.py` needs `rsvg-convert` (librsvg). The notification small icon
(`ic_stat_tycus`) comes from it, since `flutter_launcher_icons` doesn't make
notification icons. The welcome screen shows `icon.png`.
