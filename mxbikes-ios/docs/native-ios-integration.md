# Native iOS integration

The public branch starts from the exact portable-runtime revision used by the successful desktop AArch64 Settings run, rather than the older public main. Public builds contain authored source and synthetic fixtures only. The owned executable, generated game-derived code, checkpoint data, DLLs, assets, and signing credentials remain private.

## Input policy

Gameplay is physical-controller only (GameController framework). Touch is for menu navigation only; no touch throttle, virtual sticks, or gyro steering. The native adapter will deliver analog axes and buttons to the same guest input contract proven on desktop.

## First Apple milestone

The native Apple workflow generates the existing synthetic AOT fixture with the established translator, executes its Mach-O on an Apple Silicon macOS runner without Unicorn, and links the same generated code into unsigned iOS device and simulator targets. The app reports the fixture result at launch. This proves the native build path, not a retail MX Bikes launch.

Next: private game-derived AOT module export with unique shard routing, native guest image/service restoration, Metal command coverage, controller input, and on-device acceptance. Do not publish commercial code or assets. Full-build entitlement and asset acquisition must remain legitimate; demo success is not retail validation.
