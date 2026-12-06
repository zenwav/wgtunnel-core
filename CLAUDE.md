# CLAUDE.md

This is `zenwav/wgtunnel-core`, a fork of `wgtunnel/core` (the WG Tunnel engine). Branch `feat/root-vpn` adds **Root mode**: the userspace engine runs on a TUN created with root and registered with netd as a VPN network, so WG Tunnel works beside another VPN app that holds Android's VpnService slot.

The app side lives in the sibling checkout `../wgtunnel` (`zenwav/wgtunnel`, branch `feat/root-mode`). That repo's `CLAUDE.md`, section "Root mode fork", is the main guide. It covers the architecture map, the invariants, build/CI, merging upstream, device testing and the decision log. Its design doc is `docs/superpowers/specs/2026-12-05-root-mode-design.md`. Read both before changing anything here.

Facts specific to this repo:
- **Fork code:**
  - `backend/src/commonMain/kotlin/com/wgtunnel/backend/root/` holds the pure logic (public, unit-tested from the app repo).
  - `backend/src/androidMain/kotlin/com/wgtunnel/backend/root/` holds the Android code (internal).
  - `backend/native/android/roothelper/roothelper.c` is the native helper, built by the existing CMake as `libwgt-roothelper.so`.
- **Edited upstream files** (list them with `git diff --name-status $(git merge-base upstream/master HEAD) HEAD`):
  - `RuntimeManager.android.kt`: every change gated on `rootVpnEnabled`;
  - `UnderlayDnsBridge.kt`;
  - `backend/native/android/CMakeLists.txt`;
  - `backend-android-jni/build.gradle.kts`.
- **No Go code is changed.** Keep it that way, so upstream engine changes merge cleanly.
- **Tests:** the JVM target needs `make` and Go (`buildDesktopNatives`), so it does not build on Windows. Tests for `root/` live in the app repo under `app/src/test/java/com/zaneschepke/wireguardautotunnel/root/`.
- **Local compile and format:**
  - compile from the app repo with `-Pwgtunnel.coreDir=../wgtunnel-core`;
  - run `./gradlew format` here before committing.
- **Merging upstream:** `git fetch upstream`, then rebase `feat/root-vpn` onto the upstream tag that the app's `gradle/libs.versions.toml` `core` version names. Do it before rebasing the app.
- **Commits:** Conventional Commits, GPG-signed. A fix goes into the commit that introduced the problem (fixup plus autosquash), then a force-push with lease, and only with the owner's OK.
