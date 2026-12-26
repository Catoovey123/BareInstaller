# BareInstaller

Bare-bones fork of **SideInstaller by FrizzleM**
(https://github.com/FrizzleM/SideInstaller), personal/non-commercial,
under upstream `LICENSE.md`.

This repo is intentionally minimal: it holds only the BareInstaller
changes as `bare-installer.patch` against upstream commit
`936de49876f3c17a5561deb006b87acf18dbfb85`. The GitHub Actions
workflow clones upstream at that pinned commit, applies the patch,
builds the unsigned IPA with upstream `scripts/build-ipa.sh`
(bundle ID `com.caspar.bareinstaller`), and uploads it as the
`BareInstaller-unsigned-ipa` artifact.

Changes in the patch: Tools/About tabs removed, Install offers
custom IPAs only behind a 6-digit passcode chosen at first setup
(salted PBKDF2 verifier in the Keychain), automatic background refresh. See `BARE.md` for
loopback, siboot install and refresh details.
