# BareInstaller

Bare-bones fork of **SideInstaller by FrizzleM**
(https://github.com/FrizzleM/SideInstaller), personal/non-commercial,
under `LICENSE.md`. Changes: Tools/About tabs removed, Install offers
custom IPAs only behind a 6-digit passcode you choose at first
setup (salted PBKDF2 verifier in the Keychain; change it in Settings;
forgot it = delete and reinstall to set a new one), automatic background refresh, bundle ID com.caspar.bareinstaller.

## Loopback (built in)
WireGuard app holds the NetworkExtension entitlement (free Apple ID
cannot grant it). This app has the responder: Loopback.swift +
rust-core/src/wireguard.rs on 127.0.0.1:51820, reflecting 10.7.0.1
packets address-swapped so iOS sees a trusted computer. Only while
app runs, Wi-Fi only.

## Install once via siboot
iOS 27+ self-pair (17.4+ with computer pairing file), Wi-Fi, Developer Mode.
1. a-Shell mini + WireGuard from App Store; import Loopback.conf
   (sideinstaller.net/loopback) into WireGuard, turn Loopback on.
2. a-Shell mini: curl -fsSL https://raw.githubusercontent.com/FrizzleM/siboot/main/ashell/install.sh | sh
   (official source only)
3. In siboot install this IPA as custom IPA, signed with your Apple
   account; trust in Settings > General > VPN & Device Management.
4. Open app, sign in, Loopback on, create your Install tab passcode
   at first setup, pick .ipa.

## Refresh
In-app My apps > Refresh all. Shortcuts Refresh All Apps/App actions
(reliable in a daily automation). BGAppRefreshTask automatic is
best-effort: iOS timing/budget, needs Wi-Fi + Loopback on.

## Build
.github/workflows/ios-ipa.yml clones upstream at the pinned commit, applies bare-installer.patch and builds the unsigned IPA artifact.
