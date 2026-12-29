# Private CYBER Android Application Boundary

## Distribution

The Android application is a separate **private repository**. It consumes a pinned CYBER Core release or Git commit. It is not published as part of the public core package.

## Private application owns

- Android UI, navigation, themes, localization, branding, and accessibility.
- Server catalog, favorites, connection profiles, and app-specific defaults.
- Application settings and optional account/synchronization features.
- Android application ID, signing configuration, release pipeline, and Play distribution decisions.
- Composition of the selected CYBER Core, protocol adapter, and Android platform adapter.

## Android platform adapter owns

- Android VpnService permission and lifecycle.
- TUN file descriptor creation, ownership, and teardown.
- OS route and DNS installation.
- Underlying network binding and protected control-plane sockets.
- Foreground service/notification lifecycle.
- Android Keystore integration and native key handles.
- Native backend bridge and trusted session evidence.

These are not responsibilities of the platform-neutral TypeScript core.

## Integration rule

The app must not be able to mark a tunnel connected by changing UI state or passing a Boolean. The connected state is derived only after the trusted native backend completes the required session and handshake verification for the active network generation.

## Repository hygiene

- Never commit app signing keys, private VPN server credentials, private endpoints, or production secrets to the public core repository.
- Keep app-only dependencies and UI frameworks out of the published core package.
- Pin the core dependency to an immutable release/tag or commit; do not consume a moving branch for production builds.
- Maintain separate CI pipelines: public core package verification and private Android APK build/device verification.
