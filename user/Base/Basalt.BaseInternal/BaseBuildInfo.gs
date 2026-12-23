package Basalt.Sip.Common

/// Provides the build-time Base OS release version, commit identity, and anti-rollback floor stamp stamped into Base OS images.
public shared class BaseBuildInfo {
    /// Returns the Base OS release version string (1..32 ASCII semver characters).
    /// @returns ASCII release version literal.
    public func GetOsVersion() string -> "1.0.0"

    /// Returns the short build commit identifier, or dev when unspecified.
    /// @returns ASCII commit identifier literal.
    public func GetOsCommit() string -> "dev"

    /// Returns the deterministic version-derived OTA anti-rollback floor stamp for this Base OS build.
    /// @returns Monotonic unsigned 64-bit release stamp.
    public func GetReleaseStamp() uint64 -> 1810000000UL
}
