package Basalt.Sip.Common

/// Provides the build-time Base OS release version and commit identity stamped into Base OS images.
public shared class BaseBuildInfo {
    /// Returns the Base OS release version string (1..32 ASCII semver characters).
    /// @returns ASCII release version literal.
    public func GetOsVersion() string -> "1.0.0"

    /// Returns the short build commit identifier, or dev when unspecified.
    /// @returns ASCII commit identifier literal.
    public func GetOsCommit() string -> "dev"
}
