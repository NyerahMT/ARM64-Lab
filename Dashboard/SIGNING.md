# Local signing and installation (experimental)

The dashboard signs IPAs locally with a pinned Apache-2.0 RorkSign dependency (https://github.com/rorkai/rork-sign). The app never sends the Apple signing certificate, password, profile or signed IPA to a third party. Import a valid PKCS#12 signing identity and compatible provisioning profile in Settings. The original bundle identifier is retained. iOS decides whether it accepts an in-place update, and app data is never deliberately removed.

The local OTA installer additionally needs a trusted TLS identity for IP address 127.0.0.1; an Apple app-signing identity is NOT a TLS server identity. Import a separately generated TLS PKCS#12. Install and explicitly trust its own CA certificate in iOS Settings. Keep CA private key offline; do not share or commit either private key. This is an experimental compatibility path, not a proven install on iOS 27. If iOS declines the installation URL or TLS policy, export the signed IPA instead. No private APIs, arbitrary app enumeration, or automatic app deletion. The local server binds only to loopback, exposes only two nonce-scoped URLs, performs normal TLS trust preflight, and stops on background expiration or after ten minutes. Keep the dashboard open while iOS fetches the package. For the dashboard's own updates, use your existing installer until self-update delivery is validated.

The signing engine is a new dependency: CI must compile it and device testing must validate the resulting signatures, profile entitlement compatibility, and actual installation. An app with extensions may require separately authorized profiles, which this first integration does not collect. A failed installation is not evidence that an app was deleted.


## Hostname and browser diagnostics (v0.5.3)

The default 127.0.0.1 remains supported with the original IP-SAN certificate.
The installer now accepts localhost or a DNS hostname you control. Custom DNS
must resolve exclusively to 127.0.0.1 or ::1 and include an IPv4 loopback record.
The listener is still bound only to 127.0.0.1; no LAN or external host is used.
The TLS certificate must cover the exact selected host and pass normal iOS
trust evaluation. Preflight refuses redirects and verifies the manifest, IPA
range, and local HTML install page. The browser option presents a normal
user-tapped installation link with SFSafariViewController; this is an
experimental handoff, not a bypass of iOS signing, trust, or install policy.

To try localhost, issue a new TLS leaf certificate with DNS:localhost and
IP:127.0.0.1 in the subject alternative names. Export it to PKCS#12 and import it
in the TLS settings. A securely retained existing CA can sign the new leaf
without reinstalling the root. If the root or its password is exposed, create
a new CA and remove the old trusted root. No Apple signing credential changes
are necessary. Try the browser option with the original IP first if you want
to isolate the handoff difference without changing certificates.

For a publicly trusted certificate, use a domain you control with an A record
pointing to 127.0.0.1, and obtain the certificate using DNS-based validation.
Keep its private key private, then import its PKCS#12 as the TLS identity.
This can require a domain and periodic renewal; it is optional. Do not
download or embed shared public-CA private keys. Backloop's public certificate
service stopped on September 4, 2026 (https://backloop.dev/).

If both handoff methods still show zero post-handoff manifest requests,
fully local OTA installation remains unsupported or blocked on this device.
Export the signed IPA or use a conventional, trusted HTTPS deployment server
that you control. No upload to a third-party installer is implemented.


## Online manifest installation (v0.6.0)

The default now uses the public GET /genPlist protocol documented by
https://github.com/palera1n/plistworker (bundleid, name, version, fetchurl).
The Swift implementation is independent of Feather's GPL source; no Feather
code or dependency is incorporated. Default endpoint https://api.palera.in
is configurable. Third-party client permission/availability is not guaranteed.
Before iOS handoff the client checks the remote plist exactly matches the
selected IPA URL, app name, bundle ID and build version; redirects are refused.
The remote service receives only these metadata and the temporary package URL;
it does not receive the IPA or signing credentials. iOS fetches the manifest
again at install time, and independently verifies signatures and provisioning.

The temporary HTTP listener binds only to the phone's RFC1918 Wi-Fi IPv4 address
or loopback (if forced or no private Wi-Fi address is present). The URL includes
a random nonce. It serves the selected signed IPA and local installation page
only, expires after three minutes or iOS background expiration, and can be
stopped manually. HTTP does not encrypt the package on the LAN; use trusted
Wi-Fi, or force loopback if compatible. No TLS identity is needed in online
mode. The previous fully local HTTPS mode remains optional. The external
service can change the manifest on a subsequent request, so use a service you
trust. Device compatibility and signature acceptance are not guaranteed.


## Dashboard quick installation (v0.7.0)

Successful completed runs display a Download action on the home screen.
The action rechecks the run and its attempt, downloads the unique IPA
artifact, verifies the archive digest when supplied, extracts and signs on
device, validates the manifest and requests Apple's native installation
dialog. It uses the existing configured installation method and credentials.
No additional app confirmation is presented. The action is intentionally
ambiguous-artifact safe: when multiple potential packages exist, or the
artifact contains no IPA, the user is directed to run details. One quick
installation runs at a time. Inline progress reports server-side delivery,
not confirmed installation. Use trusted Wi-Fi with online delivery.
