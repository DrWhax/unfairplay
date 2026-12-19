# Experimental 3uFPSync integration

`unfairplay sync-3u` is a native Go adaptation of
[3uFPSync](https://github.com/khanhduytran0/3uFPSync) at commit
`56eec831dee2244efa3ddabb76d2bb85904e2859`. It asks a paired iOS device to
produce the legacy AirFair request and signature, sends the mapped PackType
step-2 and step-3 requests to 3u's service, imports the returned response, and
finishes the ATC metadata sync.

The upstream bundled IPA and hard-coded LocalDevVPN install are deliberately
not included. An IPA is installed only when its local path is explicitly passed
with `--install-ipa`.

## Privacy and protocol boundary

This flow sends a device UDID, FairPlay certificate, device capability values,
and a device-generated AirFair request/signature to `a2-s.3u.com`. Those values
are device-bound. Review the code and the third party's terms before opting in;
the required `--acknowledge-third-party` flag makes the transfer explicit.

Diagnostics are disabled by default. `--artifact-dir` must name a new directory;
the command creates it with mode 0700 and creates every artifact once with mode
0600. It can contain the device identifier, certificate, AirFair request and
response, signatures, and authorization list. Never commit or share it.

The branch's `internal/airfair` package is a pure-Go producer for the exact
validated iOS 16.7.16 selector-110103 request path. It does not replace the live
ATC step here: the 3u server flow also needs the device-bound `afsync.rq.sig` and
ReadyForSync Grappa. The integration therefore consumes the natural request and
signature written by the device and never writes a locally generated request to
the phone.

## Use

With one USB device connected:

```sh
./unfairplay sync-3u --acknowledge-third-party
```

Pass the UDID explicitly when multiple devices are connected or when targeting
a device exposed by usbmuxd over the network:

```sh
./unfairplay sync-3u \
  --acknowledge-third-party \
  --udid 00112233-aabbccddeeff0011
```

To retain private diagnostics or install an IPA you already possess:

```sh
./unfairplay sync-3u \
  --acknowledge-third-party \
  --artifact-dir /private/path/new-sync-artifacts \
  --install-ipa /private/path/App.ipa \
  --udid 00112233-aabbccddeeff0011
```

The known flow accepts the modern 24-hex UDID form, with or without the dash
after the first eight digits. Unknown PackType kinds, bad CRCs, malformed
lengths, trailing fields, unsupported Grappa protocol versions, and incomplete
ATC state transitions fail closed.

Public tests use only synthetic PackType, ATC, HTTP, and artifact fixtures. They
establish the documented geometry, bounds, CRC, cookie continuity, private-file
behavior, and negative parsing behavior. A live success establishes behavior
only for the specific paired device and server response used in that private
run. Do not publish device identifiers, certificates, requests, responses,
signatures, authorization lists, or exact private-control measurements.
