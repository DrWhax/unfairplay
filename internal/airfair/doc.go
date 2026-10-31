// Package airfair contains the typed AirFair request producer recovered from
// independently validated native controls.
//
// Recovery is intentionally incremental and fail-closed. Native binaries,
// captured memory, build-specific profiles, and protected control flow are
// research oracles only and are never runtime inputs.
package airfair
