package airfair

import (
	"fmt"
	"io"
)

// IOS16Mode7Selector is the only selector validated on the successful iOS
// 16.7.16 AirFair request path.
const IOS16Mode7Selector uint32 = 110103

// IOS16RequestOptions contains the semantic inputs for one standalone mode-7
// request. Random supplies the protected counter seed followed by request
// entropy; callers should use a cryptographically secure reader.
type IOS16RequestOptions struct {
	Selector uint32
	Random   io.Reader
}

// GenerateIOS16Request produces a semantic afsync.rq without executing or
// emulating fairplayd. Only the exact validated selector is accepted.
func GenerateIOS16Request(options IOS16RequestOptions) ([]byte, error) {
	if options.Selector != IOS16Mode7Selector {
		return nil, fmt.Errorf("AirFair selector %d is unsupported", options.Selector)
	}
	return produceRandomIOS16Mode7(ios16RandomMode7Input{
		selector: options.Selector,
		random:   options.Random,
	})
}
