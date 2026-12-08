package mcp

import (
	"encoding/json"
)

// Protocol revisions this package implements. See doc.go for what differs
// between them.
const (
	rev20260728 = "2026-07-28" // modern: per-request _meta, no handshake
	rev20251125 = "2025-11-25" // newest legacy revision
	rev20250618 = "2025-06-18"
	rev20250326 = "2025-03-26"
	rev20241105 = "2024-11-05"
)

// Keys in params._meta and result._meta that revision 2026-07-28 reserves
// (basic/index "_meta").
const (
	metaProtocolVersion    = "io.modelcontextprotocol/protocolVersion"
	metaClientCapabilities = "io.modelcontextprotocol/clientCapabilities"
)

// toolListTTL is the ttlMs hint on server/discover and tools/list results
// (server/utilities/caching). The tool list and server identity are fixed
// for the life of the process, so any value would be truthful while it runs;
// five minutes keeps a client that caches across restarts from showing the
// tools of a replaced binary for long.
const toolListTTL = 5 * 60 * 1000

// SupportedVersions returns the protocol revisions Serve implements, newest
// first.
func SupportedVersions() []string {
	return []string{rev20260728, rev20251125, rev20250618, rev20250326, rev20241105}
}

// revision says which parts of the wire format a protocol revision has.
type revision struct {
	name          string
	modern        bool // resultType, _meta.serverInfo and cache hints on results
	batches       bool // a line may hold a JSON array of messages
	annotations   bool // Tool.annotations
	titles        bool // title on tools and on serverInfo
	structured    bool // Tool.outputSchema and CallToolResult.structuredContent, as objects
	anyStructured bool // ... of any JSON type
}

// lookupRevision returns the wire format of a supported revision.
func lookupRevision(name string) (revision, bool) {
	switch name {
	case rev20260728:
		return revision{name: name, modern: true, annotations: true, titles: true, structured: true, anyStructured: true}, true
	case rev20251125, rev20250618:
		return revision{name: name, annotations: true, titles: true, structured: true}, true
	case rev20250326:
		return revision{name: name, batches: true, annotations: true}, true
	case rev20241105:
		return revision{name: name}, true
	}
	return revision{}, false
}

// negotiate picks the revision for an initialize request, following
// basic/lifecycle "Version Negotiation" of 2025-11-25: the requested
// revision if the server supports it, otherwise the latest one it supports.
// Only legacy revisions can be negotiated this way; 2026-07-28 has no
// initialize.
func negotiate(requested string) revision {
	if rev, ok := lookupRevision(requested); ok && !rev.modern {
		return rev
	}
	rev, _ := lookupRevision(rev20251125)
	return rev
}

// implementation is the Implementation type: who the server is.
type implementation struct {
	Name    string `json:"name"`
	Title   string `json:"title,omitempty"`
	Version string `json:"version"`
}

// capabilities is ServerCapabilities, reduced to what this server has.
type capabilities struct {
	Tools toolsCapability `json:"tools"`
}

// toolsCapability declares the tools feature. ListChanged is always false:
// the tool list is fixed when Serve starts.
type toolsCapability struct {
	ListChanged bool `json:"listChanged"`
}

// initializeResult answers initialize (legacy revisions).
type initializeResult struct {
	ProtocolVersion string         `json:"protocolVersion"`
	Capabilities    capabilities   `json:"capabilities"`
	ServerInfo      implementation `json:"serverInfo"`
	Instructions    string         `json:"instructions,omitempty"`
}

// resultMeta is the _meta member of a 2026-07-28 result: the server's
// identity (basic/index "Per-response protocol fields") and, on the result
// that closes a subscription, the id of that subscription.
type resultMeta struct {
	ServerInfo     implementation  `json:"io.modelcontextprotocol/serverInfo"`
	SubscriptionID json.RawMessage `json:"io.modelcontextprotocol/subscriptionId,omitempty"`
}

// cacheHint is CacheableResult (server/utilities/caching, 2026-07-28).
type cacheHint struct {
	TTLMs      int    `json:"ttlMs"`
	CacheScope string `json:"cacheScope"`
}

// discoverResult answers server/discover (server/discover, 2026-07-28).
type discoverResult struct {
	ResultType        string       `json:"resultType"`
	SupportedVersions []string     `json:"supportedVersions"`
	Capabilities      capabilities `json:"capabilities"`
	Instructions      string       `json:"instructions,omitempty"`
	cacheHint
	Meta resultMeta `json:"_meta"`
}

// wireTool is the Tool type as sent in tools/list.
type wireTool struct {
	Name         string           `json:"name"`
	Title        string           `json:"title,omitempty"`
	Description  string           `json:"description,omitempty"`
	InputSchema  json.RawMessage  `json:"inputSchema"`
	OutputSchema json.RawMessage  `json:"outputSchema,omitempty"`
	Annotations  *toolAnnotations `json:"annotations,omitempty"`
}

// toolAnnotations is ToolAnnotations, reduced to the one hint this package
// sets.
type toolAnnotations struct {
	ReadOnlyHint bool `json:"readOnlyHint"`
}

// listToolsResult answers tools/list. The fields after Tools exist only in
// revision 2026-07-28 and are left out for older ones.
type listToolsResult struct {
	ResultType string     `json:"resultType,omitempty"`
	Tools      []wireTool `json:"tools"`
	*cacheHint
	Meta *resultMeta `json:"_meta,omitempty"`
}

// textContent is a TextContent block, the only kind of content this server
// produces.
type textContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

func text(s string) textContent { return textContent{Type: "text", Text: s} }

// callToolResult answers tools/call. ResultType and Meta exist only in
// revision 2026-07-28; StructuredContent exists from 2025-06-18.
type callToolResult struct {
	ResultType        string          `json:"resultType,omitempty"`
	Content           []textContent   `json:"content"`
	StructuredContent json.RawMessage `json:"structuredContent,omitempty"`
	IsError           bool            `json:"isError,omitempty"`
	Meta              *resultMeta     `json:"_meta,omitempty"`
}

// listenResult closes a subscriptions/listen stream
// (basic/patterns/subscriptions "Graceful Closure").
type listenResult struct {
	ResultType string     `json:"resultType"`
	Meta       resultMeta `json:"_meta"`
}

// subscriptionAck is the params of notifications/subscriptions/acknowledged.
// Notifications is always empty: the server has no change notifications to
// offer, and "notification types the server does not support are omitted".
type subscriptionAck struct {
	Meta          subscriptionMeta `json:"_meta"`
	Notifications struct{}         `json:"notifications"`
}

type subscriptionMeta struct {
	SubscriptionID json.RawMessage `json:"io.modelcontextprotocol/subscriptionId"`
}

// versionMismatch is the data member of UnsupportedProtocolVersionError
// (basic/versioning "Protocol Version Negotiation").
type versionMismatch struct {
	Supported []string `json:"supported"`
	Requested string   `json:"requested"`
}

func unsupportedVersion(requested string) *rpcError {
	return &rpcError{
		Code:    codeUnsupportedVersion,
		Message: "Unsupported protocol version",
		Data:    versionMismatch{Supported: []string{rev20260728}, Requested: clip(requested)},
	}
}
