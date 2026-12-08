// Package mcp is a small Model Context Protocol (MCP) server for the stdio
// transport. It lets AI coding agents call kexdoctor's read-only checks as
// tools.
//
// It implements the base protocol and the tools feature and nothing else: no
// resources, no prompts, no HTTP, no authorization. It imports only the
// standard library and no other kexdoctor package; the command-line program
// fills in Server.Tools.
//
// # Specification
//
// The specification is published at
// https://modelcontextprotocol.io/specification/ . It was read on 2026-12-06,
// when the current revision was 2026-07-28. Page names below ("basic/index",
// "server/tools", ...) are paths under
// https://modelcontextprotocol.io/specification/<revision>/ .
//
// The 2026-07-28 revision removed the initialize handshake. The specification
// now distinguishes two eras (basic/versioning, "Terminology"):
//
//   - modern: 2026-07-28. Every request carries its protocol version and the
//     client's capabilities in params._meta. There is no session.
//   - legacy: 2025-11-25 and earlier. The client opens with initialize and the
//     negotiated revision applies to the rest of the process lifetime.
//
// This server is "dual-era" in the words of that page. Protocol revisions
// supported:
//
//	2026-07-28  modern  current revision
//	2025-11-25  legacy
//	2025-06-18  legacy
//	2025-03-26  legacy
//	2024-11-05  legacy
//
// # How a request is classified
//
// A request whose params._meta contains the key
// io.modelcontextprotocol/protocolVersion is a modern request and is served
// statelessly. Any other request is a legacy request. Both kinds may be mixed
// on one connection, which basic/versioning allows ("A dual-era server MAY
// serve both eras concurrently on the same endpoint or process").
//
// Modern requests (basic/index "_meta", basic/versioning):
//
//   - protocolVersion other than 2026-07-28: error -32022 with
//     data.supported and data.requested.
//   - io.modelcontextprotocol/clientCapabilities missing or not an object:
//     error -32602.
//   - methods: server/discover, tools/list, tools/call, subscriptions/listen.
//     Anything else, including ping and initialize, which that revision
//     removed: error -32601.
//   - every result carries resultType "complete" and the server's name and
//     version in _meta under io.modelcontextprotocol/serverInfo; the results
//     of server/discover and tools/list also carry ttlMs and cacheScope
//     (server/utilities/caching).
//
// Legacy requests (basic/lifecycle of 2025-11-25):
//
//   - initialize answers with the requested revision when it is one of the
//     four legacy revisions above, otherwise with 2025-11-25.
//   - ping is answered at any time.
//   - tools/list and tools/call before initialize: error -32602. The legacy
//     pages do not name a code for this; the modern rule does, because such a
//     request is also a modern request without its required _meta fields.
//   - other methods: error -32601.
//
// Notifications never get a response. notifications/cancelled stops the
// matching tools/call and suppresses its response (basic/patterns/cancellation).
// notifications/initialized and unknown notifications are ignored.
//
// # What each revision receives
//
// The wire format differs slightly between revisions, so results are encoded
// for the revision of the request:
//
//	                                  2024-11-05  2025-03-26  2025-06-18  2026-07-28
//	                                                          2025-11-25
//	tool annotations (readOnlyHint)   no          yes         yes         yes
//	title on tools and serverInfo     no          no          yes         yes
//	outputSchema, structuredContent   no          no          objects     any JSON
//	resultType, _meta, cache hints    no          no          no          yes
//	JSON-RPC batches accepted         no          yes         no          no
//
// Revision 2025-03-26 is the only one that obliges a receiver to accept
// JSON-RPC batches (basic/index "Batching" of that revision), so a line that
// holds a JSON array is accepted only after initialize has negotiated it.
//
// # Subscriptions
//
// basic/index of 2026-07-28 requires every implementation to support the
// message patterns, and clients may open a subscriptions/listen stream before
// they look at capabilities. This server never changes its tool list
// (capabilities.tools.listChanged is false) and has no resources or prompts,
// so it acknowledges a subscription with an empty filter, sends nothing on
// it, and closes it with a result when its input ends
// (basic/patterns/subscriptions).
//
// # Limits
//
// These are implementation limits, not protocol rules:
//
//   - one message may be at most 8 MiB long; a longer line is answered with
//     -32600 and skipped;
//   - at most MaxConcurrent tool handlers run at once and at most 64 more
//     calls wait for a slot; further calls are answered at once with an
//     isError result;
//   - at most 16 subscriptions are open at once.
//
// # Choices where the specification leaves room
//
//   - The supported list in error -32022 and supportedVersions in
//     server/discover name only 2026-07-28: those are the versions a client
//     can put in params._meta. Legacy revisions are reached with initialize.
//   - An error response to a message whose id could not be read carries no id
//     member, following the MCP schema (JSONRPCErrorResponse.id is optional)
//     rather than JSON-RPC 2.0, which would send null.
//   - tools/list returns every tool in one page and never issues a cursor, so
//     a request that carries a cursor is answered with -32602
//     (server/utilities/pagination, "Error Handling").
//   - Tool arguments are checked to be a JSON object and are otherwise passed
//     to the handler unchanged. The handler validates them; what it rejects
//     reaches the model as an isError result, as server/tools "Error
//     Handling" asks.
//   - Member names are matched exactly and a message with a repeated member
//     name is rejected, because JSON parsers disagree on which copy wins
//     (RFC 8259, section 4).
//   - Input that is not UTF-8 is rejected with -32700 (basic/transports,
//     "Messages"), which also keeps echoed ids valid UTF-8 on the way out.
//
// Not implemented: resources, prompts, completion, logging and progress
// notifications, tasks, elicitation, sampling, roots, icons.
package mcp
