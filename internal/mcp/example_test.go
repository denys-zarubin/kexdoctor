package mcp_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/mcp"
)

// A server with one read-only tool, driven here by two requests in the
// 2026-07-28 form of the protocol. A real program passes os.Stdin and
// os.Stdout to Serve and os.Stderr as Log.
func ExampleServer() {
	type hostArgs struct {
		Host string `json:"host"`
	}
	srv := &mcp.Server{
		Name:    "example",
		Version: "1.0.0",
		Log:     os.Stderr,
		Tools: []mcp.Tool{{
			Name:        "check_host",
			Description: "Reports the key exchange a host offers.",
			InputSchema: json.RawMessage(`{
				"type": "object",
				"properties": {"host": {"type": "string", "description": "host:port"}},
				"required": ["host"]
			}`),
			ReadOnly: true,
			Handler: func(_ context.Context, args json.RawMessage) (mcp.Result, error) {
				var in hostArgs
				if err := json.Unmarshal(args, &in); err != nil {
					return mcp.Result{}, fmt.Errorf("arguments: %w", err)
				}
				if in.Host == "" {
					// The model sees this text and can correct the call.
					return mcp.Result{}, fmt.Errorf(`"host" is required, for example "example.org:22"`)
				}
				return mcp.Result{
					Text:       in.Host + " offers mlkem768x25519-sha256",
					Structured: map[string]string{"host": in.Host, "kex": "mlkem768x25519-sha256"},
				}, nil
			},
		}},
	}

	const meta = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}`
	requests := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"check_host","arguments":{"host":"example.org:22"},` + meta + `}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"check_host","arguments":{},` + meta + `}}`,
	}, "\n")

	var out strings.Builder
	if err := srv.Serve(context.Background(), strings.NewReader(requests), &out); err != nil {
		fmt.Println("serve:", err)
	}
	// Calls run concurrently, so responses can arrive in any order; a
	// client matches them by id.
	for _, id := range []string{`"id":1,`, `"id":2,`} {
		for _, line := range strings.Split(out.String(), "\n") {
			if strings.Contains(line, id) {
				fmt.Println(line)
			}
		}
	}
	// Output:
	// {"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","content":[{"type":"text","text":"example.org:22 offers mlkem768x25519-sha256"}],"structuredContent":{"host":"example.org:22","kex":"mlkem768x25519-sha256"},"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"example","version":"1.0.0"}}}}
	// {"jsonrpc":"2.0","id":2,"result":{"resultType":"complete","content":[{"type":"text","text":"\"host\" is required, for example \"example.org:22\""}],"isError":true,"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"example","version":"1.0.0"}}}}
}
