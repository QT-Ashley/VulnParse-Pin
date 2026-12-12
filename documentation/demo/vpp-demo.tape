# Charm VHS capture script for VulnParse-Pin v2.2.0 offline MCP agent, closed-loop handoff & GUI launch demo
# Run standalone terminal capture from repo root: vhs documentation/demo/vpp-demo.tape
# Produces: documentation/img/vpp-demo.gif (combined with live 1280x720 vpp gui walkthrough in release capture)

Output documentation/img/vpp-demo.gif

Require vpp
Require jq

Set Shell "bash"
Set FontSize 13
Set Width 1280
Set Height 720
Set Padding 16
Set Theme "Catppuccin Mocha"
Set TypingSpeed 12ms

Hide
Type `export PS1='\[\033[1;36m\]vpp-agent$\[\033[0m\] ' && vpp --version >/dev/null && rm -rf .vpp-demo.db* vpp_demo_output pr_bundle base.json cache && clear`
Enter
Sleep 1.5s
Wait@15s /^vpp-agent\$/
Show

# 1. Offline multi-scanner ingest, Shadow IT & stale-waiver check (BOD 26-04)
Type `# 1. Offline multi-scanner ingest, Shadow IT & stale-waiver check (BOD 26-04)`
Enter
Type `vpp demo --no-ui --profile bod-26-04`
Enter
Sleep 500ms
Wait@45s /^vpp-agent\$/
Sleep 2.6s

# 2. Governed MCP agent (--mcp-scopes read,handoff): simulate KEV fix, emit PR bundle, block waiver
Ctrl+L
Sleep 250ms
Type `# 2. Governed MCP agent (--mcp-scopes read,handoff): simulate KEV fix, emit PR bundle, block waiver`
Enter
Type `vpp mcp --db .vpp-demo.db --allow-write --mcp-scopes read,handoff \`
Enter
Type `  --workspace-root . <<'EOF' | jq -r '.result.content[0].text // ("DENIED: " + .error.message)'`
Enter
Set TypingSpeed 5ms
Type `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"vpp_simulate_remediation","arguments":{"goal":"clear-kev"}}}`
Enter
Type `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"vpp_create_handoff","arguments":{"goal":"clear-kev","bundle_dir":"pr_bundle"}}}`
Enter
Type `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"vpp_propose_deferral","arguments":{"finding_id":"fid_demo"}}}`
Enter
Type `EOF`
Enter
Set TypingSpeed 12ms
Sleep 500ms
Wait@20s /^vpp-agent\$/
Sleep 2.4s

# 3. Inspect prompt-sanitized Agent-PR bundle & projected risk reduction
Type `ls pr_bundle && sed -n '1,3p;15,21p' pr_bundle/PR_BRIEF.md`
Enter
Sleep 300ms
Wait@15s /^vpp-agent\$/
Sleep 2.6s

# 4. Closed-loop post-patch handoff verification (VERIFIED_CLOSED), RunManifest check & launch vpp gui
Ctrl+L
Sleep 250ms
Type `# 3. Closed-loop handoff verification (VERIFIED_CLOSED) & RunManifest SHA-256 check`
Enter
Type `vpp export --db .vpp-demo.db --run-id demo-baseline --format handoff-json --top 1 -o base.json`
Enter
Sleep 300ms
Wait@15s /^vpp-agent\$/
Sleep 0.6s
Type `vpp diff --db .vpp-demo.db --base demo-baseline --target demo-current \`
Enter
Type `  --verify-handoff base.json --fail-on handoff-unverified`
Enter
Sleep 300ms
Wait@15s /^vpp-agent\$/
Sleep 2.0s
Type `vpp verify vpp_demo_output/runmanifest.json`
Enter
Sleep 300ms
Wait@15s /^vpp-agent\$/
Sleep 1.2s
Type `# 4. Open zero-dependency local browser workbench (vpp gui) to inspect interactively`
Enter
Type `vpp gui --db .vpp-demo.db --no-open`
Enter
Sleep 2.5s
Ctrl+C
Sleep 400ms
