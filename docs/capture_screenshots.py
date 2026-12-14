"""Capture Retina Desktop Studio screenshots from the real compiled Rustbat UI (`apps/desktop/ui/dist`)."""
import http.server
import json
import socketserver
import threading
import time
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
DIST = ROOT / "apps" / "desktop" / "ui" / "dist"
OUT = ROOT / "docs" / "images"
OUT.mkdir(parents=True, exist_ok=True)

NOW = 1797280000000

MOCK_DATA = {
    "status": {
        "listening": True,
        "port": 8888,
        "system_proxy": True,
        "ca_trusted": True,
        "ca_sha256": "a9c4e1f8b2d07e6c4a1b9302fd71a0e8c61b4d8e9a2c7011f4e8b3a6c192d04e",
        "ca_pem_path": r"C:\Users\dev\AppData\Local\Rustbat\ca\rustbat-root-ca.pem",
        "flow_count": 8,
        "paused_flows": [],
        "redaction_enabled": True,
    },
    "rules": {
        "ssl": {
            "mode": "denylist",
            "allowlist": ["api.anthropic.com", "api.openai.com"],
            "denylist": ["*.windowsupdate.com", "*.discord.gg", "*.apple.com"],
        },
        "breakpoints": [
            {
                "id": "bp-1",
                "enabled": True,
                "host_glob": "api.stripe.com",
                "path_glob": "/v1/payment_intents*",
                "method": "POST",
                "phase": "response",
            }
        ],
        "mocks": [
            {
                "id": "m-1",
                "enabled": True,
                "name": "feature-flags-local",
                "match_glob": "*/v1/flags*",
                "method": "GET",
                "status": 200,
                "headers": [{"name": "content-type", "value": "application/json"}],
                "body": '{"streaming_v2":true,"beta_mcp":true}',
                "local_file": None,
                "delay_ms": 0,
            }
        ],
        "map_remotes": [],
    },
    "flows": [
        {
            "id": "flow-llm-1",
            "seq": 108,
            "started_at_ms": NOW - 1200,
            "method": "POST",
            "scheme": "https",
            "host": "api.anthropic.com",
            "path": "/v1/messages",
            "url": "https://api.anthropic.com/v1/messages",
            "status": 200,
            "protocol": "llm",
            "state": "completed",
            "paused_phase": None,
            "req_bytes": 4120,
            "res_bytes": 18432,
            "duration_ms": 1482.4,
            "dns_ms": 4.1,
            "tcp_ms": 18.2,
            "tls_ms": 34.6,
            "ttfb_ms": 214.2,
            "content_type": "text/event-stream",
            "process": {"pid": 14820, "name": "cursor.exe", "exe_path": None},
            "llm": {
                "provider": "anthropic",
                "model": "claude-sonnet-4-6",
                "stream": True,
                "input_tokens": 2840,
                "output_tokens": 412,
                "cached_tokens": 1920,
                "reasoning_tokens": 148,
                "ttft_ms": 228.5,
                "tps": 328.6,
                "estimated_cost_usd": 0.01174,
                "stop_reason": "tool_use",
                "tool_calls_count": 1,
            },
            "error": None,
            "tls_pinning_suspected": False,
            "mocked": False,
            "replayed": False,
        },
        {
            "id": "flow-mcp-1",
            "seq": 107,
            "started_at_ms": NOW - 2400,
            "method": "POST",
            "scheme": "http",
            "host": "127.0.0.1",
            "path": "/mcp",
            "url": "http://127.0.0.1:3030/mcp",
            "status": 200,
            "protocol": "mcp",
            "state": "completed",
            "paused_phase": None,
            "req_bytes": 318,
            "res_bytes": 2910,
            "duration_ms": 18.6,
            "ttfb_ms": 12.1,
            "content_type": "application/json",
            "process": {"pid": 14820, "name": "cursor.exe", "exe_path": None},
            "llm": None,
            "error": None,
            "tls_pinning_suspected": False,
            "mocked": False,
            "replayed": False,
        },
        {
            "id": "flow-err-1",
            "seq": 106,
            "started_at_ms": NOW - 3900,
            "method": "POST",
            "scheme": "https",
            "host": "api.stripe.com",
            "path": "/v1/payment_intents/pi_3Qx8/confirm",
            "url": "https://api.stripe.com/v1/payment_intents/pi_3Qx8/confirm",
            "status": 402,
            "protocol": "http2",
            "state": "completed",
            "paused_phase": None,
            "req_bytes": 612,
            "res_bytes": 844,
            "duration_ms": 388.2,
            "dns_ms": 8.4,
            "tcp_ms": 22.0,
            "tls_ms": 41.2,
            "ttfb_ms": 240.0,
            "content_type": "application/json",
            "process": {"pid": 9214, "name": "node.exe", "exe_path": None},
            "llm": None,
            "error": None,
            "tls_pinning_suspected": False,
            "mocked": False,
            "replayed": False,
        },
        {
            "id": "flow-grpc-1",
            "seq": 105,
            "started_at_ms": NOW - 5100,
            "method": "POST",
            "scheme": "https",
            "host": "telemetry.internal.dev",
            "path": "/otel.collector.trace.v1.TraceService/Export",
            "url": "https://telemetry.internal.dev/otel.collector.trace.v1.TraceService/Export",
            "status": 200,
            "protocol": "grpc",
            "state": "completed",
            "paused_phase": None,
            "req_bytes": 14200,
            "res_bytes": 48,
            "duration_ms": 64.3,
            "ttfb_ms": 58.1,
            "content_type": "application/grpc",
            "process": {"pid": 9214, "name": "node.exe", "exe_path": None},
            "llm": None,
            "error": None,
            "tls_pinning_suspected": False,
            "mocked": False,
            "replayed": False,
        },
        {
            "id": "flow-ws-1",
            "seq": 104,
            "started_at_ms": NOW - 6800,
            "method": "GET",
            "scheme": "wss",
            "host": "realtime.supabase.co",
            "path": "/realtime/v1/websocket?vsn=1.0.0",
            "url": "wss://realtime.supabase.co/realtime/v1/websocket?vsn=1.0.0",
            "status": 101,
            "protocol": "websocket",
            "state": "completed",
            "paused_phase": None,
            "req_bytes": 1240,
            "res_bytes": 8920,
            "duration_ms": 1120.0,
            "ttfb_ms": 94.0,
            "content_type": "websocket",
            "process": {"pid": 6120, "name": "chrome.exe", "exe_path": None},
            "llm": None,
            "error": None,
            "tls_pinning_suspected": False,
            "mocked": False,
            "replayed": False,
        },
        {
            "id": "flow-mock-1",
            "seq": 103,
            "started_at_ms": NOW - 8200,
            "method": "GET",
            "scheme": "https",
            "host": "api.myapp.local",
            "path": "/v1/flags?env=staging",
            "url": "https://api.myapp.local/v1/flags?env=staging",
            "status": 200,
            "protocol": "http2",
            "state": "completed",
            "paused_phase": None,
            "req_bytes": 0,
            "res_bytes": 37,
            "duration_ms": 1.4,
            "ttfb_ms": 1.4,
            "content_type": "application/json",
            "process": {"pid": 6120, "name": "chrome.exe", "exe_path": None},
            "llm": None,
            "error": None,
            "tls_pinning_suspected": False,
            "mocked": True,
            "replayed": False,
        },
        {
            "id": "flow-llm-2",
            "seq": 102,
            "started_at_ms": NOW - 11000,
            "method": "POST",
            "scheme": "https",
            "host": "api.openai.com",
            "path": "/v1/responses",
            "url": "https://api.openai.com/v1/responses",
            "status": 200,
            "protocol": "llm",
            "state": "completed",
            "paused_phase": None,
            "req_bytes": 2180,
            "res_bytes": 9640,
            "duration_ms": 940.7,
            "dns_ms": 5.2,
            "tcp_ms": 19.8,
            "tls_ms": 38.0,
            "ttfb_ms": 195.0,
            "content_type": "text/event-stream",
            "process": {"pid": 18204, "name": "python.exe", "exe_path": None},
            "llm": {
                "provider": "openai",
                "model": "gpt-5.4",
                "stream": True,
                "input_tokens": 1120,
                "output_tokens": 286,
                "cached_tokens": 512,
                "reasoning_tokens": 92,
                "ttft_ms": 204.0,
                "tps": 388.1,
                "estimated_cost_usd": 0.00543,
                "stop_reason": "completed",
                "tool_calls_count": 0,
            },
            "error": None,
            "tls_pinning_suspected": False,
            "mocked": False,
            "replayed": False,
        },
        {
            "id": "flow-tls-1",
            "seq": 101,
            "started_at_ms": NOW - 14000,
            "method": "CONNECT",
            "scheme": "https",
            "host": "pinned.bank-app.com",
            "path": ":443",
            "url": "https://pinned.bank-app.com:443",
            "status": None,
            "protocol": "tunnel",
            "state": "error",
            "paused_phase": None,
            "req_bytes": 0,
            "res_bytes": 0,
            "duration_ms": 12.0,
            "ttfb_ms": None,
            "content_type": None,
            "process": {"pid": 6120, "name": "chrome.exe", "exe_path": None},
            "llm": None,
            "error": "TLS handshake rejected by client: received fatal alert: CertificateUnknown",
            "tls_pinning_suspected": True,
            "mocked": False,
            "replayed": False,
        },
    ],
    "details": {},
    "ai": {},
    "frames": {},
}

MOCK_DATA["details"]["flow-llm-1"] = {
    "summary": MOCK_DATA["flows"][0],
    "http_version": "HTTP/2",
    "timing": {
        "started_at_ms": NOW - 1200,
        "dns_ms": 4.1,
        "tcp_ms": 18.2,
        "tls_ms": 34.6,
        "ttfb_ms": 214.2,
        "ttft_ms": 228.5,
        "total_ms": 1482.4,
    },
    "req_headers": [
        {"name": "anthropic-version", "value": "2023-06-01"},
        {"name": "x-api-key", "value": "[REDACTED len=108 fp=7f2c9a]"},
        {"name": "content-type", "value": "application/json"},
        {"name": "accept", "value": "text/event-stream"},
    ],
    "res_headers": [
        {"name": "content-type", "value": "text/event-stream; charset=utf-8"},
        {"name": "request-id", "value": "req_011CZ9aRustbatDemo"},
        {"name": "anthropic-ratelimit-tokens-remaining", "value": "194200"},
    ],
    "req_body_text": json.dumps(
        {
            "model": "claude-sonnet-4-6",
            "max_tokens": 2048,
            "stream": True,
            "system": "You are debugging a failing Stripe checkout webhook locally.",
            "messages": [
                {
                    "role": "user",
                    "content": "Inspect why /v1/payment_intents/pi_3Qx8/confirm returned 402 and check the payload.",
                }
            ],
        },
        indent=2,
    ),
    "req_body_b64": None,
    "req_body_size": 4120,
    "req_body_truncated": False,
    "res_body_text": json.dumps(
        {
            "id": "msg_01RustbatStreamCoalesced",
            "model": "claude-sonnet-4-6",
            "stop_reason": "tool_use",
            "usage": {
                "input_tokens": 2840,
                "cache_read_input_tokens": 1920,
                "output_tokens": 412,
                "reasoning_tokens": 148,
            },
            "content": [
                {"type": "text", "text": "Checking the captured 402 Stripe flow via Rustbat MCP."},
                {
                    "type": "tool_use",
                    "id": "toolu_019x",
                    "name": "get_flow_detail",
                    "input": {"flow_id": "flow-err-1"},
                },
            ],
        },
        indent=2,
    ),
    "res_body_b64": None,
    "res_body_size": 18432,
    "res_body_truncated": False,
    "req_sha256": "e3b0c44298fc1c14",
    "res_sha256": "88d4266fd4e6338d",
    "stream_frames_count": 46,
    "grpc_status": None,
    "grpc_message": None,
    "notes": None,
}

MOCK_DATA["ai"]["flow-llm-1"] = {
    "kind": "llm",
    "turn": {
        "summary": MOCK_DATA["flows"][0]["llm"],
        "system": "You are debugging a failing Stripe checkout webhook locally.",
        "messages": [
            {
                "role": "user",
                "content": "Inspect why /v1/payment_intents/pi_3Qx8/confirm returned 402 and check the payload.",
            }
        ],
        "thinking": "Flow #106 hit HTTP 402 on api.stripe.com. Call get_flow_detail with redacted headers to inspect the decline_code without exposing Authorization.",
        "assistant_output": "Checking the captured 402 Stripe flow via Rustbat MCP.",
        "tool_calls": [
            {
                "id": "toolu_019x",
                "name": "get_flow_detail",
                "arguments": '{"flow_id": "flow-err-1"}',
            }
        ],
    },
}

MOCK_DATA["details"]["flow-err-1"] = {
    "summary": MOCK_DATA["flows"][2],
    "http_version": "HTTP/2",
    "timing": {
        "started_at_ms": NOW - 3900,
        "tcp_ms": 22.0,
        "tls_ms": 41.2,
        "ttfb_ms": 342.0,
        "total_ms": 388.2,
    },
    "req_headers": [
        {"name": "authorization", "value": "[REDACTED len=54 fp=41a8d2]"},
        {"name": "content-type", "value": "application/json"},
    ],
    "res_headers": [
        {"name": "content-type", "value": "application/json"},
        {"name": "stripe-version", "value": "2026-08-24"},
    ],
    "req_body_text": '{"payment_method":"pm_card_chargeDeclined","confirm":true}',
    "req_body_b64": None,
    "req_body_size": 612,
    "req_body_truncated": False,
    "res_body_text": json.dumps(
        {
            "error": {
                "code": "card_declined",
                "decline_code": "insufficient_funds",
                "message": "Your card has insufficient funds.",
                "type": "card_error",
            }
        },
        indent=2,
    ),
    "res_body_b64": None,
    "res_body_size": 844,
    "res_body_truncated": False,
    "req_sha256": None,
    "res_sha256": None,
    "stream_frames_count": 0,
    "grpc_status": None,
    "grpc_message": None,
    "notes": None,
}

class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(DIST), **kwargs)
    def log_message(self, format, *args):
        pass

def main():
    httpd = socketserver.TCPServer(("127.0.0.1", 0), QuietHandler)
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        ctx = browser.new_context(viewport={"width": 1440, "height": 900}, device_scale_factor=2)
        page = ctx.new_page()
        page.add_init_script(f"window.__RUSTBAT_MOCK__ = {json.dumps(MOCK_DATA)};")

        page.goto(f"http://127.0.0.1:{port}/", wait_until="networkidle")
        page.wait_for_timeout(500)
        page.screenshot(path=str(OUT / "rustbat-studio-dark.png"))

        # Switch to LLM Turn tab
        page.get_by_role("button", name="LLM Turn").click()
        page.wait_for_timeout(300)
        page.screenshot(path=str(OUT / "rustbat-llm-turn.png"))

        # Open AI Observatory modal
        page.get_by_role("button", name="AI Stats").click()
        page.wait_for_timeout(300)
        page.screenshot(path=str(OUT / "rustbat-ai-observatory.png"))
        page.keyboard.press("Escape")
        page.mouse.click(10, 10)
        page.wait_for_timeout(200)

        # Switch to Lab Light theme
        page.locator("button[title='Toggle Obsidian / Lab Light theme']").click()
        page.wait_for_timeout(300)
        page.screenshot(path=str(OUT / "rustbat-studio-light.png"))

        browser.close()
    httpd.shutdown()
    print("Captured screenshots:", [p.name for p in sorted(OUT.glob("*.png"))])

if __name__ == "__main__":
    main()
