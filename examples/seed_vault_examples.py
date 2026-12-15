#!/usr/bin/env python3
"""Seed realistic Vault-project example traffic into Rustbat's SQLite store + HAR archive.

Usage:
    python examples/seed_vault_examples.py            # appends to %LOCALAPPDATA%\\Rustbat\\flows.db
    python examples/seed_vault_examples.py --reset    # clears flows first, then seeds 18 examples
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import sqlite3
import struct
import time
import uuid
import zlib
from datetime import datetime, timezone
from pathlib import Path


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def encode_varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def pb_varint(field_num: int, val: int) -> bytes:
    return encode_varint((field_num << 3) | 0) + encode_varint(val)


def pb_bytes(field_num: int, payload: bytes) -> bytes:
    return encode_varint((field_num << 3) | 2) + encode_varint(len(payload)) + payload


def grpc_frame(msg: bytes) -> bytes:
    return b"\x00" + struct.pack(">I", len(msg)) + msg


def make_badge_png(size: int = 128) -> bytes:
    """Generate a valid 128x128 RGB PNG preview badge (obsidian + copper + cyan)."""
    raw = bytearray()
    for y in range(size):
        raw.append(0)  # PNG filter type 0
        for x in range(size):
            dx = (x - size / 2) / (size / 2)
            dy = (y - size / 2) / (size / 2)
            dist = (dx * dx + dy * dy) ** 0.5
            # Diagonal stylized blade/ring emblem
            if 0.68 <= dist <= 0.78:
                r, g, b = 34, 211, 238  # cyan ring
            elif abs(dx + dy) < 0.14 and dist < 0.62:
                r, g, b = 255, 107, 44  # copper slash
            elif dist < 0.68:
                r, g, b = 20, 26, 38
            else:
                r, g, b = 11, 14, 20
            raw.extend((r, g, b))

    def chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(bytes(raw), 9))
        + chunk(b"IEND", b"")
    )


def hdrs(pairs: list[tuple[str, str]]) -> list[dict[str, str]]:
    return [{"name": k, "value": v} for k, v in pairs]


def build_vault_examples() -> tuple[list[dict], list[dict]]:
    """Return (db_records, har_entries)."""
    t0 = int(time.time() * 1000) - 16_000

    # --- 1. Anthropic Claude Sonnet 4.5 streaming SSE (rust-z thermal analysis) ---
    anth_req = json.dumps(
        {
            "model": "claude-sonnet-4-5-20250929",
            "max_tokens": 1024,
            "stream": True,
            "system": "You are the Rust-Z hardware telemetry assistant. Analyze sensor spikes concisely.",
            "messages": [
                {
                    "role": "user",
                    "content": "My RTX 4060 Laptop GPU hit 84C during the Rust-Z Stress Lab burn. Check thermals and advise.",
                }
            ],
            "tools": [
                {
                    "name": "get_thermal_summary",
                    "description": "Read CPU/GPU/NVMe temperatures from Rust-Z MCP",
                    "input_schema": {"type": "object", "properties": {"window_sec": {"type": "integer"}}},
                }
            ],
        },
        indent=2,
    )
    anth_sse = "\n".join(
        [
            "event: message_start",
            'data: {"type":"message_start","message":{"id":"msg_01RustZ99","type":"message","role":"assistant","model":"claude-sonnet-4-5-20250929","usage":{"input_tokens":1840,"cache_read_input_tokens":1420,"output_tokens":1}}}',
            "",
            "event: content_block_start",
            'data: {"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":""}}',
            "",
            "event: content_block_delta",
            'data: {"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"84C on a mobile Ada die is just below the 87C thermal throttle ceiling. Let me pull the 60s Rust-Z sensor window before suggesting fan curves."}}',
            "",
            "event: content_block_stop",
            'data: {"type":"content_block_stop","index":0}',
            "",
            "event: content_block_start",
            'data: {"type":"content_block_start","index":1,"content_block":{"type":"text","text":""}}',
            "",
            "event: content_block_delta",
            'data: {"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"Pulling live 60-second CPU/GPU/NVMe telemetry from Rust-Z first. At 84 °C you are 3 °C below NVIDIA mobile thermal throttle; I will verify PerfCap reason and sustained package power."}}',
            "",
            "event: content_block_stop",
            'data: {"type":"content_block_stop","index":1}',
            "",
            "event: content_block_start",
            'data: {"type":"content_block_start","index":2,"content_block":{"type":"tool_use","id":"toolu_01RzTherm","name":"get_thermal_summary","input":{}}}',
            "",
            "event: content_block_delta",
            'data: {"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"{\\"window_sec\\": 60}"}}',
            "",
            "event: content_block_stop",
            'data: {"type":"content_block_stop","index":2}',
            "",
            "event: message_delta",
            'data: {"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":112}}',
            "",
            "event: message_stop",
            'data: {"type":"message_stop"}',
            "",
        ]
    )

    # --- 2. OpenAI GPT-5.2 streaming SSE (token-dashboard spend audit) ---
    oai_req = json.dumps(
        {
            "model": "gpt-5.2",
            "stream": True,
            "stream_options": {"include_usage": True},
            "messages": [
                {"role": "system", "content": "Analyze Codex / Claude Code token efficiency metrics."},
                {"role": "user", "content": "Why did my vault session hit 142k input tokens in 12 minutes?"},
            ],
        },
        indent=2,
    )
    oai_sse = "\n".join(
        [
            'data: {"id":"chatcmpl-td-881","object":"chat.completion.chunk","model":"gpt-5.2","choices":[{"index":0,"delta":{"role":"assistant","reasoning_content":"Checking cache hit ratio vs uncached tool outputs in token-dashboard."},"finish_reason":null}]}',
            "",
            'data: {"id":"chatcmpl-td-881","object":"chat.completion.chunk","model":"gpt-5.2","choices":[{"index":0,"delta":{"content":"Three unfiltered `read_file` dumps over 35 KB invalidated the prompt prefix cache twice. Switching to scoped line ranges cuts spend by ~68%."},"finish_reason":null}]}',
            "",
            'data: {"id":"chatcmpl-td-881","object":"chat.completion.chunk","model":"gpt-5.2","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_td_01","type":"function","function":{"name":"audit_session_spend","arguments":"{\\"top_n\\":5}"}}]},"finish_reason":"tool_calls"}]}',
            "",
            'data: {"id":"chatcmpl-td-881","object":"chat.completion.chunk","model":"gpt-5.2","choices":[],"usage":{"prompt_tokens":4120,"completion_tokens":286,"prompt_tokens_details":{"cached_tokens":3100},"completion_tokens_details":{"reasoning_tokens":148}}}',
            "",
            "data: [DONE]",
            "",
        ]
    )

    # --- 3. Gemini 2.5 Pro non-streaming (AsetGenAI sprite prompt) ---
    gem_req = json.dumps(
        {
            "contents": [
                {
                    "role": "user",
                    "parts": [{"text": "Generate isometric PBR material tags for a Pixel 2D RPG obsidian shrine tile."}],
                }
            ]
        },
        indent=2,
    )
    gem_res = json.dumps(
        {
            "candidates": [
                {
                    "content": {
                        "role": "model",
                        "parts": [
                            {
                                "text": "Use base albedo #161A22, roughness 0.42 with cyan emissive rune mask (#22D3EE) at 1.8x intensity for crisp isometric contrast."
                            }
                        ],
                    },
                    "finishReason": "STOP",
                }
            ],
            "usageMetadata": {
                "promptTokenCount": 620,
                "candidatesTokenCount": 94,
                "cachedContentTokenCount": 380,
                "thoughtsTokenCount": 42,
            },
            "modelVersion": "gemini-2.5-pro",
        },
        indent=2,
    )

    # --- 4. MCP tool call (rust-z stdio wrapper) ---
    mcp1_req = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {"name": "get_thermal_summary", "arguments": {"window_sec": 60}},
        }
    )
    mcp1_res = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 7,
            "result": {
                "content": [
                    {
                        "type": "text",
                        "text": json.dumps(
                            {
                                "cpu_pkg_c": 71.4,
                                "gpu_core_c": 83.8,
                                "gpu_hotspot_c": 91.2,
                                "nvme_c": 44.0,
                                "perf_cap": "Power",
                                "rig_doctor_score": 88,
                            }
                        ),
                    }
                ],
                "isError": False,
            },
        },
        indent=2,
    )

    # --- 5. MCP tool call (token-dashboard) ---
    mcp2_req = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {"name": "audit_session_spend", "arguments": {"top_n": 5, "project": "rustbat"}},
        }
    )
    mcp2_res = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 12,
            "result": {
                "content": [
                    {
                        "type": "text",
                        "text": json.dumps(
                            {
                                "cache_hit_pct": 76.4,
                                "total_usd": 0.418,
                                "top_waste": ["unscoped recursive grep (fixed)", "full-file dump on lockfile"],
                            }
                        ),
                    }
                ],
                "isError": False,
            },
        },
        indent=2,
    )

    # --- 6. GraphQL Query (himtika-site) ---
    gql1_req = json.dumps(
        {
            "operationName": "GetMemberDirectory",
            "query": "query GetMemberDirectory($division: String!, $limit: Int = 10) {\n  members(division: $division, limit: $limit) {\n    id\n    fullName\n    role\n    cohort\n    activeProjects\n  }\n  stats {\n    totalActive\n    onlineNow\n  }\n}",
            "variables": {"division": "Ristek", "limit": 10},
        },
        indent=2,
    )
    gql1_res = json.dumps(
        {
            "data": {
                "members": [
                    {"id": "him-001", "fullName": "Vijay Brara", "role": "Lead Engineer", "cohort": 2023, "activeProjects": ["himtika-site", "sipejar-compass"]},
                    {"id": "him-014", "fullName": "Nadia Putri", "role": "UI/UX Designer", "cohort": 2024, "activeProjects": ["website-em"]},
                    {"id": "him-029", "fullName": "Raka Pratama", "role": "Backend Dev", "cohort": 2024, "activeProjects": ["himtika-site"]},
                ],
                "stats": {"totalActive": 64, "onlineNow": 9},
            }
        },
        indent=2,
    )

    # --- 7. GraphQL Mutation with partial error (sipejar-compass) ---
    gql2_req = json.dumps(
        {
            "operationName": "SubmitAssignmentDraft",
            "query": "mutation SubmitAssignmentDraft($courseId: ID!, $fileHash: String!) {\n  submitDraft(courseId: $courseId, fileHash: $fileHash) {\n    submissionId\n    status\n  }\n}",
            "variables": {"courseId": "IF302-UIUX", "fileHash": "sha256:9f2c8b11e402"},
        },
        indent=2,
    )
    gql2_res = json.dumps(
        {
            "data": {"submitDraft": None},
            "errors": [
                {
                    "message": "Submission window closed 4 minutes ago for IF302-UIUX",
                    "path": ["submitDraft"],
                    "extensions": {"code": "DEADLINE_EXCEEDED", "graceMinutesRemaining": 0},
                }
            ],
        },
        indent=2,
    )

    # --- 8. WebSocket Binance BTC/USDT live stream (btc-dashboard) ---
    ws_frames = [
        {"index": 0, "ts_ms": t0 + 4200, "direction": "clienttoserver", "opcode": "text", "size": 68, "payload_text": '{"method":"SUBSCRIBE","params":["btcusdt@aggTrade"],"id":1}', "payload_b64": None},
        {"index": 1, "ts_ms": t0 + 4280, "direction": "servertoclient", "opcode": "text", "size": 25, "payload_text": '{"result":null,"id":1}', "payload_b64": None},
        {"index": 2, "ts_ms": t0 + 4520, "direction": "servertoclient", "opcode": "text", "size": 122, "payload_text": '{"e":"aggTrade","s":"BTCUSDT","p":"98412.50","q":"0.14500","m":false,"T":1797351004520}', "payload_b64": None},
        {"index": 3, "ts_ms": t0 + 4810, "direction": "servertoclient", "opcode": "text", "size": 122, "payload_text": '{"e":"aggTrade","s":"BTCUSDT","p":"98418.20","q":"0.42000","m":false,"T":1797351004810}', "payload_b64": None},
        {"index": 4, "ts_ms": t0 + 5190, "direction": "servertoclient", "opcode": "text", "size": 122, "payload_text": '{"e":"aggTrade","s":"BTCUSDT","p":"98409.00","q":"0.08800","m":true,"T":1797351005190}', "payload_b64": None},
        {"index": 5, "ts_ms": t0 + 5630, "direction": "servertoclient", "opcode": "text", "size": 123, "payload_text": '{"e":"aggTrade","s":"BTCUSDT","p":"98425.75","q":"1.05000","m":false,"T":1797351005630}', "payload_b64": None},
        {"index": 6, "ts_ms": t0 + 6040, "direction": "servertoclient", "opcode": "text", "size": 122, "payload_text": '{"e":"aggTrade","s":"BTCUSDT","p":"98431.10","q":"0.21500","m":false,"T":1797351006040}', "payload_b64": None},
        {"index": 7, "ts_ms": t0 + 6490, "direction": "servertoclient", "opcode": "text", "size": 122, "payload_text": '{"e":"aggTrade","s":"BTCUSDT","p":"98429.90","q":"0.06400","m":true,"T":1797351006490}', "payload_b64": None},
    ]

    # --- 9. gRPC / Protobuf binary payload (mirage-realms match telemetry) ---
    pb_inner = pb_bytes(1, b"mirage-arena-sea-04") + pb_varint(2, 60) + pb_varint(3, 18)
    grpc_req_raw = grpc_frame(
        pb_bytes(1, b"player_vijay_01")
        + pb_varint(2, 1420)
        + pb_bytes(3, b"MirageBlade_Mk3")
        + pb_bytes(4, pb_inner)
    )
    grpc_res_raw = grpc_frame(
        pb_varint(1, 1)
        + pb_bytes(2, b"SYNC_OK")
        + pb_varint(3, 1421)
        + pb_bytes(4, pb_bytes(1, b"server_tick_verified") + pb_varint(2, 11))
    )

    # --- 10. Roblox Open Cloud API (steal-a-engine / snipe-a-ufo) ---
    rbx_req = json.dumps(
        {
            "value": {
                "coins": 48250,
                "inventory": ["UFO_Sniper_V2", "Gravity_Grapple", "Stealth_Cloak"],
                "bestRunSeconds": 41.82,
            }
        },
        indent=2,
    )
    rbx_res = json.dumps(
        {
            "path": "universes/84920144/data-stores/player_profiles/entries/vijay",
            "revisionId": "08DC9B3F22A1.0000000042",
            "createTime": "2026-12-15T16:12:08Z",
            "state": "ACTIVE",
        },
        indent=2,
    )

    # --- 11 & 12. Paired JSON flows for MergeView Diff (token-dashboard v1 vs v2) ---
    diff_v1 = json.dumps(
        {
            "range": "7d",
            "project": "rustbat",
            "sessions": 14,
            "tokens": {"input": 1_842_100, "cached": 612_000, "output": 118_400},
            "cacheHitRatio": 0.332,
            "estimatedCostUsd": 6.42,
            "alerts": ["large uncached reads in apps/desktop", "context grew >180k without compact"],
        },
        indent=2,
    )
    diff_v2 = json.dumps(
        {
            "range": "7d",
            "project": "rustbat",
            "sessions": 14,
            "tokens": {"input": 1_842_100, "cached": 1_455_260, "output": 114_900},
            "cacheHitRatio": 0.790,
            "estimatedCostUsd": 2.18,
            "alerts": [],
        },
        indent=2,
    )

    # --- 13. Valid PNG binary asset (AsetGenAI preview) ---
    png_bytes = make_badge_png(128)

    # --- 14. Mocked Laravel + Inertia API (website-em) ---
    laravel_res = json.dumps(
        {
            "component": "Events/Index",
            "props": {
                "auth": {"user": {"id": 1, "name": "Vijay Brara", "role": "superadmin"}},
                "events": {
                    "current_page": 1,
                    "per_page": 20,
                    "total": 3,
                    "data": [
                        {"id": 101, "slug": "workshop-gim-marathon-2026", "title": "Workshop Gim Marathon", "status": "published"},
                        {"id": 102, "slug": "rust-systems-night", "title": "Rust Systems Night", "status": "draft"},
                    ],
                },
            },
            "url": "/api/v2/events?page=1&per_page=20",
            "version": "vite-8c2f10a",
        },
        indent=2,
    )

    # --- 15. 502 Upstream error (folio-pdf) ---
    pdf_req = json.dumps({"template": "cv-senior-swe", "source": "CV_VijaypalSinghBrara.md", "dpi": 300}, indent=2)
    pdf_res = json.dumps(
        {
            "error": "upstream_timeout",
            "message": "Chromium headless PDF worker did not respond within 15000ms",
            "workerId": "pdf-render-02",
            "requestId": "req_folio_502_8a11",
        },
        indent=2,
    )

    # --- 16. 429 Rate limit (OpenAI) ---
    rl_req = json.dumps({"model": "gpt-5.2", "messages": [{"role": "user", "content": "Batch embed 500 vault markdown notes"}]}, indent=2)
    rl_res = json.dumps(
        {
            "error": {
                "message": "Rate limit reached for gpt-5.2 in organization org-vault-dev on tokens per min (TPM): Limit 120000, Used 119840.",
                "type": "tokens",
                "code": "rate_limit_exceeded",
            }
        },
        indent=2,
    )

    # --- 17. Second Anthropic Claude Opus 4.6 turn (AI Observatory multi-model chart) ---
    opus_req = json.dumps(
        {
            "model": "claude-opus-4-6",
            "max_tokens": 1024,
            "stream": True,
            "system": "Review Rust hyper/rustls proxy architecture.",
            "messages": [{"role": "user", "content": "Verify whether HTTP/2 upstream pooling handles GOAWAY frames cleanly."}],
        },
        indent=2,
    )
    opus_sse = "\n".join(
        [
            "event: message_start",
            'data: {"type":"message_start","message":{"id":"msg_01OpusPool","type":"message","role":"assistant","model":"claude-opus-4-6","usage":{"input_tokens":3240,"cache_read_input_tokens":2600,"output_tokens":1}}}',
            "",
            "event: content_block_start",
            'data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}',
            "",
            "event: content_block_delta",
            'data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Yes — `H2Pool::get` checks `sender.is_ready()` and evicts closed/GOAWAY entries before dialing a fresh TLS+ALPN connection, falling back cleanly to HTTP/1.1 when ALPN does not negotiate `h2`."}}',
            "",
            "event: content_block_stop",
            'data: {"type":"content_block_stop","index":0}',
            "",
            "event: message_delta",
            'data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":164}}',
            "",
            "event: message_stop",
            'data: {"type":"message_stop"}',
            "",
        ]
    )

    records: list[dict] = [
        {
            "offset_ms": 0,
            "method": "POST",
            "scheme": "https",
            "host": "api.anthropic.com",
            "path": "/v1/messages",
            "status": 200,
            "protocol": "llm",
            "state": "completed",
            "dns_ms": 11.4,
            "tcp_ms": 22.1,
            "tls_ms": 38.6,
            "ttfb_ms": 218.0,
            "ttft_ms": 224.0,
            "duration_ms": 1480.5,
            "process": {"pid": 14210, "name": "rust-z.exe", "exe_path": r"C:\Users\Vijay Brara\the vault\rust-z\release\rust-z.exe"},
            "req_headers": hdrs([("host", "api.anthropic.com"), ("content-type", "application/json"), ("anthropic-version", "2023-06-01"), ("x-api-key", "sk-ant-api03-vault-demo-key-99481029384710")]),
            "res_headers": hdrs([("content-type", "text/event-stream; charset=utf-8"), ("request-id", "req_01RzAnthropic"), ("cf-ray", "8f91b2a0-SIN")]),
            "req_bytes": anth_req.encode(),
            "res_bytes": anth_sse.encode(),
            "llm": {"provider": "anthropic", "model": "claude-sonnet-4-5-20250929", "stream": True, "input_tokens": 1840, "output_tokens": 112, "cached_tokens": 1420, "reasoning_tokens": 64, "ttft_ms": 224.0, "tps": 89.2, "estimated_cost_usd": 0.0049, "stop_reason": "tool_use", "tool_calls_count": 1},
            "notes": "Vault example: Rust-Z thermal diagnosis via Claude Sonnet 4.5 SSE (thinking + tool_use)",
        },
        {
            "offset_ms": 950,
            "method": "RPC",
            "scheme": "stdio",
            "host": "rust-z-mcp",
            "path": "/mcp/tools/call/get_thermal_summary",
            "status": 200,
            "protocol": "mcp",
            "state": "completed",
            "dns_ms": 0.0,
            "tcp_ms": 0.0,
            "tls_ms": 0.0,
            "ttfb_ms": 6.2,
            "duration_ms": 9.4,
            "process": {"pid": 14218, "name": "rustz.exe", "exe_path": r"C:\Users\Vijay Brara\the vault\rust-z\release\rustz.exe"},
            "req_headers": hdrs([("x-rustbat-transport", "stdio"), ("content-type", "application/json")]),
            "res_headers": hdrs([("x-rustbat-transport", "stdio"), ("content-type", "application/json")]),
            "req_bytes": mcp1_req.encode(),
            "res_bytes": mcp1_res.encode(),
            "notes": "Vault example: Captured via `rustbat mcp-wrap` wrapping Rust-Z 14-tool MCP",
        },
        {
            "offset_ms": 1820,
            "method": "POST",
            "scheme": "https",
            "host": "api.himtika.local",
            "path": "/graphql",
            "status": 200,
            "protocol": "graphql",
            "state": "completed",
            "dns_ms": 2.1,
            "tcp_ms": 4.8,
            "tls_ms": 14.2,
            "ttfb_ms": 42.6,
            "duration_ms": 58.3,
            "graphql_op": "query GetMemberDirectory",
            "process": {"pid": 9820, "name": "node.exe", "exe_path": r"C:\Program Files\nodejs\node.exe"},
            "req_headers": hdrs([("host", "api.himtika.local"), ("content-type", "application/json"), ("authorization", "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.vault_himtika_demo_token")]),
            "res_headers": hdrs([("content-type", "application/json; charset=utf-8"), ("x-powered-by", "Laravel-Octane")]),
            "req_bytes": gql1_req.encode(),
            "res_bytes": gql1_res.encode(),
            "notes": "Vault example: himtika-site GraphQL query + JSON Tree Explorer",
        },
        {
            "offset_ms": 2650,
            "method": "POST",
            "scheme": "https",
            "host": "api.sipejar-compass.local",
            "path": "/graphql",
            "status": 200,
            "protocol": "graphql",
            "state": "completed",
            "dns_ms": 1.8,
            "tcp_ms": 3.9,
            "tls_ms": 12.7,
            "ttfb_ms": 68.4,
            "duration_ms": 84.1,
            "graphql_op": "mutation SubmitAssignmentDraft",
            "process": {"pid": 9820, "name": "node.exe", "exe_path": r"C:\Program Files\nodejs\node.exe"},
            "req_headers": hdrs([("host", "api.sipejar-compass.local"), ("content-type", "application/json")]),
            "res_headers": hdrs([("content-type", "application/json; charset=utf-8")]),
            "req_bytes": gql2_req.encode(),
            "res_bytes": gql2_res.encode(),
            "notes": "Vault example: sipejar-compass GraphQL mutation with structured errors",
        },
        {
            "offset_ms": 3400,
            "method": "POST",
            "scheme": "https",
            "host": "api.openai.com",
            "path": "/v1/chat/completions",
            "status": 200,
            "protocol": "llm",
            "state": "completed",
            "dns_ms": 9.8,
            "tcp_ms": 26.4,
            "tls_ms": 41.0,
            "ttfb_ms": 310.0,
            "ttft_ms": 316.0,
            "duration_ms": 1820.0,
            "process": {"pid": 18440, "name": "python.exe", "exe_path": r"C:\Python312\python.exe"},
            "req_headers": hdrs([("host", "api.openai.com"), ("content-type", "application/json"), ("authorization", "Bearer sk-proj-vault-token-dashboard-demo-918273645")]),
            "res_headers": hdrs([("content-type", "text/event-stream; charset=utf-8"), ("x-request-id", "req_oai_td_881")]),
            "req_bytes": oai_req.encode(),
            "res_bytes": oai_sse.encode(),
            "llm": {"provider": "openai", "model": "gpt-5.2", "stream": True, "input_tokens": 4120, "output_tokens": 286, "cached_tokens": 3100, "reasoning_tokens": 148, "ttft_ms": 316.0, "tps": 189.4, "estimated_cost_usd": 0.0086, "stop_reason": "tool_calls", "tool_calls_count": 1},
            "notes": "Vault example: token-dashboard GPT-5.2 reasoning + tool call stream",
        },
        {
            "offset_ms": 4150,
            "method": "GET",
            "scheme": "wss",
            "host": "stream.binance.com",
            "path": "/ws/btcusdt@aggTrade",
            "status": 101,
            "protocol": "websocket",
            "state": "completed",
            "dns_ms": 14.2,
            "tcp_ms": 31.5,
            "tls_ms": 48.2,
            "ttfb_ms": 54.0,
            "duration_ms": 2290.0,
            "process": {"pid": 12088, "name": "btc-dashboard.exe", "exe_path": r"C:\Users\Vijay Brara\the vault\btc-dashboard\btc-dashboard.exe"},
            "req_headers": hdrs([("host", "stream.binance.com"), ("upgrade", "websocket"), ("connection", "Upgrade")]),
            "res_headers": hdrs([("upgrade", "websocket"), ("connection", "Upgrade")]),
            "req_bytes": b"",
            "res_bytes": b"",
            "frames": ws_frames,
            "notes": "Vault example: btc-dashboard live WebSocket BTCUSDT aggTrade stream (8 frames)",
        },
        {
            "offset_ms": 5100,
            "method": "RPC",
            "scheme": "stdio",
            "host": "token-dashboard-mcp",
            "path": "/mcp/tools/call/audit_session_spend",
            "status": 200,
            "protocol": "mcp",
            "state": "completed",
            "dns_ms": 0.0,
            "tcp_ms": 0.0,
            "tls_ms": 0.0,
            "ttfb_ms": 8.1,
            "duration_ms": 11.8,
            "process": {"pid": 18492, "name": "node.exe", "exe_path": r"C:\Program Files\nodejs\node.exe"},
            "req_headers": hdrs([("x-rustbat-transport", "stdio"), ("content-type", "application/json")]),
            "res_headers": hdrs([("x-rustbat-transport", "stdio"), ("content-type", "application/json")]),
            "req_bytes": mcp2_req.encode(),
            "res_bytes": mcp2_res.encode(),
            "notes": "Vault example: token-dashboard MCP audit call",
        },
        {
            "offset_ms": 5850,
            "method": "POST",
            "scheme": "https",
            "host": "telemetry.mirage-realms.local",
            "path": "/mirage.v1.MatchService/SyncPlayerState",
            "status": 200,
            "protocol": "grpc",
            "state": "completed",
            "dns_ms": 3.4,
            "tcp_ms": 11.2,
            "tls_ms": 19.8,
            "ttfb_ms": 27.5,
            "duration_ms": 39.2,
            "grpc_status": 0,
            "grpc_message": "OK",
            "process": {"pid": 22104, "name": "RobloxStudioBeta.exe", "exe_path": r"C:\Users\Vijay Brara\AppData\Local\Roblox\Versions\RobloxStudioBeta.exe"},
            "req_headers": hdrs([("host", "telemetry.mirage-realms.local"), ("content-type", "application/grpc"), ("te", "trailers")]),
            "res_headers": hdrs([("content-type", "application/grpc"), ("grpc-status", "0")]),
            "req_bytes": grpc_req_raw,
            "res_bytes": grpc_res_raw,
            "binary": True,
            "notes": "Vault example: mirage-realms binary gRPC/Protobuf frame (test Protobuf & Hex viewers)",
        },
        {
            "offset_ms": 6620,
            "method": "POST",
            "scheme": "https",
            "host": "apis.roblox.com",
            "path": "/cloud/v2/universes/84920144/data-stores/player_profiles/entries?id=vijay",
            "status": 200,
            "protocol": "http2",
            "state": "completed",
            "dns_ms": 12.6,
            "tcp_ms": 34.0,
            "tls_ms": 52.4,
            "ttfb_ms": 118.2,
            "duration_ms": 142.8,
            "process": {"pid": 22104, "name": "RobloxStudioBeta.exe", "exe_path": r"C:\Users\Vijay Brara\AppData\Local\Roblox\Versions\RobloxStudioBeta.exe"},
            "req_headers": hdrs([("host", "apis.roblox.com"), ("content-type", "application/json"), ("x-api-key", "rbx_opencloud_demo_secret_key_884209112")]),
            "res_headers": hdrs([("content-type", "application/json"), ("x-roblox-region", "ap-southeast-1")]),
            "req_bytes": rbx_req.encode(),
            "res_bytes": rbx_res.encode(),
            "notes": "Vault example: steal-a-engine / snipe-a-ufo Roblox Open Cloud DataStore write",
        },
        {
            "offset_ms": 7450,
            "method": "GET",
            "scheme": "https",
            "host": "api.token-dashboard.local",
            "path": "/api/v1/sessions/summary?range=7d",
            "status": 200,
            "protocol": "http2",
            "state": "completed",
            "dns_ms": 1.2,
            "tcp_ms": 2.4,
            "tls_ms": 8.9,
            "ttfb_ms": 34.5,
            "duration_ms": 48.0,
            "process": {"pid": 18440, "name": "chrome.exe", "exe_path": r"C:\Program Files\Google\Chrome\Application\chrome.exe"},
            "req_headers": hdrs([("host", "api.token-dashboard.local"), ("accept", "application/json")]),
            "res_headers": hdrs([("content-type", "application/json"), ("etag", '"v1-before-cache-fix"')]),
            "req_bytes": b"",
            "res_bytes": diff_v1.encode(),
            "notes": "Diff baseline (v1): Right-click -> Pin Diff, then click flow #11 to inspect MergeView Diff",
        },
        {
            "offset_ms": 8150,
            "method": "GET",
            "scheme": "https",
            "host": "api.token-dashboard.local",
            "path": "/api/v1/sessions/summary?range=7d",
            "status": 200,
            "protocol": "http2",
            "state": "completed",
            "replayed": True,
            "dns_ms": 0.0,
            "tcp_ms": 0.0,
            "tls_ms": 0.0,
            "ttfb_ms": 21.3,
            "duration_ms": 31.4,
            "process": {"pid": 18440, "name": "chrome.exe", "exe_path": r"C:\Program Files\Google\Chrome\Application\chrome.exe"},
            "req_headers": hdrs([("host", "api.token-dashboard.local"), ("accept", "application/json"), ("x-rustbat-replay", "1")]),
            "res_headers": hdrs([("content-type", "application/json"), ("etag", '"v2-after-cache-fix"')]),
            "req_bytes": b"",
            "res_bytes": diff_v2.encode(),
            "notes": "Diff comparison (v2 replayed): pooled H2 reuse (0ms DNS/TCP/TLS) + 79% cache hit improvement",
        },
        {
            "offset_ms": 8900,
            "method": "POST",
            "scheme": "https",
            "host": "generativelanguage.googleapis.com",
            "path": "/v1beta/models/gemini-2.5-pro:generateContent",
            "status": 200,
            "protocol": "llm",
            "state": "completed",
            "dns_ms": 10.2,
            "tcp_ms": 24.1,
            "tls_ms": 39.5,
            "ttfb_ms": 482.0,
            "duration_ms": 612.4,
            "process": {"pid": 19120, "name": "node.exe", "exe_path": r"C:\Program Files\nodejs\node.exe"},
            "req_headers": hdrs([("host", "generativelanguage.googleapis.com"), ("content-type", "application/json"), ("x-goog-api-key", "AIzaSyVaultDemoKey918273645123456")]),
            "res_headers": hdrs([("content-type", "application/json; charset=utf-8")]),
            "req_bytes": gem_req.encode(),
            "res_bytes": gem_res.encode(),
            "llm": {"provider": "gemini", "model": "gemini-2.5-pro", "stream": False, "input_tokens": 620, "output_tokens": 94, "cached_tokens": 380, "reasoning_tokens": 42, "ttft_ms": 482.0, "tps": 153.5, "estimated_cost_usd": 0.0014, "stop_reason": "STOP", "tool_calls_count": 0},
            "notes": "Vault example: AsetGenAI / pixel-2d-rpg Gemini 2.5 Pro PBR material generation",
        },
        {
            "offset_ms": 9750,
            "method": "GET",
            "scheme": "https",
            "host": "assets.asetgenai.local",
            "path": "/renders/cyber-blade-preview.png",
            "status": 200,
            "protocol": "http2",
            "state": "completed",
            "dns_ms": 1.4,
            "tcp_ms": 3.1,
            "tls_ms": 9.8,
            "ttfb_ms": 18.4,
            "duration_ms": 44.6,
            "process": {"pid": 19120, "name": "chrome.exe", "exe_path": r"C:\Program Files\Google\Chrome\Application\chrome.exe"},
            "req_headers": hdrs([("host", "assets.asetgenai.local"), ("accept", "image/png,*/*")]),
            "res_headers": hdrs([("content-type", "image/png"), ("cache-control", "public, max-age=86400")]),
            "req_bytes": b"",
            "res_bytes": png_bytes,
            "binary": True,
            "notes": "Vault example: AsetGenAI PNG preview (test inline Image viewer + Hex PNG header `89 50 4E 47`)",
        },
        {
            "offset_ms": 10520,
            "method": "GET",
            "scheme": "https",
            "host": "api.website-em.local",
            "path": "/api/v2/events?page=1&per_page=20",
            "status": 200,
            "protocol": "http2",
            "state": "completed",
            "mocked": True,
            "dns_ms": 0.0,
            "tcp_ms": 0.0,
            "tls_ms": 0.0,
            "ttfb_ms": 1.8,
            "duration_ms": 2.4,
            "process": {"pid": 19120, "name": "chrome.exe", "exe_path": r"C:\Program Files\Google\Chrome\Application\chrome.exe"},
            "req_headers": hdrs([("host", "api.website-em.local"), ("x-inertia", "true"), ("accept", "application/json")]),
            "res_headers": hdrs([("content-type", "application/json"), ("x-inertia", "true"), ("x-rustbat-mock", "website-em-events")]),
            "req_bytes": b"",
            "res_bytes": laravel_res.encode(),
            "notes": "Vault example: website-em Laravel + Inertia response served from Mock Rule",
        },
        {
            "offset_ms": 11380,
            "method": "POST",
            "scheme": "https",
            "host": "api.folio-pdf.local",
            "path": "/v1/render/cv",
            "status": 502,
            "protocol": "http2",
            "state": "error",
            "dns_ms": 2.6,
            "tcp_ms": 6.1,
            "tls_ms": 15.0,
            "ttfb_ms": 1120.0,
            "duration_ms": 1148.9,
            "error": "Upstream returned 502 Bad Gateway",
            "process": {"pid": 15022, "name": "node.exe", "exe_path": r"C:\Program Files\nodejs\node.exe"},
            "req_headers": hdrs([("host", "api.folio-pdf.local"), ("content-type", "application/json")]),
            "res_headers": hdrs([("content-type", "application/json")]),
            "req_bytes": pdf_req.encode(),
            "res_bytes": pdf_res.encode(),
            "notes": "Vault example: folio-pdf 502 upstream timeout (try `status:>=500` filter or Right-Click -> Mock This Response)",
        },
        {
            "offset_ms": 12450,
            "method": "POST",
            "scheme": "https",
            "host": "api.openai.com",
            "path": "/v1/chat/completions",
            "status": 429,
            "protocol": "llm",
            "state": "error",
            "dns_ms": 0.0,
            "tcp_ms": 0.0,
            "tls_ms": 0.0,
            "ttfb_ms": 94.2,
            "duration_ms": 102.5,
            "error": "429 rate_limit_exceeded",
            "process": {"pid": 18440, "name": "python.exe", "exe_path": r"C:\Python312\python.exe"},
            "req_headers": hdrs([("host", "api.openai.com"), ("content-type", "application/json"), ("authorization", "Bearer sk-proj-vault-token-dashboard-demo-918273645")]),
            "res_headers": hdrs([("content-type", "application/json"), ("retry-after", "12")]),
            "req_bytes": rl_req.encode(),
            "res_bytes": rl_res.encode(),
            "llm": {"provider": "openai", "model": "gpt-5.2", "stream": False, "input_tokens": 0, "output_tokens": 0, "cached_tokens": 0, "reasoning_tokens": 0, "ttft_ms": 94.2, "tps": 0.0, "estimated_cost_usd": 0.0, "stop_reason": "rate_limit_exceeded", "tool_calls_count": 0},
            "notes": "Vault example: OpenAI 429 TPM rate limit error",
        },
        {
            "offset_ms": 13300,
            "method": "POST",
            "scheme": "https",
            "host": "api.anthropic.com",
            "path": "/v1/messages",
            "status": 200,
            "protocol": "llm",
            "state": "completed",
            "dns_ms": 0.0,
            "tcp_ms": 0.0,
            "tls_ms": 0.0,
            "ttfb_ms": 284.0,
            "ttft_ms": 290.0,
            "duration_ms": 1640.0,
            "process": {"pid": 16604, "name": "rustbat.exe", "exe_path": r"C:\Users\Vijay Brara\the vault\rustbat\release\rustbat.exe"},
            "req_headers": hdrs([("host", "api.anthropic.com"), ("content-type", "application/json"), ("anthropic-version", "2023-06-01"), ("x-api-key", "sk-ant-api03-vault-demo-key-99481029384710")]),
            "res_headers": hdrs([("content-type", "text/event-stream; charset=utf-8"), ("request-id", "req_01OpusPool")]),
            "req_bytes": opus_req.encode(),
            "res_bytes": opus_sse.encode(),
            "llm": {"provider": "anthropic", "model": "claude-opus-4-6", "stream": True, "input_tokens": 3240, "output_tokens": 164, "cached_tokens": 2600, "reasoning_tokens": 0, "ttft_ms": 290.0, "tps": 121.5, "estimated_cost_usd": 0.0189, "stop_reason": "end_turn", "tool_calls_count": 0},
            "notes": "Vault example: Claude Opus 4.6 H2 pool review (pooled H2 connection reuse)",
        },
        {
            "offset_ms": 14450,
            "method": "CONNECT",
            "scheme": "https",
            "host": "discord.com",
            "path": "/",
            "status": 200,
            "protocol": "tunnel",
            "state": "passthrough",
            "tls_pinning_suspected": True,
            "dns_ms": 8.4,
            "tcp_ms": 19.2,
            "tls_ms": 0.0,
            "ttfb_ms": 27.6,
            "duration_ms": 62.0,
            "process": {"pid": 8412, "name": "Discord.exe", "exe_path": r"C:\Users\Vijay Brara\AppData\Local\Discord\Discord.exe"},
            "req_headers": hdrs([("host", "discord.com:443")]),
            "res_headers": hdrs([]),
            "req_bytes": b"",
            "res_bytes": b"",
            "notes": "Vault example: Pinned-app TLS passthrough (shows Bypass SSL Pinning banner in Inspector)",
        },
    ]

    # Attach timestamps + build HAR entries for extra 5 flows
    for rec in records:
        rec["started_at_ms"] = t0 + rec["offset_ms"]

    har_entries = [
        {
            "startedDateTime": datetime.now(timezone.utc).isoformat(),
            "time": 64.2,
            "request": {
                "method": "GET",
                "url": "https://api.himtika.local/api/v1/announcements?limit=5",
                "httpVersion": "HTTP/2",
                "headers": [{"name": "Accept", "value": "application/json"}],
            },
            "response": {
                "status": 200,
                "statusText": "OK",
                "httpVersion": "HTTP/2",
                "headers": [{"name": "Content-Type", "value": "application/json"}],
                "content": {
                    "size": 176,
                    "mimeType": "application/json",
                    "text": json.dumps(
                        {
                            "source": "himtika-site (imported from vault-sample-session.har)",
                            "items": [{"id": 1, "title": "Open Recruitment Ristek 2026"}, {"id": 2, "title": "Rust Systems Workshop"}],
                        },
                        indent=2,
                    ),
                },
            },
            "timings": {"dns": 3.1, "connect": 8.4, "ssl": 12.0, "wait": 34.2, "receive": 6.5},
        },
        {
            "startedDateTime": datetime.now(timezone.utc).isoformat(),
            "time": 118.4,
            "request": {
                "method": "POST",
                "url": "https://api.sipejar-compass.local/api/v1/deadlines/sync",
                "httpVersion": "HTTP/2",
                "headers": [{"name": "Content-Type", "value": "application/json"}],
                "postData": {
                    "mimeType": "application/json",
                    "text": json.dumps({"semester": "2026-Ganjil", "includeCompleted": False}),
                },
            },
            "response": {
                "status": 200,
                "statusText": "OK",
                "httpVersion": "HTTP/2",
                "headers": [{"name": "Content-Type", "value": "application/json"}],
                "content": {
                    "size": 190,
                    "mimeType": "application/json",
                    "text": json.dumps(
                        {
                            "syncedCourses": 6,
                            "upcomingDeadlines": [{"course": "UI/UX UCD", "dueInHours": 18, "priority": "high"}],
                        },
                        indent=2,
                    ),
                },
            },
            "timings": {"dns": 2.0, "connect": 5.5, "ssl": 11.2, "wait": 88.4, "receive": 11.3},
        },
        {
            "startedDateTime": datetime.now(timezone.utc).isoformat(),
            "time": 42.7,
            "request": {
                "method": "GET",
                "url": "https://api.btc-dashboard.local/api/v1/orderbook?symbol=BTCUSDT&depth=5",
                "httpVersion": "HTTP/2",
                "headers": [{"name": "Accept", "value": "application/json"}],
            },
            "response": {
                "status": 200,
                "statusText": "OK",
                "httpVersion": "HTTP/2",
                "headers": [{"name": "Content-Type", "value": "application/json"}],
                "content": {
                    "size": 158,
                    "mimeType": "application/json",
                    "text": json.dumps(
                        {
                            "symbol": "BTCUSDT",
                            "bids": [["98428.50", "1.42"], ["98427.00", "2.18"]],
                            "asks": [["98430.10", "0.95"], ["98432.00", "3.04"]],
                        },
                        indent=2,
                    ),
                },
            },
            "timings": {"dns": 1.8, "connect": 4.2, "ssl": 9.1, "wait": 22.8, "receive": 4.8},
        },
        {
            "startedDateTime": datetime.now(timezone.utc).isoformat(),
            "time": 89.0,
            "request": {
                "method": "POST",
                "url": "https://api.mirage-realms.local/v1/telemetry/match-end",
                "httpVersion": "HTTP/2",
                "headers": [{"name": "Content-Type", "value": "application/json"}],
                "postData": {
                    "mimeType": "application/json",
                    "text": json.dumps({"matchId": "mr-9941", "winner": "vijay", "avgPingMs": 28, "fpsP99": 118}),
                },
            },
            "response": {
                "status": 201,
                "statusText": "Created",
                "httpVersion": "HTTP/2",
                "headers": [{"name": "Content-Type", "value": "application/json"}],
                "content": {
                    "size": 92,
                    "mimeType": "application/json",
                    "text": json.dumps({"recorded": True, "eloDelta": "+18", "newRating": 1942}, indent=2),
                },
            },
            "timings": {"dns": 2.4, "connect": 9.0, "ssl": 16.4, "wait": 54.0, "receive": 7.2},
        },
        {
            "startedDateTime": datetime.now(timezone.utc).isoformat(),
            "time": 214.5,
            "request": {
                "method": "POST",
                "url": "https://api.folio-pdf.local/v1/render/cv",
                "httpVersion": "HTTP/2",
                "headers": [{"name": "Content-Type", "value": "application/json"}],
                "postData": {
                    "mimeType": "application/json",
                    "text": json.dumps({"template": "cv-senior-swe", "source": "CV_VijaypalSinghBrara.md", "dpi": 300}),
                },
            },
            "response": {
                "status": 200,
                "statusText": "OK",
                "httpVersion": "HTTP/2",
                "headers": [{"name": "Content-Type", "value": "application/json"}],
                "content": {
                    "size": 120,
                    "mimeType": "application/json",
                    "text": json.dumps({"status": "rendered", "pages": 2, "bytes": 148920, "renderMs": 198}, indent=2),
                },
            },
            "timings": {"dns": 1.9, "connect": 4.8, "ssl": 10.2, "wait": 182.0, "receive": 15.6},
        },
    ]

    return records, har_entries


def init_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        PRAGMA journal_mode = WAL;
        PRAGMA synchronous = NORMAL;
        CREATE TABLE IF NOT EXISTS flows (
            id TEXT PRIMARY KEY,
            seq INTEGER NOT NULL,
            started_at_ms INTEGER NOT NULL,
            method TEXT NOT NULL,
            host TEXT NOT NULL,
            path TEXT NOT NULL,
            url TEXT NOT NULL,
            status INTEGER,
            protocol TEXT NOT NULL,
            duration_ms REAL,
            summary_json TEXT NOT NULL,
            detail_json TEXT NOT NULL,
            req_sha256 TEXT,
            res_sha256 TEXT,
            req_inline BLOB,
            res_inline BLOB,
            req_encoding TEXT,
            res_encoding TEXT,
            req_content_type TEXT,
            res_content_type TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_flows_seq ON flows(seq DESC);
        CREATE INDEX IF NOT EXISTS idx_flows_started ON flows(started_at_ms DESC);
        CREATE INDEX IF NOT EXISTS idx_flows_host ON flows(host);
        CREATE INDEX IF NOT EXISTS idx_flows_status ON flows(status);
        CREATE VIRTUAL TABLE IF NOT EXISTS flows_fts USING fts5(
            id UNINDEXED, url, req_headers, res_headers, req_text, res_text
        );
        CREATE TABLE IF NOT EXISTS stream_frames (
            flow_id TEXT NOT NULL,
            frame_index INTEGER NOT NULL,
            ts_ms INTEGER NOT NULL,
            direction TEXT NOT NULL,
            frame_json TEXT NOT NULL,
            PRIMARY KEY (flow_id, frame_index)
        );
        """
    )


def header_val(headers: list[dict[str, str]], key: str) -> str | None:
    k = key.lower()
    for h in headers:
        if h["name"].lower() == k:
            return h["value"]
    return None


def seed_db(db_path: Path, reset: bool) -> int:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    (db_path.parent / "blobs").mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    init_schema(conn)
    if reset:
        conn.execute("DELETE FROM stream_frames")
        conn.execute("DELETE FROM flows_fts")
        conn.execute("DELETE FROM flows")

    max_seq = conn.execute("SELECT COALESCE(MAX(seq), 0) FROM flows").fetchone()[0]
    records, har_entries = build_vault_examples()

    for idx, rec in enumerate(records, start=1):
        flow_id = str(uuid.uuid4())
        seq = max_seq + idx
        url = f"{rec['scheme']}://{rec['host']}{rec['path']}"
        req_raw: bytes = rec["req_bytes"]
        res_raw: bytes = rec["res_bytes"]
        is_binary = rec.get("binary", False)
        frames = rec.get("frames", [])

        req_ct = header_val(rec["req_headers"], "content-type")
        res_ct = header_val(rec["res_headers"], "content-type")
        req_text = None if (is_binary or not req_raw) else req_raw.decode("utf-8", errors="replace")
        res_text = None if (is_binary or not res_raw) else res_raw.decode("utf-8", errors="replace")
        req_b64 = base64.b64encode(req_raw).decode("ascii") if (is_binary and req_raw) else None
        res_b64 = base64.b64encode(res_raw).decode("ascii") if (is_binary and res_raw) else None

        summary = {
            "id": flow_id,
            "seq": seq,
            "started_at_ms": rec["started_at_ms"],
            "method": rec["method"],
            "scheme": rec["scheme"],
            "host": rec["host"],
            "path": rec["path"],
            "url": url,
            "status": rec["status"],
            "protocol": rec["protocol"],
            "state": rec["state"],
            "paused_phase": None,
            "req_bytes": len(req_raw),
            "res_bytes": len(res_raw),
            "duration_ms": rec["duration_ms"],
            "dns_ms": rec.get("dns_ms"),
            "tcp_ms": rec.get("tcp_ms"),
            "tls_ms": rec.get("tls_ms"),
            "ttfb_ms": rec.get("ttfb_ms"),
            "content_type": res_ct,
            "process": rec.get("process"),
            "llm": rec.get("llm"),
            "graphql_op": rec.get("graphql_op"),
            "error": rec.get("error"),
            "tls_pinning_suspected": rec.get("tls_pinning_suspected", False),
            "mocked": rec.get("mocked", False),
            "replayed": rec.get("replayed", False),
        }

        detail = {
            "summary": summary,
            "http_version": "HTTP/2" if rec["protocol"] in ("http2", "grpc", "graphql", "llm") else "HTTP/1.1",
            "timing": {
                "started_at_ms": rec["started_at_ms"],
                "dns_ms": rec.get("dns_ms"),
                "tcp_ms": rec.get("tcp_ms"),
                "tls_ms": rec.get("tls_ms"),
                "ttfb_ms": rec.get("ttfb_ms"),
                "ttft_ms": rec.get("ttft_ms"),
                "total_ms": rec["duration_ms"],
            },
            "req_headers": rec["req_headers"],
            "res_headers": rec["res_headers"],
            "req_body_text": req_text,
            "req_body_b64": req_b64,
            "req_body_size": len(req_raw),
            "req_body_truncated": False,
            "res_body_text": res_text,
            "res_body_b64": res_b64,
            "res_body_size": len(res_raw),
            "res_body_truncated": False,
            "req_sha256": sha256_hex(req_raw) if req_raw else None,
            "res_sha256": sha256_hex(res_raw) if res_raw else None,
            "stream_frames_count": len(frames),
            "grpc_status": rec.get("grpc_status"),
            "grpc_message": rec.get("grpc_message"),
            "notes": rec.get("notes"),
        }

        conn.execute(
            """
            INSERT INTO flows (
                id, seq, started_at_ms, method, host, path, url, status, protocol, duration_ms,
                summary_json, detail_json, req_sha256, res_sha256, req_inline, res_inline,
                req_encoding, res_encoding, req_content_type, res_content_type
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                flow_id,
                seq,
                rec["started_at_ms"],
                rec["method"],
                rec["host"],
                rec["path"],
                url,
                rec["status"],
                rec["protocol"],
                rec["duration_ms"],
                json.dumps(summary),
                json.dumps(detail),
                detail["req_sha256"],
                detail["res_sha256"],
                sqlite3.Binary(req_raw) if req_raw else None,
                sqlite3.Binary(res_raw) if res_raw else None,
                None,
                None,
                req_ct,
                res_ct,
            ),
        )

        req_hdr_text = "\n".join(f"{h['name']}: {h['value']}" for h in rec["req_headers"])
        res_hdr_text = "\n".join(f"{h['name']}: {h['value']}" for h in rec["res_headers"])
        conn.execute(
            "INSERT INTO flows_fts (id, url, req_headers, res_headers, req_text, res_text) VALUES (?,?,?,?,?,?)",
            (flow_id, url, req_hdr_text, res_hdr_text, (req_text or "")[:8192], (res_text or "")[:8192]),
        )

        for f in frames:
            conn.execute(
                "INSERT INTO stream_frames (flow_id, frame_index, ts_ms, direction, frame_json) VALUES (?,?,?,?,?)",
                (flow_id, f["index"], f["ts_ms"], f["direction"], json.dumps(f)),
            )

    conn.commit()
    conn.close()

    # Also write HAR 1.2 example file alongside this script for drag-and-drop / Import HAR testing
    har_path = Path(__file__).resolve().parent / "vault-sample-session.har"
    har_doc = {
        "log": {
            "version": "1.2",
            "creator": {"name": "Rustbat Vault Examples", "version": "0.1.0"},
            "entries": har_entries,
        }
    }
    har_path.write_text(json.dumps(har_doc, indent=2), encoding="utf-8")
    return len(records)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--db",
        type=Path,
        default=Path(os.environ.get("LOCALAPPDATA", ".")) / "Rustbat" / "flows.db",
        help="Path to Rustbat SQLite flows.db",
    )
    parser.add_argument("--reset", action="store_true", help="Clear existing flows before inserting")
    args = parser.parse_args()
    count = seed_db(args.db, args.reset)
    print(f"Seeded {count} vault example flows into {args.db}")
    print(f"Wrote HAR 1.2 drag-and-drop sample to {Path(__file__).resolve().parent / 'vault-sample-session.har'}")


if __name__ == "__main__":
    main()
