#![forbid(unsafe_code)]

pub mod codec;
pub mod diff;
pub mod export;
pub mod graphql;
pub mod llm;
pub mod protobuf;

pub use codec::{DecodeError, decode_body_for_display, decompress_body};
pub use diff::{FlowDiff, HeaderDiff, diff_flows};
pub use export::{SnippetFormat, export_har, export_snippet, import_har};
pub use graphql::{GraphQlView, extract_graphql_op_label, parse_graphql};
pub use llm::{
    LlmMessage, LlmToolCall, LlmTurnView, McpCallView, detect_protocol, parse_llm_turn,
    parse_mcp_call,
};
pub use protobuf::{GrpcFrame, ProtoField, decode_grpc_frames, decode_protobuf_wire};
