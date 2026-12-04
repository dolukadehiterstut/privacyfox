mod protocol;

use std::io::{self, Read, Write};
use std::time::Duration;

fn main() {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("serve") => {
            eprintln!("privacyfox-service skeleton: named pipe server not started (WFP not implemented).");
            eprintln!("Use `privacyfox-service check` for protocol self-check.");
            std::process::exit(2);
        }
        Some("check") => {
            let req = protocol::Request {
                version: protocol::PROTOCOL_VERSION,
                id: "local-check".to_string(),
                command: protocol::Command::GetStatus,
                params: serde_json::json!({}),
            };
            let resp = protocol::handle_request(req);
            println!("{}", serde_json::to_string_pretty(&resp).unwrap());
        }
        _ => {
            eprintln!("privacyfox-service (skeleton)");
            eprintln!("Commands:");
            eprintln!("  check   Run local protocol/status self-check");
            eprintln!("  serve   Placeholder (not implemented)");
        }
    }
}
