use serde::{Deserialize, Serialize};

pub const PIPE_NAME: &str = r"\\.\pipe\privacyfox-v1";
pub const PROTOCOL_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Command {
    Ping,
    GetStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Request {
    pub version: u32,
    pub id: String,
    pub command: Command,
    #[serde(default)]
    pub params: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Response {
    pub version: u32,
    pub id: String,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceStatus {
    pub service: String,
    pub version: String,
    pub protocol_version: u32,
    pub wfp_ready: bool,
    pub enforcement: String,
    pub message: String,
}

impl Request {
    pub fn validate(&self) -> Result<(), String> {
        if self.version != PROTOCOL_VERSION {
            return Err(format!("unsupported protocol version {}", self.version));
        }
        if self.id.trim().is_empty() || self.id.len() > 64 {
            return Err("request id must be 1..64 chars".to_string());
        }
        if !self.params.is_null() && !self.params.is_object() {
            // allow empty object/null only for now; no arbitrary payloads
            return Err("params must be an object or null".to_string());
        }
        Ok(())
    }
}

pub fn handle_request(req: Request) -> Response {
    if let Err(err) = req.validate() {
        return Response {
            version: PROTOCOL_VERSION,
            id: req.id,
            ok: false,
            result: None,
            error: Some(err),
        };
    }
    let result = match req.command {
        Command::Ping => serde_json::json!({"pong": true}),
        Command::GetStatus => serde_json::to_value(ServiceStatus {
            service: "privacyfox-service".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            protocol_version: PROTOCOL_VERSION,
            wfp_ready: false,
            enforcement: "not_implemented".to_string(),
            message: "Windows WFP enforcement is not implemented yet. Service skeleton only.".to_string(),
        }).unwrap_or_else(|_| serde_json::json!({"error":"status serialization failed"})),
    };
    Response {
        version: PROTOCOL_VERSION,
        id: req.id,
        ok: true,
        result: Some(result),
        error: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_bad_version() {
        let req = Request { version: 999, id: "1".into(), command: Command::Ping, params: serde_json::Value::Null };
        let res = handle_request(req);
        assert!(!res.ok);
        assert!(res.error.unwrap().contains("unsupported protocol version"));
    }

    #[test]
    fn ping_ok() {
        let req = Request { version: PROTOCOL_VERSION, id: "abc".into(), command: Command::Ping, params: serde_json::Value::Null };
        let res = handle_request(req);
        assert!(res.ok);
        assert_eq!(res.result.unwrap()["pong"], true);
    }

    #[test]
    fn status_reports_not_implemented() {
        let req = Request { version: PROTOCOL_VERSION, id: "s".into(), command: Command::GetStatus, params: serde_json::json!({}) };
        let res = handle_request(req);
        assert!(res.ok);
        let v = res.result.unwrap();
        assert_eq!(v["wfp_ready"], false);
        assert_eq!(v["enforcement"], "not_implemented");
    }
}
