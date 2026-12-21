//! A local MCP process. Only transport configuration comes from the host.
use serde_json::{Value, json};
use std::{
    env,
    io::{self, BufRead, Read},
    time::Duration,
};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let url = env::var("HINA_URL")?;
    let token = env::var("HINA_MCP_TOKEN")?;
    if !url.starts_with("https://") || url.contains(['@', '?', '#']) {
        return Err("Use a trusted HTTPS origin".into());
    }
    let client: ureq::Agent = ureq::Agent::config_builder()
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(30)))
        .build()
        .into();
    let mut input = io::stdin().lock();
    loop {
        let mut line = String::new();
        if input.by_ref().take(1_048_577).read_line(&mut line)? == 0 {
            break;
        }
        if line.len() > 1_048_576 {
            return Err("Message too large".into());
        }
        let Ok(data) = serde_json::from_str::<Value>(&line) else {
            println!(
                "{}",
                json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Bad JSON"}})
            );
            continue;
        };
        if data["id"].is_null() {
            continue;
        }
        let response = client
            .post(format!("{}/mcp", url.trim_end_matches('/')))
            .header("Authorization", format!("Bearer {token}"))
            .send_json(&data);
        let reply=response.ok().filter(|r|r.status().is_success()).and_then(|mut r|r.body_mut().read_json::<Value>().ok()).unwrap_or_else(||json!({"jsonrpc":"2.0","id":data["id"],"error":{"code":-32000,"message":"Hina request failed"}}));
        println!("{reply}")
    }
    Ok(())
}
