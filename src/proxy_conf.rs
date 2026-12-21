use std::{
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};
use uuid::Uuid;

fn valid_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

fn valid_hostname(host: &str) -> bool {
    host.len() <= 253 && host.contains('.') && host.split('.').all(valid_label)
}

fn private_write(path: &Path, data: &str) -> Result<(), Box<dyn std::error::Error>> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let tmp = parent.join(format!(".hina-tmp-{}", Uuid::new_v4()));
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&tmp)?;
    file.write_all(data.as_bytes())?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp, path)?;
    Ok(())
}

pub fn run(host_arg: &str, dir: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let host = host_arg.trim().to_ascii_lowercase();
    if !valid_hostname(&host) {
        return Err("Use the plain public DNS hostname without port, path or scheme".into());
    }
    let env_path = dir.join(".env");
    let meta = fs::symlink_metadata(&env_path)?;
    if meta.file_type().is_symlink() || !meta.is_file() || (meta.mode() & 0o077) != 0 {
        return Err("Use a regular .env file with permissions 0600".into());
    }
    let raw = fs::read_to_string(&env_path)?;
    let has_app_pw = raw.lines().any(|line| {
        line.strip_prefix("APP_PASSWORD=").is_some_and(|v| {
            v.len() == 64 && v.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
    });
    if !has_app_pw {
        return Err("Migrate the database role first. See docs/proxy-ru.md".into());
    }
    let key = super::token();
    let mut entries: Vec<String> = raw
        .lines()
        .filter(|line| {
            let trimmed = line.trim_start();
            let stripped = trimmed
                .strip_prefix("export")
                .filter(|rest| rest.starts_with(char::is_whitespace))
                .map(str::trim_start)
                .unwrap_or(trimmed);
            !(stripped.starts_with("HINA_PUBLIC_HOST")
                && stripped["HINA_PUBLIC_HOST".len()..]
                    .trim_start()
                    .starts_with('='))
                && !(stripped.starts_with("HINA_PROXY_KEY")
                    && stripped["HINA_PROXY_KEY".len()..]
                        .trim_start()
                        .starts_with('='))
        })
        .map(str::to_owned)
        .collect();
    entries.push(format!("HINA_PUBLIC_HOST={host}"));
    entries.push(format!("HINA_PROXY_KEY={key}"));

    let mut block =
        String::from("client_max_body_size 8m;\nclient_body_timeout 15s;\nsend_timeout 30s;\n");
    for route in ["^~ /api/v1/", "= /mcp"] {
        block.push_str(&format!(
            "location {route} {{\n    proxy_set_header Host $host;\n    proxy_set_header X-Forwarded-Proto $scheme;\n    proxy_set_header X-Real-IP $remote_addr;\n    proxy_set_header X-Forwarded-For \"\";\n    proxy_set_header X-Hina-Proxy {key};\n    proxy_request_buffering on;\n    proxy_connect_timeout 5s;\n    proxy_read_timeout 35s;\n    proxy_pass $forward_scheme://$server:$port$request_uri;\n}}\n"
        ));
    }

    private_write(&dir.join("npm-private.conf"), &block)?;
    private_write(&env_path, &(entries.join("\n") + "\n"))?;
    println!(
        "Private .env and npm-private.conf updated. Replace the Advanced snippet and recreate the server container."
    );
    Ok(())
}
