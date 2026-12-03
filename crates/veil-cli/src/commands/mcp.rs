//! `veil mcp`: a scoped MCP front end for an agent, on stdio (ADR 0009).
//!
//! The agent's host starts it with the scope written in the agent's configuration. Every tool
//! mirrors a command, and every reference it touches must be in scope:
//!
//! - `veil_list` (`veil list`): the project's bindings and the references in scope, with each
//!   Vault's approval policy; never values.
//! - `veil_exec` (`veil run`): runs a command with values delivered as environment variables and
//!   returns its output, redacted, so values do not enter the agent's context.
//! - `veil_set` (`veil set`): writes a value the agent supplies, or one generated here that the
//!   agent never sees.
//! - `veil_audit` (`veil audit`): recent deliveries of Items in scope.
//! - `veil_reveal` (`veil get`): returns a value; it exists only with `--allow-reveal`.
//!
//! Veil does not decide whether its caller is an agent: this is one more way to compose
//! commands. A Vault's approval policy still applies to every delivery.

use std::{
    collections::BTreeMap,
    io::{BufRead, Write},
    path::PathBuf,
    time::Duration,
};

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use veil_core::Reference;
use veil_proto::Destination;

use crate::{
    approval::Policy,
    commands::set,
    exec,
    project::{self, VeilToml},
    vaults::{Opened, View},
};

/// What `veil mcp` was asked to do.
pub struct Options {
    /// Reference patterns the agent may use.
    pub allow: Vec<String>,
    /// Offer `veil_reveal`.
    pub allow_reveal: bool,
}

/// The latest MCP revision this server speaks.
const PROTOCOL: &str = "2025-06-18";

/// How long `veil_exec` lets a command run unless asked otherwise.
const DEFAULT_TIMEOUT: u64 = 300;

/// How much of each output stream goes back to the agent: the end, where errors usually are.
const OUTPUT_LIMIT: usize = 32 * 1024;

/// How long a generated value is unless asked otherwise.
const DEFAULT_LENGTH: usize = 32;

/// Runs `veil mcp` until stdin closes.
pub fn run(options: Options) -> Result<()> {
    let scope = Scope::new(&options.allow)?;
    // Fail at start, not on the first call, when this machine cannot read anything.
    Opened::load()?;
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    for line in stdin.lock().lines() {
        let line = line.context("cannot read from the MCP client")?;
        if line.trim().is_empty() {
            continue;
        }
        let Ok(request) = serde_json::from_str::<Value>(&line) else {
            write(&mut stdout, &error(Value::Null, -32700, "parse error"))?;
            continue;
        };
        let Some(id) = request.get("id").cloned() else {
            continue; // a notification: nothing to answer
        };
        let method = request["method"].as_str().unwrap_or_default();
        let response = match method {
            "initialize" => result(
                id,
                json!({
                    "protocolVersion": request["params"]["protocolVersion"].as_str().unwrap_or(PROTOCOL),
                    "capabilities": { "tools": {} },
                    "serverInfo": { "name": "veil", "version": env!("CARGO_PKG_VERSION") },
                    "instructions": instructions(&options.allow),
                }),
            ),
            "ping" => result(id, json!({})),
            "tools/list" => result(id, json!({ "tools": tools(options.allow_reveal) })),
            "tools/call" => {
                let name = request["params"]["name"].as_str().unwrap_or_default();
                let arguments = &request["params"]["arguments"];
                let outcome = match name {
                    "veil_list" => list(&scope, arguments),
                    "veil_exec" => execute(&scope, arguments),
                    "veil_set" => store(&scope, arguments),
                    "veil_audit" => audit(&scope, arguments),
                    "veil_reveal" if options.allow_reveal => reveal(&scope, arguments),
                    other => Err(anyhow::anyhow!("no tool named {other}")),
                };
                result(
                    id,
                    match outcome {
                        Ok(text) => {
                            json!({ "content": [{ "type": "text", "text": text }], "isError": false })
                        }
                        Err(error) => json!({
                            "content": [{ "type": "text", "text": describe(&error) }],
                            "isError": true,
                        }),
                    },
                )
            }
            other => error(id, -32601, &format!("no method {other}")),
        };
        write(&mut stdout, &response)?;
    }
    Ok(())
}

/// What the host shows the agent once, before any tool call.
fn instructions(allow: &[String]) -> String {
    format!(
        "Secrets from Veil. You may use references matching: {}. Values never come back to you: \
         veil_exec delivers them to a command as environment variables and redacts its output. \
         Start with veil_list. In a project with veil.toml, veil_exec without env delivers the \
         project's bindings, like `veil run`. A Vault with presence approval asks the person for \
         Touch ID on every delivery; if they decline, do not retry.",
        allow.join(", ")
    )
}

/// An error, with the next step when Veil knows one.
fn describe(error: &anyhow::Error) -> String {
    let failure = crate::diagnostic::Failure::from_error(error);
    if failure.hint.is_empty() {
        failure.message
    } else {
        format!(
            "{}\nNext step for the person: {}",
            failure.message, failure.hint
        )
    }
}

fn tools(reveal: bool) -> Vec<Value> {
    let cwd = json!({ "type": "string",
        "description": "Directory to work in, and to read veil.toml from; defaults to the directory the agent started in" });
    // Hints are literal and come before the schema so that readers of the source see them too.
    // `openWorldHint` means the tool can reach hosts other than the Veil server.
    let mut tools = vec![
        json!({
            "name": "veil_list",
            "title": "List secrets",
            "description": "List the veil:// references you may use, never values: the current \
                project's veil.toml bindings first, then every reference in scope by Vault with \
                its approval policy.",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false,
            },
            "inputSchema": { "type": "object", "properties": {
                "vault": { "type": "string", "description": "Only this Vault" },
                "cwd": cwd,
            }},
        }),
        json!({
            "name": "veil_exec",
            "title": "Run with secrets",
            "description": "Run a command with secrets delivered as environment variables. \
                Without env, delivers every binding of the project's veil.toml, like `veil run`. \
                Returns the exit code and output, with every delivered value replaced by \
                [redacted]; long output keeps its end.",
            // The command is arbitrary: it may change anything and reach any host.
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": true,
                "idempotentHint": false,
                "openWorldHint": true,
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "command": { "type": "string",
                        "description": "A shell command line, run with sh -c, so $VARIABLES expand. An array of program and arguments, run directly, is also accepted" },
                    "env": { "type": "object", "additionalProperties": { "type": "string" },
                        "description": "Variable name to a veil:// reference or a veil.toml name, e.g. {\"PGPASSWORD\": \"veil://api/postgres/password\"}" },
                    "cwd": cwd,
                    "stdin": { "type": "string", "description": "Text for the command's stdin" },
                    "timeout_seconds": { "type": "integer", "minimum": 1, "maximum": 3600,
                        "description": format!("Kill the command after this long; default {DEFAULT_TIMEOUT}") },
                },
                "required": ["command"],
            },
        }),
        json!({
            "name": "veil_set",
            "title": "Store a secret",
            "description": "Create or replace one field. Give value, or generate to have Veil \
                create a random value that never reaches you. A target that names no veil.toml \
                binding is added to the project's veil.toml in its default Vault.",
            // It replaces a stored value.
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": true,
                "idempotentHint": false,
                "openWorldHint": false,
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": { "type": "string",
                        "description": "A veil://vault/item/field reference, or a veil.toml variable name" },
                    "value": { "type": "string", "description": "The value; omit with generate" },
                    "generate": { "type": "object", "description": "Generate a random value instead",
                        "properties": {
                            "length": { "type": "integer", "minimum": 8, "maximum": 256,
                                "description": format!("Default {DEFAULT_LENGTH}") },
                            "charset": { "type": "string", "enum": ["alphanumeric", "hex", "symbols"],
                                "description": "Default alphanumeric; symbols adds punctuation" },
                        }},
                    "cwd": cwd,
                },
                "required": ["target"],
            },
        }),
        json!({
            "name": "veil_audit",
            "title": "Recent deliveries",
            "description": "Recent deliveries of Items in scope: when, by which principal, where \
                to, and whether they succeeded. Newest first.",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false,
            },
            "inputSchema": { "type": "object", "properties": {
                "target": { "type": "string", "description": "Only this Item: a reference or a veil.toml name" },
                "limit": { "type": "integer", "minimum": 1, "maximum": 500, "description": "Default 20" },
                "cwd": cwd,
            }},
        }),
    ];
    if reveal {
        tools.push(json!({
            "name": "veil_reveal",
            "title": "Reveal a secret",
            "description": "Return the value of one veil:// reference. Prefer veil_exec, which keeps the value out of your context.",
            // Each reveal is recorded in the audit log and may wait for approval, so it is
            // not read-only and repeating it is not a no-op.
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": false,
            },
            "inputSchema": {
                "type": "object",
                "properties": { "reference": { "type": "string" } },
                "required": ["reference"],
            },
        }));
    }
    tools
}

/// The directory a call works in.
fn directory(arguments: &Value) -> Result<PathBuf> {
    match arguments.get("cwd").and_then(Value::as_str) {
        Some(dir) => {
            let dir = project::current_dir()?.join(dir);
            anyhow::ensure!(dir.is_dir(), "{} is not a directory", dir.display());
            Ok(dir)
        }
        None => project::current_dir(),
    }
}

fn optional_str<'a>(arguments: &'a Value, name: &str) -> Result<Option<&'a str>> {
    match arguments.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text)),
        Some(_) => bail!("{name} must be a string"),
    }
}

fn list(scope: &Scope, arguments: &Value) -> Result<String> {
    let dir = directory(arguments)?;
    let only = optional_str(arguments, "vault")?;
    let opened = Opened::load()?;
    let mut out = String::new();

    if only.is_none()
        && let Some(declaration) = VeilToml::read(&dir)?
    {
        out.push_str(&format!(
            "Project bindings ({}):\n",
            dir.join(project::FILE).display()
        ));
        for (name, reference) in declaration.references()? {
            let status = if !scope.allows(&reference) {
                "outside your scope"
            } else if opened.view.resolve(&reference).is_ok() {
                "ok"
            } else {
                "missing"
            };
            out.push_str(&format!("  {name} = {reference}  [{status}]\n"));
        }
        out.push('\n');
    }

    let mut any = false;
    for vault in opened.view.vaults() {
        if only.is_some_and(|name| name != vault.name) {
            continue;
        }
        let mut references = Vec::new();
        for item in opened.view.items_in(vault.row.id) {
            for field in item.item.field_names() {
                let reference = Reference::new(&vault.name, item.item.name(), &field)?;
                if scope.allows(&reference) {
                    references.push(reference.to_string());
                }
            }
        }
        if references.is_empty() {
            continue;
        }
        any = true;
        out.push_str(&format!(
            "{} (approval: {}):\n",
            vault.name,
            approval(vault.policy)
        ));
        for reference in references {
            out.push_str(&format!("  {reference}\n"));
        }
    }
    if !any {
        out.push_str(
            "No references in your scope. The person can widen it with veil mcp --allow.\n",
        );
    }
    Ok(out.trim_end().to_owned())
}

fn approval(policy: Policy) -> &'static str {
    match policy {
        Policy::None => "none",
        Policy::Presence => "presence, Touch ID on every delivery",
        Policy::Device => "device, cannot be delivered by this version",
    }
}

/// The references a name or reference stands for in `dir`: a `veil.toml` binding or a
/// reference given outright.
fn target(declaration: Option<&VeilToml>, entry: &str) -> Result<Reference> {
    if entry.starts_with("veil://") {
        return entry
            .parse()
            .with_context(|| format!("{entry} is not a well-formed veil:// reference"));
    }
    declaration
        .and_then(|declaration| declaration.env.get(entry))
        .with_context(|| {
            format!("{entry} is neither a veil:// reference nor a veil.toml name here")
        })?
        .parse()
        .with_context(|| format!("{entry} in veil.toml is not a veil:// reference"))
}

fn in_scope(scope: &Scope, reference: &Reference) -> Result<()> {
    if !scope.allows(reference) {
        bail!(
            "{reference} is outside the scope this agent was given; the person can widen it with veil mcp --allow"
        );
    }
    Ok(())
}

fn execute(scope: &Scope, arguments: &Value) -> Result<String> {
    let command: Vec<String> = match &arguments["command"] {
        Value::String(line) => vec!["sh".to_owned(), "-c".to_owned(), line.clone()],
        other => serde_json::from_value(other.clone())
            .context("command must be a string or an array of strings")?,
    };
    let (program, rest) = command.split_first().context("command is empty")?;
    let dir = directory(arguments)?;
    let declaration = VeilToml::read(&dir)?;
    let env: BTreeMap<String, String> = match arguments.get("env") {
        Some(env) if !env.is_null() => serde_json::from_value(env.clone())
            .context("env must map names to references or veil.toml names")?,
        _ => match &declaration {
            Some(declaration) => declaration.env.clone(),
            None => bail!(
                "no veil.toml in {}; pass env, or a cwd that has one",
                dir.display()
            ),
        },
    };
    let mut wanted = BTreeMap::new();
    for (name, entry) in env {
        anyhow::ensure!(
            project::valid_env_name(&name),
            "{name} is not a valid environment variable name"
        );
        let reference = target(declaration.as_ref(), &entry)?;
        in_scope(scope, &reference)?;
        wanted.insert(name, reference);
    }
    let stdin = optional_str(arguments, "stdin")?;
    let timeout = match arguments.get("timeout_seconds") {
        None | Some(Value::Null) => DEFAULT_TIMEOUT,
        Some(value) => value
            .as_u64()
            .filter(|seconds| (1..=3600).contains(seconds))
            .context("timeout_seconds must be a whole number from 1 to 3600")?,
    };

    let mut opened = Opened::load()?;
    let resolved = opened.view.resolve_all(&wanted)?;
    let released = opened.release(
        &resolved.values().collect::<Vec<_>>(),
        Destination::Inject,
        &command.join(" "),
    )?;
    let variables: Vec<(String, String)> = resolved
        .iter()
        .map(|(name, resolved)| (name.clone(), resolved.value(&released).to_owned()))
        .collect();
    let captured = exec::capture(
        &exec::Child {
            program,
            arguments: rest,
            variables: &variables,
            redact: Some(variables.iter().map(|(_, value)| value.clone()).collect()),
        },
        &exec::Capture {
            dir: Some(&dir),
            stdin: stdin.map(str::as_bytes),
            timeout: Duration::from_secs(timeout),
        },
    )?;
    let delivered: Vec<&str> = variables.iter().map(|(name, _)| name.as_str()).collect();
    let mut out = format!("exit code {}", captured.code);
    if captured.timed_out {
        out.push_str(&format!(" (killed after {timeout} s)"));
    }
    out.push_str(&format!(
        "\ndelivered: {}\n--- stdout\n{}\n--- stderr\n{}",
        if delivered.is_empty() {
            "nothing".to_owned()
        } else {
            delivered.join(", ")
        },
        tail(&captured.stdout),
        tail(&captured.stderr)
    ));
    Ok(out)
}

/// The end of a stream, at most [`OUTPUT_LIMIT`] bytes, saying how much was left out.
fn tail(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    if text.len() <= OUTPUT_LIMIT {
        return text.into_owned();
    }
    let mut cut = text.len() - OUTPUT_LIMIT;
    while !text.is_char_boundary(cut) {
        cut += 1;
    }
    format!("[{cut} earlier bytes omitted]\n{}", &text[cut..])
}

fn store(scope: &Scope, arguments: &Value) -> Result<String> {
    let dir = directory(arguments)?;
    let mut declaration = VeilToml::read(&dir)?;
    let entry = optional_str(arguments, "target")?.context("target is required")?;
    let (reference, new_binding) = set::target(entry, declaration.as_ref())?;
    in_scope(scope, &reference)?;
    let generated = match arguments.get("generate") {
        None | Some(Value::Null) => None,
        Some(spec) => Some(Generate::parse(spec)?),
    };
    let value = match (optional_str(arguments, "value")?, generated) {
        (Some(value), None) => value.to_owned(),
        (None, Some(spec)) => spec.value(),
        (Some(_), Some(_)) => bail!("give value or generate, not both"),
        (None, None) => bail!("give value, or generate to have Veil create one"),
    };
    let revision = set::write(&reference, &value)?;
    let mut out = format!("{reference} written (revision {revision})");
    if generated.is_some() {
        out.push_str("; the generated value was not shown to you");
    }
    if let (Some(name), Some(declaration)) = (new_binding, declaration.as_mut()) {
        declaration.env.insert(name.clone(), reference.to_string());
        declaration.write(&dir)?;
        out.push_str(&format!("; bound to {name} in veil.toml"));
    }
    out.push_str(". Running processes still hold the old value.");
    Ok(out)
}

/// A value Veil makes up so that the agent never sees it.
#[derive(Clone, Copy)]
struct Generate {
    length: usize,
    alphabet: &'static [u8],
}

impl Generate {
    const ALPHANUMERIC: &'static [u8] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    const HEX: &'static [u8] = b"0123456789abcdef";
    const SYMBOLS: &'static [u8] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&()*+,-.:;<=>?@[]^_{|}~";

    fn parse(spec: &Value) -> Result<Self> {
        anyhow::ensure!(
            spec.is_object(),
            "generate must be an object, e.g. {{\"length\": 32}}"
        );
        let length = match spec.get("length") {
            None | Some(Value::Null) => DEFAULT_LENGTH,
            Some(value) => value
                .as_u64()
                .and_then(|length| usize::try_from(length).ok())
                .filter(|length| (8..=256).contains(length))
                .context("generate.length must be a whole number from 8 to 256")?,
        };
        let alphabet = match optional_str(spec, "charset")? {
            None | Some("alphanumeric") => Self::ALPHANUMERIC,
            Some("hex") => Self::HEX,
            Some("symbols") => Self::SYMBOLS,
            Some(other) => bail!("{other:?} is not a charset: alphanumeric, hex, or symbols"),
        };
        Ok(Self { length, alphabet })
    }

    /// Uniform over the alphabet: bytes that would bias it are drawn again.
    fn value(self) -> String {
        use rand_core::RngCore as _;
        let len = u8::try_from(self.alphabet.len()).expect("alphabets are short");
        let fair = u8::MAX - u8::MAX % len;
        let mut out = String::with_capacity(self.length);
        let mut buffer = [0u8; 64];
        while out.len() < self.length {
            rand_core::OsRng.fill_bytes(&mut buffer);
            for byte in buffer {
                if byte < fair && out.len() < self.length {
                    out.push(char::from(self.alphabet[usize::from(byte % len)]));
                }
            }
        }
        out
    }
}

fn audit(scope: &Scope, arguments: &Value) -> Result<String> {
    let dir = directory(arguments)?;
    let limit = match arguments.get("limit") {
        None | Some(Value::Null) => 20,
        Some(value) => value
            .as_u64()
            .and_then(|limit| usize::try_from(limit).ok())
            .filter(|limit| (1..=500).contains(limit))
            .context("limit must be a whole number from 1 to 500")?,
    };
    let opened = Opened::load()?;
    let bearer = opened.state.require_session()?;
    let filter = match optional_str(arguments, "target")? {
        Some(entry) => {
            let reference = target(VeilToml::read(&dir)?.as_ref(), entry)?;
            in_scope(scope, &reference)?;
            let resolved = opened.view.resolve(&reference)?;
            Some((resolved.vault_id, resolved.item_id))
        }
        None => None,
    };
    let events = opened
        .client
        .audit(
            &bearer,
            limit,
            filter.map(|(vault, _)| vault),
            filter.map(|(_, item)| item),
        )
        .map_err(anyhow::Error::from)?;
    let mut lines = Vec::new();
    for event in events {
        // An Item is in scope when any of its fields is; others are not shown at all.
        let Some(item) = visible_item(&opened.view, scope, event.vault_id, event.item_id) else {
            continue;
        };
        let at = jiff::Timestamp::from_second(i64::try_from(event.at).unwrap_or(i64::MAX))
            .map_or_else(|_| event.at.to_string(), |at| at.to_string());
        lines.push(format!(
            "{at}  {item}  {:?} {}  to {:?}: {:?}",
            event.principal_kind, event.principal_id, event.destination, event.result
        ));
    }
    if lines.is_empty() {
        return Ok("No deliveries of Items in your scope.".to_owned());
    }
    Ok(lines.join("\n"))
}

/// `vault/item` when this machine can open the Item and any of its fields is in scope.
fn visible_item(
    view: &View,
    scope: &Scope,
    vault_id: uuid::Uuid,
    item_id: uuid::Uuid,
) -> Option<String> {
    let vault = view
        .vaults()
        .iter()
        .find(|vault| vault.row.id == vault_id)?;
    let item = view
        .items_in(vault.row.id)
        .find(|item| item.id == item_id)?;
    let name = item.item.name();
    item.item
        .field_names()
        .iter()
        .filter_map(|field| Reference::new(&vault.name, name, field).ok())
        .any(|reference| scope.allows(&reference))
        .then(|| format!("{}/{name}", vault.name))
}

fn reveal(scope: &Scope, arguments: &Value) -> Result<String> {
    let reference: Reference = arguments["reference"]
        .as_str()
        .context("reference is required")?
        .parse()
        .context("not a veil:// reference")?;
    in_scope(scope, &reference)?;
    let mut opened = Opened::load()?;
    let resolved = opened.view.resolve(&reference)?;
    let released = opened.release(
        &[&resolved],
        Destination::Print,
        &format!("veil_reveal {reference}"),
    )?;
    Ok(resolved.value(&released).to_owned())
}

/// The references an agent may use: `veil://vault/item/field` patterns where `*` matches any
/// part of one segment, and a final `*` segment matches everything below it.
struct Scope(Vec<Vec<String>>);

impl Scope {
    fn new(patterns: &[String]) -> Result<Self> {
        let mut parsed = Vec::new();
        for pattern in patterns {
            let rest = pattern
                .strip_prefix("veil://")
                .with_context(|| format!("{pattern} is not a veil:// pattern"))?;
            let segments: Vec<String> = rest.split('/').map(str::to_owned).collect();
            if segments.is_empty() || segments.len() > 3 || segments.iter().any(String::is_empty) {
                bail!(
                    "{pattern} must look like veil://vault/item/field, with * where any part goes"
                );
            }
            parsed.push(segments);
        }
        Ok(Self(parsed))
    }

    fn allows(&self, reference: &Reference) -> bool {
        let parts = [&reference.vault, &reference.item, &reference.field];
        self.0.iter().any(|pattern| {
            parts
                .iter()
                .enumerate()
                .all(|(index, part)| match pattern.get(index) {
                    Some(segment) => glob(segment, part),
                    None => pattern.last().is_some_and(|last| last == "*"),
                })
        })
    }
}

/// `*` matches any run of characters.
fn glob(pattern: &str, text: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == text,
        Some((prefix, rest)) => {
            let Some(remaining) = text.strip_prefix(prefix) else {
                return false;
            };
            (0..=remaining.len())
                .filter(|cut| remaining.is_char_boundary(*cut))
                .any(|cut| glob(rest, &remaining[cut..]))
        }
    }
}

fn result(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn error(id: Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

fn write(stdout: &mut std::io::Stdout, message: &Value) -> Result<()> {
    writeln!(stdout, "{message}").context("cannot write to the MCP client")?;
    stdout.flush().context("cannot write to the MCP client")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference(text: &str) -> Reference {
        text.parse().expect("reference")
    }

    #[test]
    fn a_vault_wildcard_covers_everything_in_it() {
        let scope = Scope::new(&["veil://example/*".to_owned()]).expect("scope");
        assert!(scope.allows(&reference("veil://example/demo-service/password")));
        assert!(!scope.allows(&reference("veil://admin/root/password")));
    }

    #[test]
    fn segments_match_exactly_or_by_glob() {
        let scope = Scope::new(&["veil://example/*-service/password".to_owned()]).expect("scope");
        assert!(scope.allows(&reference("veil://example/demo-service/password")));
        assert!(!scope.allows(&reference("veil://example/demo-service/username")));
        assert!(!scope.allows(&reference("veil://example/example_app/password")));
        let exact = Scope::new(&["veil://a/b/c".to_owned()]).expect("scope");
        assert!(exact.allows(&reference("veil://a/b/c")));
        assert!(!exact.allows(&reference("veil://a/b/cd")));
    }

    #[test]
    fn generated_values_have_the_asked_length_and_alphabet() {
        let spec = Generate::parse(&json!({ "length": 200, "charset": "hex" })).expect("spec");
        let value = spec.value();
        assert_eq!(value.len(), 200);
        assert!(value.bytes().all(|byte| Generate::HEX.contains(&byte)));
        assert_ne!(value, spec.value());
        assert!(Generate::parse(&json!({ "length": 4 })).is_err());
        assert!(Generate::parse(&json!({ "charset": "emoji" })).is_err());
    }

    #[test]
    fn long_output_keeps_its_end() {
        let long = format!("{}end", "x".repeat(OUTPUT_LIMIT));
        let kept = tail(long.as_bytes());
        assert!(
            kept.starts_with("[3 earlier bytes omitted]\n"),
            "{}",
            &kept[..40]
        );
        assert!(kept.ends_with("end"));
        assert_eq!(tail(b"short"), "short");
    }

    #[test]
    fn every_tool_states_all_four_hints() {
        for tool in tools(true) {
            for hint in [
                "readOnlyHint",
                "destructiveHint",
                "idempotentHint",
                "openWorldHint",
            ] {
                assert!(
                    tool["annotations"][hint].is_boolean(),
                    "{} lacks {hint}",
                    tool["name"]
                );
            }
        }
    }

    #[test]
    fn malformed_patterns_are_refused() {
        assert!(Scope::new(&["example/*".to_owned()]).is_err());
        assert!(Scope::new(&["veil://a//b".to_owned()]).is_err());
        assert!(Scope::new(&["veil://a/b/c/d".to_owned()]).is_err());
    }
}
