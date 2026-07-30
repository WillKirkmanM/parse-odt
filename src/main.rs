use std::{
    collections::{HashMap, HashSet},
    env, fs,
    io::Write,
    path::Path,
    process::{self, Command, Stdio},
};

#[derive(Clone)]
struct Entry {
    name: String,
    method: u16,
    flags: u16,
    crc32: u32,
    compressed_size: u64,
    uncompressed_size: u64,
    local_offset: u64,
}

struct Package {
    entries: Vec<Entry>,
    by_name: HashMap<String, usize>,
}

struct XmlInfo {
    root: String,
    elements: usize,
    text: String,
    attributes: HashMap<String, String>,
    referenced_paths: HashSet<String>,
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();

    if args.is_empty() {
        eprintln!("usage: parse-odt <file.odt> [--text]");
        process::exit(2);
    }

    let path = &args[0];
    let print_text = args.iter().any(|arg| arg == "--text");

    match parse_odt(Path::new(path), print_text) {
        Ok(()) => {}
        Err(error) => {
            eprintln!("invalid ODT: {error}");
            process::exit(1);
        }
    }
}

fn parse_odt(path: &Path, print_text: bool) -> Result<(), String> {
    let data = fs::read(path).map_err(|e| format!("cannot read file: {e}"))?;

    if data.len() < 4 || &data[..4] != b"PK\x03\x04" {
        return Err("missing ZIP local-file signature".into());
    }

    let package = parse_zip(&data)?;

    require_entry(&package, "mimetype")?;
    require_entry(&package, "content.xml")?;
    require_entry(&package, "META-INF/manifest.xml")?;

    validate_mimetype(&data, &package)?;

    let content = extract_entry(path, &data, &package, "content.xml")?;
    let manifest = extract_entry(path, &data, &package, "META-INF/manifest.xml")?;

    let content_xml = parse_xml(&content)?;
    let manifest_xml = parse_xml(&manifest)?;

    if content_xml.root != "office:document-content" {
        return Err(format!(
            "unexpected content.xml root element: {}",
            content_xml.root
        ));
    }

    if manifest_xml.root != "manifest:manifest" {
        return Err(format!(
            "unexpected manifest root element: {}",
            manifest_xml.root
        ));
    }

    validate_namespace(
        &content_xml,
        "xmlns:office",
        "urn:oasis:names:tc:opendocument:xmlns:office:1.0",
    )?;

    validate_namespace(
        &manifest_xml,
        "xmlns:manifest",
        "urn:oasis:names:tc:opendocument:xmlns:manifest:1.0",
    )?;

    validate_manifest(&package, &manifest_xml)?;

    let mut styles_count = 0usize;
    let mut metadata = HashMap::new();

    if package.by_name.contains_key("styles.xml") {
        let bytes = extract_entry(path, &data, &package, "styles.xml")?;
        let xml = parse_xml(&bytes)?;

        if xml.root != "office:document-styles" {
            return Err(format!("unexpected styles.xml root element: {}", xml.root));
        }

        styles_count = xml.elements;
    }

    if package.by_name.contains_key("meta.xml") {
        let bytes = extract_entry(path, &data, &package, "meta.xml")?;
        let xml = parse_xml(&bytes)?;

        if xml.root != "office:document-meta" {
            return Err(format!("unexpected meta.xml root element: {}", xml.root));
        }

        metadata = extract_metadata(&bytes)?;
    }

    if package.by_name.contains_key("settings.xml") {
        let bytes = extract_entry(path, &data, &package, "settings.xml")?;
        let xml = parse_xml(&bytes)?;

        if xml.root != "office:document-settings" {
            return Err(format!(
                "unexpected settings.xml root element: {}",
                xml.root
            ));
        }
    }

    let images = package
        .entries
        .iter()
        .filter(|entry| entry.name.starts_with("Pictures/") && !entry.name.ends_with('/'))
        .count();

    println!("valid ODT");
    println!("entries: {}", package.entries.len());
    println!("content elements: {}", content_xml.elements);
    println!("style elements: {styles_count}");
    println!("embedded images: {images}");

    for key in [
        "dc:title",
        "dc:creator",
        "dc:description",
        "dc:subject",
        "meta:creation-date",
        "dc:date",
        "meta:generator",
        "meta:editing-duration",
        "meta:editing-cycles",
    ] {
        if let Some(value) = metadata.get(key) {
            println!("{key}: {value}");
        }
    }

    if print_text {
        println!();
        println!("{}", normalize_text(&content_xml.text));
    }

    Ok(())
}

fn parse_zip(data: &[u8]) -> Result<Package, String> {
    let eocd = find_eocd(data).ok_or("ZIP end-of-central-directory not found")?;

    if eocd + 22 > data.len() {
        return Err("truncated ZIP end-of-central-directory".into());
    }

    let disk_number = read_u16(data, eocd + 4)?;
    let directory_disk = read_u16(data, eocd + 6)?;
    let entries_on_disk = read_u16(data, eocd + 8)?;
    let entry_count = read_u16(data, eocd + 10)?;
    let directory_size = read_u32(data, eocd + 12)? as usize;
    let directory_offset = read_u32(data, eocd + 16)? as usize;
    let comment_length = read_u16(data, eocd + 20)? as usize;

    if disk_number != 0 || directory_disk != 0 {
        return Err("multi-disk ZIP archives are unsupported".into());
    }

    if entries_on_disk != entry_count {
        return Err("ZIP entry-count mismatch".into());
    }

    if eocd + 22 + comment_length != data.len() {
        return Err("invalid ZIP comment length or trailing data".into());
    }

    let directory_end = directory_offset
        .checked_add(directory_size)
        .ok_or("central-directory size overflow")?;

    if directory_end > eocd || directory_end > data.len() {
        return Err("central directory exceeds archive bounds".into());
    }

    let mut entries = Vec::with_capacity(entry_count as usize);
    let mut by_name = HashMap::new();
    let mut offset = directory_offset;

    while entries.len() < entry_count as usize {
        if offset + 46 > directory_end || &data[offset..offset + 4] != b"PK\x01\x02" {
            return Err(format!(
                "invalid central-directory entry at offset {offset}"
            ));
        }

        let flags = read_u16(data, offset + 8)?;
        let method = read_u16(data, offset + 10)?;
        let crc32 = read_u32(data, offset + 16)?;
        let compressed_size = read_u32(data, offset + 20)? as u64;
        let uncompressed_size = read_u32(data, offset + 24)? as u64;
        let name_length = read_u16(data, offset + 28)? as usize;
        let extra_length = read_u16(data, offset + 30)? as usize;
        let comment_length = read_u16(data, offset + 32)? as usize;
        let local_offset = read_u32(data, offset + 42)? as u64;

        let name_start = offset + 46;
        let name_end = name_start
            .checked_add(name_length)
            .ok_or("entry-name length overflow")?;
        let extra_end = name_end
            .checked_add(extra_length)
            .ok_or("extra-field length overflow")?;
        let entry_end = extra_end
            .checked_add(comment_length)
            .ok_or("entry-comment length overflow")?;

        if entry_end > directory_end {
            return Err("central-directory entry exceeds bounds".into());
        }

        let name_bytes = &data[name_start..name_end];

        if flags & 0x0800 == 0 && !name_bytes.is_ascii() {
            return Err("non-UTF-8 ZIP entry name without UTF-8 flag".into());
        }

        let name = std::str::from_utf8(name_bytes)
            .map_err(|_| "invalid UTF-8 ZIP entry name")?
            .to_string();

        validate_part_name(&name)?;

        if flags & 1 != 0 {
            return Err(format!("encrypted ZIP entry: {name}"));
        }

        if method != 0 && method != 8 {
            return Err(format!(
                "unsupported compression method {method} for {name}"
            ));
        }

        if uncompressed_size > 512 * 1024 * 1024 {
            return Err(format!("unreasonably large entry: {name}"));
        }

        if by_name.contains_key(&name) {
            return Err(format!("duplicate ZIP entry: {name}"));
        }

        let entry = Entry {
            name: name.clone(),
            method,
            flags,
            crc32,
            compressed_size,
            uncompressed_size,
            local_offset,
        };

        validate_local_entry(data, &entry)?;

        by_name.insert(name, entries.len());
        entries.push(entry);
        offset = entry_end;
    }

    if offset != directory_end {
        return Err("central-directory size mismatch".into());
    }

    Ok(Package { entries, by_name })
}

fn validate_local_entry(data: &[u8], entry: &Entry) -> Result<(), String> {
    let offset =
        usize::try_from(entry.local_offset).map_err(|_| "local offset exceeds address space")?;

    if offset + 30 > data.len() || &data[offset..offset + 4] != b"PK\x03\x04" {
        return Err(format!("invalid local header for {}", entry.name));
    }

    let flags = read_u16(data, offset + 6)?;
    let method = read_u16(data, offset + 8)?;
    let name_length = read_u16(data, offset + 26)? as usize;
    let extra_length = read_u16(data, offset + 28)? as usize;

    if flags != entry.flags {
        return Err(format!("flag mismatch for {}", entry.name));
    }

    if method != entry.method {
        return Err(format!("compression-method mismatch for {}", entry.name));
    }

    let name_start = offset + 30;
    let name_end = name_start
        .checked_add(name_length)
        .ok_or("local entry-name overflow")?;
    let payload_start = name_end
        .checked_add(extra_length)
        .ok_or("local extra-field overflow")?;

    if payload_start > data.len() {
        return Err(format!("truncated local header for {}", entry.name));
    }

    let local_name = data
        .get(name_start..name_end)
        .ok_or_else(|| format!("truncated local name for {}", entry.name))?;

    if local_name != entry.name.as_bytes() {
        return Err(format!("local and central names differ for {}", entry.name));
    }

    let compressed_size =
        usize::try_from(entry.compressed_size).map_err(|_| "compressed size too large")?;

    let payload_end = payload_start
        .checked_add(compressed_size)
        .ok_or("compressed payload size overflow")?;

    if payload_end > data.len() {
        return Err(format!(
            "compressed payload exceeds archive bounds for {}",
            entry.name
        ));
    }

    Ok(())
}

fn validate_mimetype(data: &[u8], package: &Package) -> Result<(), String> {
    let first = package
        .entries
        .iter()
        .min_by_key(|entry| entry.local_offset)
        .ok_or("empty ZIP archive")?;

    if first.name != "mimetype" {
        return Err("mimetype must be the first ZIP entry".into());
    }

    if first.method != 0 {
        return Err("mimetype entry must be stored without compression".into());
    }

    if first.flags & 0x0008 != 0 {
        return Err("mimetype entry must not use a data descriptor".into());
    }

    let bytes = stored_entry_data(data, first)?;

    if bytes != b"application/vnd.oasis.opendocument.text" {
        return Err("invalid ODT mimetype value".into());
    }

    if crc32(bytes) != first.crc32 {
        return Err("mimetype CRC-32 mismatch".into());
    }

    Ok(())
}

fn extract_entry(
    archive_path: &Path,
    data: &[u8],
    package: &Package,
    name: &str,
) -> Result<Vec<u8>, String> {
    let index = *package
        .by_name
        .get(name)
        .ok_or_else(|| format!("missing package part: {name}"))?;

    let entry = &package.entries[index];

    if entry.method == 0 {
        let bytes = stored_entry_data(data, entry)?.to_vec();

        if bytes.len() as u64 != entry.uncompressed_size {
            return Err(format!("uncompressed-size mismatch for {name}"));
        }

        if crc32(&bytes) != entry.crc32 {
            return Err(format!("CRC-32 mismatch for {name}"));
        }

        return Ok(bytes);
    }

    let mut child = Command::new("unzip")
        .arg("-p")
        .arg(archive_path)
        .arg(name)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| {
            format!(
                "{name} uses DEFLATE compression and the `unzip` executable is unavailable"
            )
        })?;

    let output = child
        .wait_with_output()
        .map_err(|e| format!("failed to extract {name}: {e}"))?;

    if !output.status.success() {
        let message = String::from_utf8_lossy(&output.stderr);
        return Err(format!("failed to extract {name}: {}", message.trim()));
    }

    if output.stdout.len() as u64 != entry.uncompressed_size {
        return Err(format!("uncompressed-size mismatch for {name}"));
    }

    if crc32(&output.stdout) != entry.crc32 {
        return Err(format!("CRC-32 mismatch for {name}"));
    }

    Ok(output.stdout)
}

fn stored_entry_data<'a>(data: &'a [u8], entry: &Entry) -> Result<&'a [u8], String> {
    let offset =
        usize::try_from(entry.local_offset).map_err(|_| "local offset exceeds address space")?;
    let name_length = read_u16(data, offset + 26)? as usize;
    let extra_length = read_u16(data, offset + 28)? as usize;

    let start = offset
        .checked_add(30)
        .and_then(|value| value.checked_add(name_length))
        .and_then(|value| value.checked_add(extra_length))
        .ok_or("stored-entry offset overflow")?;

    let size =
        usize::try_from(entry.compressed_size).map_err(|_| "stored-entry size too large")?;

    let end = start
        .checked_add(size)
        .ok_or("stored-entry size overflow")?;

    data.get(start..end)
        .ok_or_else(|| format!("truncated stored entry: {}", entry.name))
}

fn parse_xml(data: &[u8]) -> Result<XmlInfo, String> {
    let text = std::str::from_utf8(data).map_err(|_| "XML is not valid UTF-8")?;

    if text.contains("<!ENTITY") || text.contains("<!DOCTYPE") {
        return Err("XML document types and entities are unsupported".into());
    }

    let bytes = text.as_bytes();
    let mut offset = 0usize;
    let mut stack: Vec<String> = Vec::new();
    let mut root = None;
    let mut elements = 0usize;
    let mut output = String::new();
    let mut root_attributes = HashMap::new();
    let mut referenced_paths = HashSet::new();

    while offset < bytes.len() {
        if bytes[offset] != b'<' {
            let end = bytes[offset..]
                .iter()
                .position(|&byte| byte == b'<')
                .map(|relative| offset + relative)
                .unwrap_or(bytes.len());

            if !stack.is_empty() {
                output.push_str(&decode_entities(&text[offset..end])?);
            }

            offset = end;
            continue;
        }

        if bytes[offset..].starts_with(b"<!--") {
            let end = find_bytes(bytes, offset + 4, b"-->")
                .ok_or("unterminated XML comment")?;
            offset = end + 3;
            continue;
        }

        if bytes[offset..].starts_with(b"<![CDATA[") {
            let end = find_bytes(bytes, offset + 9, b"]]>")
                .ok_or("unterminated CDATA section")?;

            if !stack.is_empty() {
                output.push_str(&text[offset + 9..end]);
            }

            offset = end + 3;
            continue;
        }

        if bytes[offset..].starts_with(b"<?") {
            let end =
                find_bytes(bytes, offset + 2, b"?>").ok_or("unterminated XML declaration")?;
            offset = end + 2;
            continue;
        }

        if bytes[offset..].starts_with(b"</") {
            let end = find_tag_end(bytes, offset + 2)?;
            let name = text[offset + 2..end].trim();

            if name.is_empty() || !valid_xml_name(name) {
                return Err("invalid XML closing-tag name".into());
            }

            let open = stack.pop().ok_or("unmatched XML closing tag")?;

            if open != name {
                return Err(format!(
                    "XML tag mismatch: expected </{open}>, found </{name}>"
                ));
            }

            offset = end + 1;
            continue;
        }

        if bytes[offset..].starts_with(b"<!") {
            return Err("unsupported XML declaration".into());
        }

        let end = find_tag_end(bytes, offset + 1)?;
        let mut body = text[offset + 1..end].trim();

        let self_closing = body.ends_with('/');

        if self_closing {
            body = body[..body.len() - 1].trim_end();
        }

        let name_end = body
            .find(char::is_whitespace)
            .unwrap_or(body.len());
        let name = &body[..name_end];

        if name.is_empty() || !valid_xml_name(name) {
            return Err("invalid XML element name".into());
        }

        let attributes = parse_attributes(&body[name_end..])?;

        if root.is_none() {
            root = Some(name.to_string());
            root_attributes = attributes.clone();
        }

        for key in [
            "manifest:full-path",
            "xlink:href",
            "draw:href",
            "office:target-frame-name",
        ] {
            if let Some(value) = attributes.get(key) {
                if !value.starts_with('#')
                    && !value.contains("://")
                    && !value.starts_with("mailto:")
                {
                    referenced_paths.insert(value.to_string());
                }
            }
        }

        elements += 1;

        if !self_closing {
            stack.push(name.to_string());
        }

        if matches!(
            name,
            "text:p"
                | "text:h"
                | "text:list-item"
                | "table:table-row"
                | "text:line-break"
        ) {
            output.push('\n');
        } else if name == "text:tab" {
            output.push('\t');
        } else if name == "text:s" {
            let count = attributes
                .get("text:c")
                .and_then(|value| value.parse::<usize>().ok())
                .unwrap_or(1)
                .min(1024);

            for _ in 0..count {
                output.push(' ');
            }
        }

        offset = end + 1;
    }

    if !stack.is_empty() {
        return Err(format!(
            "unclosed XML element: {}",
            stack.last().unwrap()
        ));
    }

    Ok(XmlInfo {
        root: root.ok_or("XML document has no root element")?,
        elements,
        text: output,
        attributes: root_attributes,
        referenced_paths,
    })
}

fn parse_attributes(input: &str) -> Result<HashMap<String, String>, String> {
    let bytes = input.as_bytes();
    let mut offset = 0usize;
    let mut attributes = HashMap::new();

    while offset < bytes.len() {
        while offset < bytes.len() && bytes[offset].is_ascii_whitespace() {
            offset += 1;
        }

        if offset == bytes.len() {
            break;
        }

        let name_start = offset;

        while offset < bytes.len()
            && !bytes[offset].is_ascii_whitespace()
            && bytes[offset] != b'='
        {
            offset += 1;
        }

        let name = &input[name_start..offset];

        if !valid_xml_name(name) {
            return Err(format!("invalid XML attribute name: {name}"));
        }

        while offset < bytes.len() && bytes[offset].is_ascii_whitespace() {
            offset += 1;
        }

        if offset >= bytes.len() || bytes[offset] != b'=' {
            return Err(format!("missing '=' after XML attribute {name}"));
        }

        offset += 1;

        while offset < bytes.len() && bytes[offset].is_ascii_whitespace() {
            offset += 1;
        }

        if offset >= bytes.len() || (bytes[offset] != b'"' && bytes[offset] != b'\'') {
            return Err(format!("unquoted XML attribute {name}"));
        }

        let quote = bytes[offset];
        offset += 1;
        let value_start = offset;

        while offset < bytes.len() && bytes[offset] != quote {
            if bytes[offset] == b'<' {
                return Err(format!("invalid '<' in XML attribute {name}"));
            }

            offset += 1;
        }

        if offset >= bytes.len() {
            return Err(format!("unterminated XML attribute {name}"));
        }

        let value = decode_entities(&input[value_start..offset])?;
        offset += 1;

        if attributes.insert(name.to_string(), value).is_some() {
            return Err(format!("duplicate XML attribute: {name}"));
        }
    }

    Ok(attributes)
}

fn extract_metadata(data: &[u8]) -> Result<HashMap<String, String>, String> {
    let text = std::str::from_utf8(data).map_err(|_| "meta.xml is not valid UTF-8")?;
    let mut result = HashMap::new();

    for tag in [
        "dc:title",
        "dc:creator",
        "dc:description",
        "dc:subject",
        "meta:creation-date",
        "dc:date",
        "meta:generator",
        "meta:editing-duration",
        "meta:editing-cycles",
    ] {
        let open = format!("<{tag}");
        let close = format!("</{tag}>");

        if let Some(start) = text.find(&open) {
            if let Some(tag_end) = text[start..].find('>') {
                let value_start = start + tag_end + 1;

                if let Some(relative_end) = text[value_start..].find(&close) {
                    let value_end = value_start + relative_end;
                    let value = decode_entities(&text[value_start..value_end])?;
                    result.insert(tag.to_string(), normalize_text(&value));
                }
            }
        }
    }

    Ok(result)
}

fn validate_manifest(package: &Package, manifest: &XmlInfo) -> Result<(), String> {
    if !manifest.referenced_paths.contains("/") {
        return Err("manifest does not contain the root package entry".into());
    }

    for path in &manifest.referenced_paths {
        if path == "/" {
            continue;
        }

        let normalized = path.trim_start_matches("./");

        if normalized.ends_with('/') {
            continue;
        }

        validate_part_name(normalized)?;

        if !package.by_name.contains_key(normalized) {
            return Err(format!("manifest references missing package part: {path}"));
        }
    }

    Ok(())
}

fn validate_namespace(xml: &XmlInfo, name: &str, expected: &str) -> Result<(), String> {
    match xml.attributes.get(name) {
        Some(value) if value == expected => Ok(()),
        Some(value) => Err(format!(
            "unexpected namespace {name}: expected {expected}, found {value}"
        )),
        None => Err(format!("missing namespace declaration: {name}")),
    }
}

fn require_entry(package: &Package, name: &str) -> Result<(), String> {
    if package.by_name.contains_key(name) {
        Ok(())
    } else {
        Err(format!("missing required package part: {name}"))
    }
}

fn validate_part_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("empty ZIP entry name".into());
    }

    if name.starts_with('/') || name.starts_with('\\') {
        return Err(format!("absolute package path: {name}"));
    }

    if name.contains('\\') || name.contains('\0') {
        return Err(format!("invalid package path: {name}"));
    }

    if name
        .split('/')
        .any(|component| component == ".." || component == ".")
    {
        return Err(format!("unsafe package path: {name}"));
    }

    if name.contains(':') {
        return Err(format!("invalid ':' in package path: {name}"));
    }

    Ok(())
}

fn find_eocd(data: &[u8]) -> Option<usize> {
    if data.len() < 22 {
        return None;
    }

    let start = data.len().saturating_sub(65_557);

    (start..=data.len() - 4)
        .rev()
        .find(|&offset| &data[offset..offset + 4] == b"PK\x05\x06")
}

fn find_tag_end(data: &[u8], start: usize) -> Result<usize, String> {
    let mut offset = start;
    let mut quote = None;

    while offset < data.len() {
        match (quote, data[offset]) {
            (None, b'"') => quote = Some(b'"'),
            (None, b'\'') => quote = Some(b'\''),
            (Some(expected), byte) if expected == byte => quote = None,
            (None, b'>') => return Ok(offset),
            _ => {}
        }

        offset += 1;
    }

    Err("unterminated XML tag".into())
}

fn find_bytes(data: &[u8], start: usize, needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || start > data.len() || needle.len() > data.len() - start {
        return None;
    }

    (start..=data.len() - needle.len())
        .find(|&offset| &data[offset..offset + needle.len()] == needle)
}

fn valid_xml_name(name: &str) -> bool {
    let mut chars = name.chars();

    match chars.next() {
        Some(first) if first == '_' || first == ':' || first.is_ascii_alphabetic() => {}
        _ => return false,
    }

    chars.all(|character| {
        character == '_'
            || character == ':'
            || character == '-'
            || character == '.'
            || character.is_ascii_alphanumeric()
    })
}

fn decode_entities(input: &str) -> Result<String, String> {
    let mut output = String::with_capacity(input.len());
    let mut remaining = input;

    while let Some(index) = remaining.find('&') {
        output.push_str(&remaining[..index]);
        remaining = &remaining[index + 1..];

        let end = remaining
            .find(';')
            .ok_or("unterminated XML entity reference")?;
        let entity = &remaining[..end];

        match entity {
            "amp" => output.push('&'),
            "lt" => output.push('<'),
            "gt" => output.push('>'),
            "quot" => output.push('"'),
            "apos" => output.push('\''),
            value if value.starts_with("#x") => {
                let number = u32::from_str_radix(&value[2..], 16)
                    .map_err(|_| "invalid hexadecimal XML character reference")?;
                let character =
                    char::from_u32(number).ok_or("invalid XML Unicode scalar value")?;
                output.push(character);
            }
            value if value.starts_with('#') => {
                let number = value[1..]
                    .parse::<u32>()
                    .map_err(|_| "invalid decimal XML character reference")?;
                let character =
                    char::from_u32(number).ok_or("invalid XML Unicode scalar value")?;
                output.push(character);
            }
            _ => return Err(format!("unsupported XML entity: &{entity};")),
        }

        remaining = &remaining[end + 1..];
    }

    output.push_str(remaining);
    Ok(output)
}

fn normalize_text(input: &str) -> String {
    let mut output = String::new();
    let mut previous_space = false;
    let mut previous_newline = false;

    for character in input.chars() {
        if character == '\n' || character == '\r' {
            if !previous_newline && !output.trim_end().is_empty() {
                while output.ends_with(' ') || output.ends_with('\t') {
                    output.pop();
                }

                output.push('\n');
            }

            previous_space = false;
            previous_newline = true;
        } else if character.is_whitespace() {
            if !previous_space && !previous_newline {
                output.push(' ');
            }

            previous_space = true;
        } else {
            output.push(character);
            previous_space = false;
            previous_newline = false;
        }
    }

    output.trim().to_string()
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;

    for &byte in data {
        crc ^= byte as u32;

        for _ in 0..8 {
            let mask = 0u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }

    !crc
}

fn read_u16(data: &[u8], offset: usize) -> Result<u16, String> {
    let bytes = data
        .get(offset..offset + 2)
        .ok_or("unexpected end of file")?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn read_u32(data: &[u8], offset: usize) -> Result<u32, String> {
    let bytes = data
        .get(offset..offset + 4)
        .ok_or("unexpected end of file")?;
    Ok(u32::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3],
    ]))
}
