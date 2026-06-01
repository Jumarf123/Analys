// Embedded YARA rule loading, compilation, scanning, and match reporting.

fn yara_scan(allpe: &BTreeSet<String>, cache_root: &Path) -> io::Result<BTreeSet<String>> {
    if allpe.is_empty() {
        let mut out = BTreeSet::new();
        out.insert("No detections".to_string());
        return Ok(out);
    }

    // YARA parser can require deep recursion on large rule sets.
    // Run compile/scan on a worker thread with a larger stack to avoid stack overflow.
    let targets = allpe.clone();
    let cache_root = cache_root.to_path_buf();
    let handle = thread::Builder::new()
        .name("yara-scan".to_string())
        .stack_size(64 * 1024 * 1024)
        .spawn(move || yara_scan_inner(&targets, &cache_root))
        .map_err(|e| io::Error::other(format!("failed to start yara scan thread: {e}")))?;

    match handle.join() {
        Ok(result) => result,
        Err(_) => Err(io::Error::other("yara scan thread panicked")),
    }
}

fn yara_scan_inner(allpe: &BTreeSet<String>, cache_root: &Path) -> io::Result<BTreeSet<String>> {
    let (rules, rule_to_yar, rules_sig) = compile_embedded_yara_rules()?;
    let mut out = BTreeSet::new();
    if rule_to_yar.is_empty() {
        out.insert("No embedded rules".to_string());
        return Ok(out);
    }

    let mut jobs = Vec::new();
    let mut missing_files = 0usize;

    for path in allpe {
        let p = normalize_full_windows_path(path);
        if !Path::new(&p).is_file() {
            missing_files += 1;
            continue;
        }
        jobs.push(p);
    }

    if missing_files > 0 {
        log_info(&format!(
            "{}: {}",
            tr_ui("пропущено отсутствующих файлов", "missing files skipped"),
            missing_files
        ));
    }

    if jobs.is_empty() {
        out.insert("No detections".to_string());
        return Ok(out);
    }

    fs::create_dir_all(cache_root)?;
    let cache_path = cache_root.join("yara_cache.tsv");
    let cache = Arc::new(load_yara_cache(&cache_path, &rules_sig));
    let cache_updates = Arc::new(Mutex::new(Vec::<YaraCacheEntry>::new()));
    let cache_hits = Arc::new(AtomicUsize::new(0));

    let rules = Arc::new(rules);
    let rule_to_yar = Arc::new(rule_to_yar);
    let files: Arc<Vec<String>> = Arc::new(jobs);
    let cfg = choose_yara_parallel_cfg(files.len());
    log_info(&format!(
        "{}: {} | {}: {}",
        tr_ui("YARA-потоки", "YARA workers"),
        cfg.workers,
        tr_ui("Файлов к сканированию", "Files queued"),
        files.len()
    ));
    let cursor = Arc::new(AtomicUsize::new(0));
    let (tx, rx) = mpsc::channel::<Vec<String>>();

    for _ in 0..cfg.workers {
        let tx = tx.clone();
        let rules = Arc::clone(&rules);
        let rule_to_yar = Arc::clone(&rule_to_yar);
        let files = Arc::clone(&files);
        let cursor = Arc::clone(&cursor);
        let cache = Arc::clone(&cache);
        let cache_updates = Arc::clone(&cache_updates);
        let cache_hits = Arc::clone(&cache_hits);
        let batch_size = cfg.batch_size;

        thread::spawn(move || {
            let mut scanner = Scanner::new(rules.as_ref());
            scanner.set_timeout(yara_file_timeout());
            scanner.max_matches_per_pattern(yara_max_matches_per_pattern());
            let mut local = Vec::new();
            let mut local_updates = Vec::new();

            loop {
                let start = cursor.fetch_add(batch_size, Ordering::Relaxed);
                if start >= files.len() {
                    break;
                }
                let end = (start + batch_size).min(files.len());
                for path in &files[start..end] {
                    let Ok((size, mtime_ns)) = file_fingerprint(path) else {
                        continue;
                    };
                    let key = normalize_cmp_path(path);
                    if let Some(cached) = cache.get(&key)
                        && cached.size == size
                        && cached.mtime_ns == mtime_ns
                    {
                        cache_hits.fetch_add(1, Ordering::Relaxed);
                        if let Some(row) = cached.row.as_ref() {
                            local.push(row.clone());
                        }
                        continue;
                    }

                    let filepath_value = normalize_yara_filepath_value(path);
                    if scanner
                        .set_global("filepath", filepath_value.as_str())
                        .is_err()
                    {
                        continue;
                    }
                    let Ok(r) = scanner.scan_file(path) else {
                        continue;
                    };
                    let report = yara_match_report(&r, &rule_to_yar);
                    if !report.text.is_empty() {
                        let row = yara_sortable_row(report.confidence, path, &report.text);
                        local_updates.push(YaraCacheEntry {
                            key,
                            size,
                            mtime_ns,
                            row: Some(row.clone()),
                        });
                        local.push(row);
                    } else {
                        local_updates.push(YaraCacheEntry {
                            key,
                            size,
                            mtime_ns,
                            row: None,
                        });
                    }
                }
            }

            if !local_updates.is_empty()
                && let Ok(mut updates) = cache_updates.lock()
            {
                updates.extend(local_updates);
            }
            let _ = tx.send(local);
        });
    }
    drop(tx);

    for detections in rx {
        out.extend(detections);
    }
    let cache_hits_count = cache_hits.load(Ordering::Relaxed);
    if cache_hits_count > 0 {
        log_info(&format!("YARA cache hit: {cache_hits_count}"));
    }
    if let Ok(updates) = cache_updates.lock()
        && !updates.is_empty()
    {
        save_yara_cache(&cache_path, &rules_sig, &cache, &updates)?;
    }

    if out.is_empty() {
        out.insert("No detections".to_string());
    }
    Ok(out)
}

#[derive(Clone)]
struct EmbeddedYaraSource {
    path: String,
    file_label: String,
    source: String,
}

fn collect_embedded_yara_sources() -> Vec<EmbeddedYaraSource> {
    let mut out = Vec::new();
    for f in YARA_DIR.files() {
        let Some(ext) = f.path().extension().and_then(OsStr::to_str) else {
            continue;
        };
        if !ext.eq_ignore_ascii_case("yar") && !ext.eq_ignore_ascii_case("yara") {
            continue;
        }
        let Some(src) = f.contents_utf8() else {
            continue;
        };
        let path = f.path().display().to_string();
        let file_label = f
            .path()
            .file_stem()
            .and_then(OsStr::to_str)
            .map(str::to_string)
            .unwrap_or_else(|| path.clone());
        out.push(EmbeddedYaraSource {
            path,
            file_label,
            source: src.to_string(),
        });
    }
    out.sort_by(|a, b| {
        a.path
            .to_ascii_lowercase()
            .cmp(&b.path.to_ascii_lowercase())
    });
    out
}

fn build_rule_to_yar_map(sources: &[EmbeddedYaraSource]) -> HashMap<String, BTreeSet<String>> {
    let mut out: HashMap<String, BTreeSet<String>> = HashMap::new();
    for source in sources {
        for rid in extract_yara_rule_names(&source.source) {
            out.entry(rid.to_ascii_lowercase())
                .or_default()
                .insert(source.file_label.clone());
        }
    }
    out
}

fn compile_embedded_yara_rules() -> io::Result<(Rules, HashMap<String, BTreeSet<String>>, String)> {
    let sources = collect_embedded_yara_sources();
    if sources.is_empty() {
        return Ok((Compiler::new().build(), HashMap::new(), String::new()));
    }

    let rules_sig = yara_rules_signature(&sources);
    let rule_to_yar = build_rule_to_yar_map(&sources);
    log_info(tr_ui(
        "Компиляция встроенных правил сканирования",
        "Compiling embedded scanning rules",
    ));
    let mut compiler = Compiler::new();
    compiler
        .define_global("filepath", "")
        .map_err(|err| io::Error::other(format!("embedded YARA global define failed: {err}")))?;
    let mut loaded = 0usize;
    let mut compile_errors = Vec::new();
    for source in &sources {
        match compiler.add_source(source.source.as_str()) {
            Ok(_) => loaded += 1,
            Err(err) => compile_errors.push(format!("{}: {err}", source.path)),
        }
    }
    if !compile_errors.is_empty() {
        return Err(io::Error::other(format!(
            "embedded YARA compile failed: {}",
            compile_errors.join(" | ")
        )));
    }
    if loaded == 0 {
        return Ok((compiler.build(), HashMap::new(), rules_sig));
    }

    Ok((compiler.build(), rule_to_yar, rules_sig))
}

fn normalize_yara_filepath_value(path: &str) -> String {
    normalize_full_windows_path(path).replace('\\', "/")
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
enum YaraConfidence {
    Low,
    Medium,
    High,
}

impl std::fmt::Display for YaraConfidence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::High => "High",
            Self::Medium => "Medium",
            Self::Low => "Low",
        })
    }
}

impl YaraConfidence {
    fn sort_rank(self) -> &'static str {
        match self {
            Self::High => "0",
            Self::Medium => "1",
            Self::Low => "2",
        }
    }
}

fn yara_rule_confidence(rule: &yara_x::Rule<'_, '_>) -> YaraConfidence {
    for (name, value) in rule.metadata() {
        if !name.eq_ignore_ascii_case("confidence") {
            continue;
        }
        if let MetaValue::String(value) = value {
            return parse_yara_confidence(value);
        }
    }
    let id = rule.identifier().to_ascii_lowercase();
    if id.ends_with("_high") || id.contains("_high_") {
        YaraConfidence::High
    } else if id.ends_with("_low") || id.contains("_low_") {
        YaraConfidence::Low
    } else {
        YaraConfidence::Medium
    }
}

fn parse_yara_confidence(value: &str) -> YaraConfidence {
    match value.trim().to_ascii_lowercase().as_str() {
        "high" => YaraConfidence::High,
        "low" => YaraConfidence::Low,
        _ => YaraConfidence::Medium,
    }
}

fn yara_sortable_row(confidence: YaraConfidence, path: &str, report: &str) -> String {
    format!(
        "{}\t{} | {} | {}",
        confidence.sort_rank(),
        confidence,
        path,
        report
    )
}

fn strip_yara_sort_prefix(row: &str) -> &str {
    if let Some((rank, rest)) = row.split_once('\t')
        && matches!(rank, "0" | "1" | "2")
    {
        return rest;
    }
    row
}

fn write_yara_list(path: &Path, items: &BTreeSet<String>) -> io::Result<()> {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p)?;
    }
    let mut f = File::create(path)?;
    for i in items {
        writeln!(f, "{}", strip_yara_sort_prefix(i))?;
    }
    Ok(())
}

struct YaraMatchReport {
    confidence: YaraConfidence,
    text: String,
}

fn yara_match_report(
    scan_result: &yara_x::ScanResults<'_, '_>,
    rule_to_yar: &HashMap<String, BTreeSet<String>>,
) -> YaraMatchReport {
    let mut hits: Vec<(YaraConfidence, String)> = Vec::new();
    let mut top_confidence = YaraConfidence::Low;
    for mr in scan_result.matching_rules() {
        let rid = mr.identifier().to_string();
        let confidence = yara_rule_confidence(&mr);
        top_confidence = top_confidence.max(confidence);
        if let Some(yar_names) = rule_to_yar.get(&rid.to_ascii_lowercase()) {
            hits.extend(
                yar_names
                    .iter()
                    .cloned()
                    .map(|name| (confidence, format!("{name} [{confidence}]"))),
            );
        } else {
            hits.push((confidence, format!("{rid} [{confidence}]")));
        }
    }
    if hits.is_empty() {
        return YaraMatchReport {
            confidence: YaraConfidence::Low,
            text: String::new(),
        };
    }
    hits.sort_unstable_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| a.1.to_ascii_lowercase().cmp(&b.1.to_ascii_lowercase()))
    });
    hits.dedup();
    YaraMatchReport {
        confidence: top_confidence,
        text: hits
            .into_iter()
            .map(|(_, hit)| hit)
            .collect::<Vec<_>>()
            .join(", "),
    }
}

struct YaraParallelCfg {
    workers: usize,
    batch_size: usize,
}

#[derive(Clone)]
struct YaraCacheEntry {
    key: String,
    size: u64,
    mtime_ns: u128,
    row: Option<String>,
}

fn yara_rules_signature(sources: &[EmbeddedYaraSource]) -> String {
    let mut hasher = Blake3Hasher::new();
    for source in sources {
        hasher.update(source.path.as_bytes());
        hasher.update(&[0]);
        hasher.update(source.source.as_bytes());
        hasher.update(&[0xff]);
    }
    hasher.finalize().to_hex().to_string()
}

fn yara_file_timeout() -> Duration {
    let secs = env::var("ANALYS_YARA_FILE_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|v| v.clamp(1, 60))
        .unwrap_or(6);
    Duration::from_secs(secs)
}

fn yara_max_matches_per_pattern() -> usize {
    env::var("ANALYS_YARA_MAX_MATCHES_PER_PATTERN")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .map(|v| v.clamp(64, 4096))
        .unwrap_or(256)
}

fn load_yara_cache(path: &Path, rules_sig: &str) -> HashMap<String, YaraCacheEntry> {
    let mut out = HashMap::new();
    let file = match File::open(path) {
        Ok(f) => f,
        Err(_) => return out,
    };
    let reader = BufReader::new(file);
    for line in reader.lines() {
        let Ok(line) = line else {
            continue;
        };
        let mut parts = line.split('\t');
        let Some(sig) = parts.next() else {
            continue;
        };
        if sig != rules_sig {
            continue;
        }
        let Some(key) = parts.next() else {
            continue;
        };
        let Some(size_s) = parts.next() else {
            continue;
        };
        let Some(mtime_s) = parts.next() else {
            continue;
        };
        let Some(row_s) = parts.next() else {
            continue;
        };
        let Ok(size) = size_s.parse::<u64>() else {
            continue;
        };
        let Ok(mtime_ns) = mtime_s.parse::<u128>() else {
            continue;
        };
        let row = if row_s == "-" {
            None
        } else {
            Some(unescape_yara_cache_field(row_s))
        };
        out.insert(
            key.to_string(),
            YaraCacheEntry {
                key: key.to_string(),
                size,
                mtime_ns,
                row,
            },
        );
    }
    out
}

fn save_yara_cache(
    path: &Path,
    rules_sig: &str,
    old: &HashMap<String, YaraCacheEntry>,
    updates: &[YaraCacheEntry],
) -> io::Result<()> {
    let mut merged = old.clone();
    for update in updates {
        merged.insert(update.key.clone(), update.clone());
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut f = BufWriter::with_capacity(IO_STREAM_BUFFER_BYTES, File::create(path)?);
    let mut rows = merged.into_iter().collect::<Vec<_>>();
    rows.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    for (_, entry) in rows {
        let row = entry
            .row
            .as_deref()
            .map(escape_yara_cache_field)
            .unwrap_or_else(|| "-".to_string());
        writeln!(
            f,
            "{rules_sig}\t{}\t{}\t{}\t{}",
            entry.key, entry.size, entry.mtime_ns, row
        )?;
    }
    f.flush()?;
    Ok(())
}

fn escape_yara_cache_field(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('\t', "\\t")
        .replace('\r', "\\r")
        .replace('\n', "\\n")
}

fn unescape_yara_cache_field(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('t') => out.push('\t'),
            Some('r') => out.push('\r'),
            Some('n') => out.push('\n'),
            Some('\\') => out.push('\\'),
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}

fn choose_yara_parallel_cfg(file_count: usize) -> YaraParallelCfg {
    if file_count == 0 {
        return YaraParallelCfg {
            workers: 1,
            batch_size: 32,
        };
    }

    let cpu = available_cpu_threads();
    let cpu_budget = cpu_worker_budget_45_from_cpu(cpu);

    let mut sys = System::new();
    sys.refresh_memory();
    let available_gb = (sys.available_memory() / 1024 / 1024 / 1024) as usize;

    let mut workers = if cpu >= 8 {
        cpu.saturating_mul(2)
    } else {
        cpu.saturating_add(2)
    }
    .clamp(2, 48);

    let mem_cap = match available_gb {
        0..=3 => 4,
        4..=7 => 8,
        8..=11 => 14,
        12..=15 => 20,
        16..=23 => 28,
        24..=31 => 36,
        _ => 48,
    };
    workers = workers.min(mem_cap).max(1);
    workers = workers.min(file_count);
    workers = workers.min(cpu_budget).max(1);

    let batch_size = if file_count <= 96 {
        4
    } else if file_count <= 480 {
        12
    } else if file_count <= 2_000 {
        24
    } else {
        48
    };

    YaraParallelCfg {
        workers,
        batch_size,
    }
}

#[derive(Default)]
struct LogicalLineAssembler {
    pending: Option<String>,
}

impl LogicalLineAssembler {
    fn push_fragment(&mut self, raw: &str) -> (Option<String>, Option<String>) {
        let cur = raw
            .trim_matches(|c| c == '\r' || c == '\n' || c == '\0')
            .trim();
        if cur.is_empty() {
            return (self.pending.take(), None);
        }

        let cur_owned = cur.to_string();
        let Some(prev) = self.pending.take() else {
            if line_needs_stitch_continuation(&cur_owned) {
                self.pending = Some(cur_owned);
                return (None, None);
            }
            return (Some(cur_owned), None);
        };

        if should_stitch_line_pair(&prev, &cur_owned) {
            let merged = join_stitched_lines(&prev, &cur_owned);
            if line_needs_stitch_continuation(&merged) {
                self.pending = Some(merged);
                return (None, None);
            }
            return (Some(merged), None);
        }

        let out1 = Some(prev);
        if line_needs_stitch_continuation(&cur_owned) {
            self.pending = Some(cur_owned);
            return (out1, None);
        }
        (out1, Some(cur_owned))
    }

    fn finish(&mut self) -> Option<String> {
        self.pending.take()
    }
}

fn line_needs_stitch_continuation(line: &str) -> bool {
    let t = line.trim();
    if t.len() < 2 || t.len() > LINE_STITCH_MAX_PENDING_BYTES {
        return false;
    }
    if t.ends_with('\\') || t.ends_with('/') || t.ends_with('^') || t.ends_with('`') {
        return true;
    }
    if is_probable_split_path_head(t) {
        return true;
    }
    if !has_unclosed_double_quote(t) {
        return false;
    }
    let lower = t.to_ascii_lowercase();
    lower.contains(":\\")
        || lower.contains("\\device\\harddiskvolume")
        || lower.contains("\\??\\")
        || lower.contains("\\\\?\\")
        || contains_any_file_extension_hint(&lower)
        || has_shell_launcher_lc(&lower)
        || lower.contains("process call create")
}

fn is_probable_split_path_head(line: &str) -> bool {
    let t = line.trim_end();
    if t.len() < 4 || t.len() > LINE_STITCH_MAX_PENDING_BYTES {
        return false;
    }
    let lower = t.to_ascii_lowercase();
    if !(lower.contains(":\\")
        || lower.contains("\\device\\harddiskvolume")
        || lower.contains("\\??\\")
        || lower.contains("\\\\?\\"))
    {
        return false;
    }
    if contains_any_file_extension_hint(&lower) {
        return false;
    }
    if t.contains(';') || t.contains('|') {
        return false;
    }
    let last = t.chars().last().unwrap_or_default();
    last.is_ascii_alphanumeric() || matches!(last, '_' | '-' | ')' | ']' | '}' | '.')
}

fn line_can_be_stitch_tail(line: &str) -> bool {
    let t = line.trim();
    if t.is_empty() {
        return false;
    }
    let first = t.chars().next().unwrap_or_default();
    if matches!(first, '\\' | '/' | '"' | '\'' | '%' | '.') {
        return true;
    }
    if t.len() <= 12
        && t.chars()
            .all(|c| c.is_ascii_digit() || matches!(c, '"' | '\'' | '\\' | '/' | 'r' | 'n' | 't'))
    {
        return true;
    }
    let lower = t.to_ascii_lowercase();
    contains_any_file_extension_hint(&lower)
        || lower.contains(":\\")
        || lower.contains("\\")
        || contains_url_scheme_lc(&lower)
        || has_shell_chain_operator(&lower)
        || has_token_any_lc(
            &lower,
            &[
                "cmd",
                "wmic",
                "reg",
                "powershell",
                "pwsh",
                "rundll32",
                "regsvr32",
                "forfiles",
                "java",
                "javaw",
                "/c",
                "/k",
                "call",
            ],
        )
}

fn should_stitch_line_pair(prev: &str, next: &str) -> bool {
    if !line_needs_stitch_continuation(prev) {
        return is_probable_split_path_continuation(prev, next);
    }
    if has_unclosed_double_quote(prev) {
        return true;
    }
    line_can_be_stitch_tail(next)
}

fn is_probable_split_path_continuation(prev: &str, next: &str) -> bool {
    let left = prev.trim_end();
    let right = next.trim_start();
    if left.len() < 4 || right.len() < 4 {
        return false;
    }
    let right_first = right.chars().next().unwrap_or_default();
    if !matches!(right_first, '\\' | '/') {
        return false;
    }
    let left_lower = left.to_ascii_lowercase();
    if !(left_lower.contains(":\\")
        || left_lower.contains("\\device\\harddiskvolume")
        || left_lower.contains("\\??\\")
        || left_lower.contains("\\\\?\\"))
    {
        return false;
    }
    if contains_any_file_extension_hint(&left_lower) {
        return false;
    }
    if left.contains(';') || left.contains('|') {
        return false;
    }
    let right_lower = right.to_ascii_lowercase();
    if !contains_any_file_extension_hint(&right_lower) {
        return false;
    }
    let left_last = left.chars().last().unwrap_or_default();
    if !(left_last.is_ascii_alphanumeric()
        || matches!(left_last, '_' | '-' | ')' | ']' | '}' | '.'))
    {
        return false;
    }
    true
}

fn has_unclosed_double_quote(line: &str) -> bool {
    line.bytes().filter(|b| *b == b'"').count() % 2 == 1
}

fn join_stitched_lines(prev: &str, next: &str) -> String {
    let left = prev.trim_end();
    let right = next.trim_start();
    if left.is_empty() {
        return sanitize_joined_line_tail(right.to_string());
    }
    if right.is_empty() {
        return sanitize_joined_line_tail(left.to_string());
    }

    let left_ends_bs = left.ends_with('\\');
    let left_ends_sl = left.ends_with('/');
    let right_starts_bs = right.starts_with('\\');
    let right_starts_sl = right.starts_with('/');
    let right_starts_quote = right.starts_with('"') || right.starts_with('\'');

    let mut out = String::with_capacity(left.len() + right.len() + 1);
    out.push_str(left);

    if (left_ends_bs && right_starts_bs) || (left_ends_sl && right_starts_sl) {
        let mut chars = right.chars();
        let _ = chars.next();
        out.extend(chars);
        return sanitize_joined_line_tail(out);
    }

    if !(left_ends_bs || left_ends_sl || right_starts_bs || right_starts_sl || right_starts_quote) {
        out.push(' ');
    }
    out.push_str(right);
    sanitize_joined_line_tail(out)
}

fn sanitize_joined_line_tail(mut line: String) -> String {
    line = trim_trailing_literal_escape_suffix(&line).to_string();
    line = trim_trailing_quote_numeric_suffix(&line).to_string();
    line
}

fn trim_trailing_literal_escape_suffix(raw: &str) -> &str {
    let mut out = raw.trim_end_matches(char::is_whitespace);
    loop {
        let Some(next) = out
            .strip_suffix("\\r")
            .or_else(|| out.strip_suffix("\\n"))
            .or_else(|| out.strip_suffix("\\t"))
        else {
            break;
        };
        out = next.trim_end_matches(char::is_whitespace);
    }
    out
}

fn trim_trailing_quote_numeric_suffix(raw: &str) -> &str {
    let trimmed = raw.trim_end_matches(char::is_whitespace);
    let bytes = trimmed.as_bytes();
    if bytes.len() < 3 {
        return trimmed;
    }
    let mut i = bytes.len();
    while i > 0 && bytes[i - 1].is_ascii_digit() {
        i -= 1;
    }
    if i == bytes.len() || i == 0 {
        return trimmed;
    }
    let digits_len = bytes.len() - i;
    if digits_len > 6 {
        return trimmed;
    }
    if bytes[i - 1] != b'"' && bytes[i - 1] != b'\'' {
        return trimmed;
    }
    trimmed[..i].trim_end_matches(char::is_whitespace)
}

#[cfg(test)]
mod yara_compile_tests {
    use super::*;

    #[test]
    fn embedded_yara_rules_compile() {
        let (_rules, rule_to_yar, _sig) =
            compile_embedded_yara_rules().expect("embedded YARA rules should compile");
        assert!(
            !rule_to_yar.is_empty(),
            "embedded YARA directory should contain at least one rule"
        );
    }
}

